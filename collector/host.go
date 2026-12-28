//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// rootDir - корень файловой системы хоста. В тестах подменяется каталогом
// с синтетическими файлами.
var rootDir = "/"

func hostPath(p string) string { return filepath.Join(rootDir, p) }

var errNotRegular = errors.New("not a regular file")

// openRegular открывает на чтение только обычный файл (ссылки разыменовываются). Часть путей
// под контролем пользователей сервера: authorized_keys в домашних каталогах, файлы из SBOM. Там
// может оказаться FIFO или ссылка на устройство: os.Open от root повис бы на FIFO навсегда (сбор
// и замок не отпускаются) или открыл бы устройство, а у некоторых открытие само по себе меняет
// систему (/dev/watchdog запускает таймер перезагрузки). Поэтому сначала O_PATH - он не открывает
// ни устройство, ни FIFO, - проверка типа по этому дескриптору и только потом настоящее открытие
// того же inode через /proc/self/fd: подменить файл между проверкой и открытием нельзя.
func openRegular(p string) (*os.File, error) {
	f, _, err := openRegularWith(p, openOpts{})
	return f, err
}

// openOpts - дополнительные условия к файлу, который можно подложить пользователю сервера.
type openOpts struct {
	// diskOnly - только файлы обычных файловых систем. У proc, sysfs, tracefs, debugfs файлы тоже
	// обычные (S_IFREG), но размер у них 0, а чтение может ждать бесконечно (/proc/kmsg) или
	// отдавать данные без конца. Чтение с fuse и сетевых ФС висит, сколько захочет их сервер
	diskOnly bool
	// allowNetwork - при diskOnly пропускать сетевые ФС (nfs, smb, ceph, 9p...): их сервер - не пользователь
	// этого сервера. Для файлов пакетов и бинарников из SBOM: на бездисковых серверах корень бывает на NFS
	allowNetwork bool
	// owners - допустимые владельцы файла; пусто - любой
	owners []uint32
	// within - настоящий путь файла (после всех ссылок) должен быть внутри этого каталога (тоже настоящего
	// пути) или быть доступен на чтение пользователю user по битам прав; пусто - где угодно
	within string
	user   uint32
}

var (
	errSpecialFS     = errors.New("file on a virtual or network filesystem")
	errBadOwner      = errors.New("file is not owned by its user or root")
	errOutsideOfHome = errors.New("link leads to a file outside of the home directory that the user cannot read")
)

// specialFS - типы ФС (f_type из statfs), файлы которых агент из путей пользователей не читает.
// Значения - linux/magic.h. FUSE здесь, а не среди сетевых: ее сервер - процесс любого пользователя.
var specialFS = map[int64]string{
	0x9fa0: "proc", 0x62656572: "sysfs", 0x74726163: "tracefs", 0x64626720: "debugfs",
	0x73636673: "securityfs", 0x62656570: "configfs", 0x27e0eb: "cgroup", 0x63677270: "cgroup2",
	0xcafe4a11: "bpf", 0x6165676c: "pstore", 0xde5e81e4: "efivarfs", 0xf97cff8c: "selinuxfs",
	0x43415d53: "smackfs", 0x42494e4d: "binfmt_misc", 0x1cd1: "devpts", 0x6e736673: "nsfs",
	0x65735546: "fuse", 0x65735543: "fusectl", 0x67596969: "rpc_pipefs",
}

// networkFS - сетевые ФС: чтение висит, пока не ответит их сервер
var networkFS = map[int64]string{
	0x6969: "nfs", 0x517b: "smb", 0xff534d42: "cifs", 0xfe534d42: "smb2", 0x00c36400: "ceph",
	0x5346414f: "afs", 0x6b414653: "afs", 0x01021997: "9p", 0x73757245: "coda", 0x564c: "ncp",
}

func checkFS(fd int, allowNetwork bool) error {
	var sf unix.Statfs_t
	if err := unix.Fstatfs(fd, &sf); err != nil {
		return err
	}
	t := int64(sf.Type) // int64: на 32-битных платформах Type - int32
	if _, bad := specialFS[t]; bad {
		return errSpecialFS
	}
	if _, isNet := networkFS[t]; isNet && !allowNetwork {
		return errSpecialFS
	}
	return nil
}

// openRegularWith - openRegular с условиями opt; заодно отдает stat открытого файла.
func openRegularWith(p string, opt openOpts) (*os.File, *unix.Stat_t, error) {
	var fd int
	var err error
	if opt.diskOnly {
		// путь в руках пользователя (домашний каталог, файл пакета): по одному компоненту (safefs_linux.go).
		// Ядро на пути к файлу монтировало точки autofs (сетевые домашние каталоги монтировались сбором) и
		// висело на мертвом NFS еще до проверки типа ФС; теперь тип ФС каждого каталога пути известен
		// заранее, а в запрещенную ФС и внутрь несмонтированной точки autofs агент не заходит
		fd, _, _, err = safeOpenPath(mounts, "/", p, true, diskPolicy(opt.allowNetwork))
		if err != nil {
			var pe *os.PathError
			if errors.As(err, &pe) {
				err = pe.Err
			}
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
		}
	} else if fd, err = unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0); err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, nil, &os.PathError{Op: "stat", Path: p, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, &os.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	if len(opt.owners) > 0 && !slices.Contains(opt.owners, st.Uid) {
		return nil, nil, &os.PathError{Op: "open", Path: p, Err: errBadOwner}
	}
	if opt.within != "" {
		// настоящий путь именно открытого inode: подменить ссылку после проверки нельзя
		resolved, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		if err != nil {
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
		}
		if !pathWithin(resolved, opt.within) && !readableBy(resolved, &st, opt.user) {
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: errOutsideOfHome}
		}
		// жесткая ссылка (при fs.protected_hardlinks=0) на чужой закрытый файл лежит внутри каталога и
		// по пути не отличается: чужой файл с несколькими ссылками принимается, только если пользователь
		// прочел бы его сам
		if st.Nlink > 1 && st.Uid != opt.user && !readableBy(resolved, &st, opt.user) {
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: errOutsideOfHome}
		}
	}
	// fstatfs по O_PATH - с Linux 3.12; на старых ядрах (CentOS 7) - EBADF, тогда по открытому файлу ниже.
	// Открытие файла fuse тоже идет к ее серверу, поэтому сначала, где можно, по O_PATH
	fsChecked := false
	if opt.diskOnly {
		switch err := checkFS(fd, opt.allowNetwork); {
		case err == nil:
			fsChecked = true
		case !errors.Is(err, unix.EBADF):
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
		}
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY, 0)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	if opt.diskOnly && !fsChecked {
		if err := checkFS(int(f.Fd()), opt.allowNetwork); err != nil {
			f.Close()
			return nil, nil, &os.PathError{Op: "open", Path: p, Err: err}
		}
	}
	return f, &st, nil
}

// userFileTimeout - сколько ждать чтения одного файла из каталога пользователя
const userFileTimeout = 5 * time.Second

// readableBy - пользователь uid прочел бы файл real (настоящий путь, без ссылок) сам: файл и каждый каталог
// пути открыты всем или принадлежат ему. Права группы не учитываются (групп пользователя агент не знает):
// такой файл не читается, это осторожная сторона.
func readableBy(real string, st *unix.Stat_t, uid uint32) bool {
	can := func(mode, owner uint32, ownerBit, otherBit uint32) bool {
		return mode&otherBit != 0 || (owner == uid && mode&ownerBit != 0)
	}
	if !can(st.Mode, st.Uid, 0o400, 0o004) {
		return false
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		var ds unix.Stat_t
		if unix.Stat(dir, &ds) != nil || !can(ds.Mode, ds.Uid, 0o100, 0o001) {
			return false
		}
		if dir == "/" || dir == "." {
			return true
		}
	}
}

// pathWithin - путь p совпадает с каталогом dir или лежит внутри него (оба - чистые абсолютные пути)
func pathWithin(p, dir string) bool {
	dir = strings.TrimSuffix(dir, "/")
	return dir == "" || p == dir || strings.HasPrefix(p, dir+"/")
}

// readUserFile читает файл, который может подложить пользователь сервера (authorized_keys в домашнем
// каталоге): только обычный файл на обычной ФС, владелец - root, сам агент или один из owners (как
// требует sshd при StrictModes), не больше st_size и limit байт и не дольше userFileTimeout и ctx.
// Ссылки разыменовываются, как это делает sshd: иначе пользователь спрятал бы ключ от отчета ссылкой.
// Ссылка на /proc/kmsg, FIFO, устройство или файл fuse отвергаются до чтения.
//
// home (относительно корня хоста; пусто - без условия) - файл лежит в домашнем каталоге пользователя
// owners[0], и ссылка из него ведет внутрь этого каталога или на файл, который пользователь прочел бы сам.
// Иначе ссылка на чужой закрытый файл root (/root/.ssh/authorized_keys, ключи другого пользователя)
// показала бы чужие ключи под именем этого пользователя, хотя sshd, который открывает файл с правами
// пользователя, такую ссылку не прочел бы.
//
// Открытие и чтение идут в отдельной горутине с пределом userFileTimeout: если путь все же завис (ФС, о
// которой агент не знает), сбор идет дальше. Пока такая горутина висит, следующие файлы пользователей
// не читаются (userFileStuck): иначе каждый пользователь оставлял бы по зависшему потоку.
func readUserFile(ctx context.Context, p string, limit int64, home string, owners ...uint32) ([]byte, error) {
	if userFileStuck.Load() > 0 {
		return nil, &os.PathError{Op: "open", Path: p, Err: context.DeadlineExceeded}
	}
	ctx, cancel := context.WithTimeout(ctx, userFileTimeout)
	defer cancel()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	var state atomic.Int32 // 0 - идет, 1 - закончилось, 2 - брошено по времени
	go func() {
		data, err := readUserFileNow(p, limit, home, owners)
		if !state.CompareAndSwap(0, 1) {
			userFileStuck.Add(-1)
		}
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		return r.data, r.err
	case <-ctx.Done():
		if state.CompareAndSwap(0, 2) {
			userFileStuck.Add(1)
		}
		return nil, &os.PathError{Op: "read", Path: p, Err: ctx.Err()}
	}
}

// userFileStuck - сколько чтений файлов пользователей брошено по времени и еще не закончилось
var userFileStuck atomic.Int32

func readUserFileNow(p string, limit int64, home string, owners []uint32) ([]byte, error) {
	allowed := append([]uint32{0, uint32(os.Geteuid())}, owners...)
	opt := openOpts{diskOnly: true, owners: allowed}
	if home != "" && len(owners) > 0 {
		opt.user = owners[0]
		// настоящий путь домашнего каталога - тем же проходом: EvalSymlinks (lstat по пути) монтировал
		// домашний каталог на autofs и висел на мертвом NFS
		fd, resolved, _, err := safeOpenPath(mounts, "/", hostPath(home), true, diskPolicy(false))
		if err != nil {
			return nil, err
		}
		unix.Close(fd)
		opt.within = resolved
	}
	f, st, err := openRegularWith(hostPath(p), opt)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n := min(st.Size, limit)
	if n < 0 {
		n = 0
	}
	buf := make([]byte, n)
	m, err := io.ReadFull(io.NewSectionReader(f, 0, n), buf)
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		err = nil // файл укоротили после stat
	}
	return buf[:m], err
}

// readSmall читает файл не больше limit байт: на хосте бывают огромные или
// бесконечные файлы, и коллектор не должен на них зависать. Только обычные файлы (openRegular).
func readSmall(p string, limit int64) ([]byte, error) {
	f, err := openRegular(hostPath(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 0, 4096)
	chunk := make([]byte, 32*1024)
	for int64(len(buf)) < limit {
		n, err := f.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break
		}
	}
	if int64(len(buf)) > limit {
		buf = buf[:limit]
	}
	return buf, nil
}

func readTrim(p string) string {
	b, err := readSmall(p, 64*1024)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func exists(p string) bool {
	_, err := os.Lstat(hostPath(p))
	return err == nil
}

// parseOSRelease разбирает /etc/os-release (KEY="value").
func parseOSRelease(data []byte) OSInfo {
	vals := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[k] = clip(v, 200)
	}
	return OSInfo{
		ID: vals["ID"], IDLike: vals["ID_LIKE"], VersionID: vals["VERSION_ID"],
		VersionCodename: vals["VERSION_CODENAME"], Name: vals["NAME"], PrettyName: vals["PRETTY_NAME"],
	}
}

func utsString(arr [65]byte) string { return unix.ByteSliceToString(arr[:]) }

// Важные для безопасности параметры ядра. Читаем только их, а не весь sysctl.
var sysctlKeys = []string{
	"kernel.randomize_va_space", "kernel.kptr_restrict", "kernel.dmesg_restrict",
	"kernel.yama.ptrace_scope", "kernel.unprivileged_bpf_disabled", "kernel.unprivileged_userns_clone",
	"kernel.kexec_load_disabled", "kernel.perf_event_paranoid", "kernel.sysrq",
	"net.core.bpf_jit_harden", "net.ipv4.ip_forward", "net.ipv4.tcp_syncookies",
	"net.ipv4.conf.all.rp_filter", "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.all.send_redirects",
	"net.ipv4.conf.all.accept_source_route", "net.ipv4.conf.all.log_martians",
	"net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.all.forwarding",
	"fs.protected_hardlinks", "fs.protected_symlinks", "fs.protected_regular", "fs.protected_fifos",
	"fs.suid_dumpable", "user.max_user_namespaces",
}

var watchedMounts = map[string]bool{
	"/": true, "/tmp": true, "/var/tmp": true, "/dev/shm": true, "/home": true,
	"/boot": true, "/var": true, "/var/log": true,
}

func parseMounts(data []byte) []Mount {
	var out []Mount
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || !watchedMounts[f[1]] {
			continue
		}
		out = append(out, Mount{Path: f[1], FSType: f[2], Options: clip(f[3], 300)})
	}
	return out
}

// parseCPUInfo берет модель, микрокод и число логических процессоров.
func parseCPUInfo(data []byte) CPU {
	var cpu CPU
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "processor":
			cpu.Cores++
		case "model name", "Model":
			if cpu.Model == "" {
				cpu.Model = clip(v, 200)
			}
		case "microcode":
			if cpu.Microcode == "" {
				cpu.Microcode = clip(v, 32)
			}
		}
	}
	return cpu
}

func collectHost(r *Report) {
	h := &r.Host
	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		h.Hostname = clip(utsString(uts.Nodename), 255)
		h.Kernel.Release = clip(utsString(uts.Release), 128)
		h.Kernel.Version = clip(utsString(uts.Version), 255)
	} else {
		r.addErr("uname", err)
	}
	h.Arch = runtime.GOARCH
	h.Addresses = hostAddresses()
	if id := readTrim("etc/machine-id"); id != "" {
		// Сам machine-id не передаем: только хэш, чтобы узнавать тот же хост.
		sum := sha256.Sum256([]byte("kaskan:" + id))
		h.MachineID = hex.EncodeToString(sum[:16])
	}
	if data, err := readSmall("etc/os-release", 64*1024); err == nil {
		h.OS = parseOSRelease(data)
	} else if data, err := readSmall("usr/lib/os-release", 64*1024); err == nil {
		h.OS = parseOSRelease(data)
	} else {
		r.addErr("os-release", err)
	}
	if up := readTrim("proc/uptime"); up != "" {
		if f, err := strconv.ParseFloat(strings.Fields(up)[0], 64); err == nil {
			h.UptimeSec = int64(f)
		}
	}
	if data, err := readSmall("proc/cpuinfo", 4<<20); err == nil {
		h.CPU = parseCPUInfo(data)
	}
	if data, err := readSmall("proc/meminfo", 64*1024); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				f := strings.Fields(line)
				if len(f) >= 2 {
					kb, _ := strconv.ParseInt(f[1], 10, 64)
					h.MemoryTotalMB = kb / 1024
				}
			}
		}
	}
	h.CPUVulns = map[string]string{}
	if entries, err := os.ReadDir(hostPath("sys/devices/system/cpu/vulnerabilities")); err == nil {
		for _, e := range entries {
			h.CPUVulns[e.Name()] = clip(readTrim("sys/devices/system/cpu/vulnerabilities/"+e.Name()), 200)
		}
	}
	h.Kernel.Installed = installedKernels()
	h.Kernel.Livepatch = exists("sys/kernel/livepatch") && hasEntries("sys/kernel/livepatch")
	// Debian/Ubuntu: файл появляется, когда обновление требует перезагрузки.
	h.RebootRequired = exists("var/run/reboot-required") || exists("run/reboot-required")
	if pk := readTrim("var/run/reboot-required.pkgs"); pk != "" {
		h.RebootPackages = uniqueSorted(strings.Fields(pk), 50)
	}
	h.AppArmor = readTrim("sys/module/apparmor/parameters/enabled")
	if exists("sys/fs/selinux/enforce") {
		if readTrim("sys/fs/selinux/enforce") == "1" {
			h.SELinux = "enforcing"
		} else {
			h.SELinux = "permissive"
		}
	}
	h.Sysctl = map[string]string{}
	for _, k := range sysctlKeys {
		if v := readTrim("proc/sys/" + strings.ReplaceAll(k, ".", "/")); v != "" {
			h.Sysctl[k] = clip(strings.Join(strings.Fields(v), " "), 100)
		}
	}
	// точки монтирования хоста - как их видит PID 1: в службе свои /tmp (TemporaryFileSystem) и
	// корень только для чтения (ProtectSystem), при сборе по SSH - свой /tmp (tmpsandbox_linux.go)
	if data, err := readSmall("proc/1/mounts", 4<<20); err == nil {
		h.Mounts = parseMounts(data)
	} else if data, err := readSmall("proc/self/mounts", 4<<20); err == nil {
		h.Mounts = parseMounts(data)
	}
	h.Virtualization = detectVirt()
	if link, err := os.Readlink(hostPath("etc/localtime")); err == nil {
		if i := strings.Index(link, "zoneinfo/"); i >= 0 {
			h.Timezone = clip(link[i+len("zoneinfo/"):], 64)
		}
	} else {
		h.Timezone = clip(readTrim("etc/timezone"), 64)
	}
	h.AutoUpdates = autoUpdates()
	h.Kubernetes = detectKubernetes()
	for _, pm := range []string{"usr/bin/dpkg", "usr/bin/rpm", "sbin/apk", "usr/bin/snap", "usr/bin/flatpak"} {
		if exists(pm) {
			h.PackageManagers = append(h.PackageManagers, filepath.Base(pm))
		}
	}
}

// kubeMarks - следы дистрибутивов Kubernetes на узле, по порядку проверки
// (rke2 раньше k3s: оба живут в /var/lib/rancher)
var kubeMarks = []struct{ path, distro string }{
	{"var/lib/k0s", "k0s"},
	{"var/lib/rancher/rke2", "rke2"},
	{"var/lib/rancher/k3s", "k3s"},
	{"var/snap/microk8s", "microk8s"},
	{"etc/kubernetes/admin.conf", "kubeadm"},
}

// detectKubernetes - узел кластера Kubernetes: каталог дистрибутива или запущенный
// kubelet. Только смотрит на файлы и имена процессов, в кластер не ходит.
func detectKubernetes() string {
	for _, m := range kubeMarks {
		if exists(m.path) {
			return m.distro
		}
	}
	entries, err := os.ReadDir(hostPath("proc"))
	if err != nil {
		return ""
	}
	for i, e := range entries {
		if i > 100000 {
			break
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if readTrim("proc/"+e.Name()+"/comm") == "kubelet" {
			return "kubelet"
		}
	}
	return ""
}

func hasEntries(p string) bool {
	entries, err := os.ReadDir(hostPath(p))
	return err == nil && len(entries) > 0
}

// installedKernels - версии ядер, для которых установлены модули. Если среди
// них есть более новое, чем работающее, хосту нужна перезагрузка.
func installedKernels() []string {
	var out []string
	for _, dir := range []string{"lib/modules", "usr/lib/modules"} {
		entries, err := os.ReadDir(hostPath(dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() && exists(dir+"/"+e.Name()+"/modules.dep") {
				out = append(out, clip(e.Name(), 128))
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return uniqueSorted(out, 30)
}

func detectVirt() string {
	if exists(".dockerenv") || exists("run/.containerenv") {
		return "container"
	}
	vendor := strings.ToLower(readTrim("sys/class/dmi/id/sys_vendor") + " " + readTrim("sys/class/dmi/id/product_name"))
	for _, v := range []struct{ needle, name string }{
		{"qemu", "kvm"}, {"kvm", "kvm"}, {"vmware", "vmware"}, {"virtualbox", "virtualbox"},
		{"microsoft", "hyper-v"}, {"xen", "xen"}, {"amazon", "aws"}, {"google", "gce"},
		{"openstack", "openstack"}, {"digitalocean", "kvm"}, {"hetzner", "kvm"},
	} {
		if strings.Contains(vendor, v.needle) {
			return v.name
		}
	}
	if data, err := readSmall("proc/cpuinfo", 1<<20); err == nil && bytes.Contains(data, []byte(" hypervisor")) {
		return "vm"
	}
	return "none"
}

// autoUpdates - включены ли автоматические обновления безопасности.
func autoUpdates() string {
	if data, err := readSmall("etc/apt/apt.conf.d/20auto-upgrades", 64*1024); err == nil {
		if bytes.Contains(data, []byte(`Unattended-Upgrade "1"`)) {
			return "unattended-upgrades"
		}
		return "off"
	}
	if exists("etc/dnf/automatic.conf") {
		return "dnf-automatic"
	}
	if exists("usr/bin/apt-get") {
		return "off"
	}
	return "unknown"
}

func uniqueSorted(in []string, limit int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
