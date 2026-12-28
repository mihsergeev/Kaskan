//go:build linux

package main

// Обход и открытие путей, которые может подменить пользователь сервера или процесс контейнера: домашние
// каталоги, файлы для SBOM, файловая система работающего контейнера. Ядро разбирает путь целиком и
// идет по ссылкам куда угодно, поэтому путь здесь проходится по одному компоненту от дескриптора
// каталога (openat с O_NOFOLLOW), а файл открывается только после проверки типа по O_PATH. Так:
//   - подмена файла на FIFO, ссылку на /dev/* или на чужой каталог после проверки не срабатывает:
//     открывается тот inode, который проверен, и только обычный файл;
//   - точки autofs не монтируются: stat с AT_NO_AUTOMOUNT, внутрь каталога autofs агент заходит только
//     к уже смонтированному (по /proc/self/mountinfo), O_DIRECTORY на точку autofs не открывается;
//   - в сетевые и виртуальные ФС агент не заходит, если они запрещены: тип ФС следующего компонента
//     известен по mountinfo до обращения к нему, stat идет с AT_STATX_DONT_SYNC (атрибуты из кэша,
//     без запроса к серверу мертвого NFS или зависшей fuse).
// Работает на любом ядре с O_PATH (2.6.39+) и под фильтром системных вызовов службы: только openat,
// statx (нет - fstatat), getdents64, readlinkat, fstatfs. openat2 с RESOLVE_BENEATH дал бы то же для
// пути без ссылок, но его нет до 5.6 и он неизвестен фильтру systemd до 247 (там EPERM), а ссылки
// домашних каталогов агент проходит сам, как sshd.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

var (
	// errAutomount - путь идет через точку autofs, которая не смонтирована: обращение смонтировало бы ее
	errAutomount = &wrappedErr{msg: "automount point that is not mounted", base: errSpecialFS}
	// errFSChanged - объект пути сменился между stat и открытием
	errFSChanged = errors.New("file changed while it was being opened")
)

type wrappedErr struct {
	msg  string
	base error
}

func (e *wrappedErr) Error() string { return e.msg }
func (e *wrappedErr) Unwrap() error { return e.base }

// fileStat - то, что агенту нужно из stat
type fileStat struct {
	dev, ino uint64
	mnt      uint64 // id монтирования (statx STATX_MNT_ID, Linux 5.8+); 0 - неизвестен
	mode     uint32
	uid, gid uint32
	size     int64
	mtime    time.Time
}

func (s *fileStat) typ() uint32 { return s.mode & unix.S_IFMT }

// statxMissing - statx нет (ядро до 4.11) или его запрещает фильтр системных вызовов: дальше fstatat
var statxMissing atomic.Bool

const statxMntID = 0x1000 // STATX_MNT_ID

// statAt - lstat имени в каталоге dirfd (name == "" - самого dirfd) без автомонтирования и, где ядро
// умеет, без обращения к серверу сетевой ФС или fuse за свежими атрибутами
func statAt(dirfd int, name string, st *fileStat) error {
	flags := unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT
	if name == "" {
		flags |= unix.AT_EMPTY_PATH
	}
	if !statxMissing.Load() {
		var sx unix.Statx_t
		err := unix.Statx(dirfd, name, flags|unix.AT_STATX_DONT_SYNC, unix.STATX_BASIC_STATS|statxMntID, &sx)
		if err == nil {
			*st = fileStat{
				dev: unix.Mkdev(sx.Dev_major, sx.Dev_minor), ino: sx.Ino, mode: uint32(sx.Mode),
				uid: sx.Uid, gid: sx.Gid, size: int64(sx.Size),
				mtime: time.Unix(sx.Mtime.Sec, int64(sx.Mtime.Nsec)),
			}
			if sx.Mask&statxMntID != 0 {
				st.mnt = sx.Mnt_id
			}
			return nil
		}
		if !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
			return err
		}
		statxMissing.Store(true)
	}
	var s unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &s, flags); err != nil {
		return err
	}
	*st = fileStat{
		dev: uint64(s.Dev), ino: uint64(s.Ino), mode: s.Mode, uid: s.Uid, gid: s.Gid,
		size: s.Size, mtime: time.Unix(s.Mtim.Unix()),
	}
	return nil
}

// --- таблица монтирования ---

type mountEntry struct {
	id     uint64
	dev    uint64
	point  string
	fstype string
}

type mountTable struct {
	byID    map[uint64]*mountEntry
	byPoint map[string]*mountEntry // верхнее монтирование в этой точке
	byDev   map[uint64]*mountEntry
}

// parseMountinfo разбирает /proc/self/mountinfo:
// 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
func parseMountinfo(data []byte) *mountTable {
	t := &mountTable{byID: map[uint64]*mountEntry{}, byPoint: map[string]*mountEntry{}, byDev: map[uint64]*mountEntry{}}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if len(f) < 5 || sep < 0 || sep+1 >= len(f) {
			continue
		}
		id, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			continue
		}
		majS, minS, ok := strings.Cut(f[2], ":")
		if !ok {
			continue
		}
		ma, err1 := strconv.ParseUint(majS, 10, 32)
		mi, err2 := strconv.ParseUint(minS, 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		e := &mountEntry{id: id, dev: unix.Mkdev(uint32(ma), uint32(mi)), point: unescapeMountPath(f[4]), fstype: f[sep+1]}
		t.byID[id] = e
		// монтирования в mountinfo идут по порядку: позднее в той же точке лежит сверху
		t.byPoint[e.point] = e
		if _, seen := t.byDev[e.dev]; !seen {
			t.byDev[e.dev] = e
		}
	}
	return t
}

// containing - монтирование, в котором лежит путь p (самая длинная точка-префикс)
func (t *mountTable) containing(p string) *mountEntry {
	for q := p; ; q = path.Dir(q) {
		if e := t.byPoint[q]; e != nil {
			return e
		}
		if q == "/" || q == "." {
			return nil
		}
	}
}

// mountGuard - таблица монтирования агента: читается из /proc/self/mountinfo, перечитывается, если встретилось
// незнакомое монтирование, и раз в минуту (служба работает неделями, а монтирования меняются)
type mountGuard struct {
	mu     sync.Mutex
	table  *mountTable
	loaded time.Time
	read   func() ([]byte, error)
}

var mounts = &mountGuard{read: func() ([]byte, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	_, err = buf.ReadFrom(&limitedReader{f, 16 << 20})
	return buf.Bytes(), err
}}

type limitedReader struct {
	f *os.File
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("mountinfo too large")
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.f.Read(p)
	l.n -= int64(n)
	return n, err
}

// tableLocked - таблица не старше maxAge (под g.mu)
func (g *mountGuard) tableLocked(maxAge time.Duration) *mountTable {
	if g.table == nil || time.Since(g.loaded) > maxAge {
		data, err := g.read()
		if err == nil || g.table == nil {
			g.table = parseMountinfo(data)
		}
		g.loaded = time.Now()
	}
	return g.table
}

// at - тип ФС, смонтированной ровно в точке p (верхнее монтирование); ok=false - точки монтирования нет.
// fresh - таблица не старше секунды: по ней решается, смонтирован ли каталог внутри autofs
func (g *mountGuard) at(p string, fresh bool) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	age := time.Minute
	if fresh {
		age = time.Second
	}
	if e := g.tableLocked(age).byPoint[p]; e != nil {
		return e.fstype, true
	}
	return "", false
}

// typeOf - тип ФС объекта p со stat st: по id монтирования из statx, иначе по точке монтирования и устройству.
// ok=false - монтирование не нашлось (подтом btrfs: другое устройство, но та же ФС, что у родителя).
// Не нашлось в таблице - она перечитывается
func (g *mountGuard) typeOf(p string, st *fileStat) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, age := range []time.Duration{time.Minute, 0} {
		t := g.tableLocked(age)
		if e := t.byID[st.mnt]; st.mnt != 0 && e != nil {
			return e.fstype, true
		}
		if e := t.byPoint[p]; e != nil {
			return e.fstype, true
		}
		if e := t.byDev[st.dev]; e != nil {
			return e.fstype, true
		}
	}
	return "", false
}

// rootType - тип ФС, в которой лежит каталог p со stat st (корень обхода)
func (g *mountGuard) rootType(p string, st *fileStat) string {
	if t, ok := g.typeOf(p, st); ok {
		return t
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.tableLocked(time.Minute).containing(p); e != nil {
		return e.fstype
	}
	return ""
}

// networkFSNames - сетевые и кластерные ФС по mountinfo (имена, а не магические числа statfs: до обращения к ФС
// известно только имя)
var networkFSNames = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "9p": true, "afs": true,
	"ceph": true, "glusterfs": true, "lustre": true, "coda": true, "ncpfs": true, "ncp": true,
	"sshfs": true, "davfs": true, "s3fs": true, "gfs2": true, "ocfs2": true, "beegfs": true, "orangefs": true,
}

// fsPolicy - можно ли заходить в ФС этого типа
type fsPolicy struct {
	allowNetwork bool
	sbom         bool // обход для SBOM: те же типы, что исключает mountExcludes
	autofs       bool // в каталог autofs заходить можно, но только к уже смонтированному внутри
}

// ok: в fuse (ее сервер - процесс любого пользователя) и в сетевые ФС поиск имени ждет их сервер, поэтому туда
// не заходим вовсе. Виртуальные (proc, sysfs) проходить можно: поиск имени там не висит, а файл с них
// отвергает checkFS до чтения
func (p fsPolicy) ok(fstype string) bool {
	if fstype == "autofs" {
		return p.autofs
	}
	if strings.HasPrefix(fstype, "fuse") {
		return false
	}
	if p.sbom {
		return !skipFSTypes[fstype]
	}
	return !networkFSNames[fstype] || p.allowNetwork
}

// diskPolicy - файлы, которые может подложить пользователь (openOpts.diskOnly)
func diskPolicy(allowNetwork bool) fsPolicy {
	return fsPolicy{allowNetwork: allowNetwork, autofs: true}
}

var sbomPolicy = fsPolicy{sbom: true}

// --- путь по одному компоненту ---

type rdir struct {
	fd     int
	path   string
	st     fileStat
	fstype string
}

// safeOpenPath открывает путь rel внутри root как O_PATH, проходя его по одному компоненту от root (ведущая
// косая не важна: путь всегда от root). follow - ссылки разыменовываются (не больше 40), абсолютные - от root,
// иначе любая ссылка - ELOOP. Возвращает дескриптор (закрывает вызывающий), настоящий путь и stat объекта.
// Ничего не открывает на чтение, поэтому FIFO, устройства и файлы fuse не трогаются.
func safeOpenPath(g *mountGuard, root, rel string, follow bool, pol fsPolicy) (int, string, *fileStat, error) {
	perr := func(err error) error { return &os.PathError{Op: "open", Path: path.Join(root, rel), Err: err} }
	root = path.Clean(root)
	rootfd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", nil, perr(err)
	}
	stack := []rdir{{fd: rootfd, path: root}}
	defer func() {
		for _, d := range stack {
			if d.fd >= 0 {
				unix.Close(d.fd)
			}
		}
	}()
	if err := statAt(rootfd, "", &stack[0].st); err != nil {
		return -1, "", nil, perr(err)
	}
	stack[0].fstype = g.rootType(root, &stack[0].st)
	parts := strings.Split(rel, "/")
	links := 0
	for len(parts) > 0 {
		name := parts[0]
		parts = parts[1:]
		cur := &stack[len(stack)-1]
		if cur.st.typ() != unix.S_IFDIR {
			return -1, "", nil, perr(unix.ENOTDIR)
		}
		switch name {
		case "", ".":
			continue
		case "..":
			if len(stack) > 1 {
				unix.Close(cur.fd)
				stack = stack[:len(stack)-1]
			}
			continue
		}
		child := path.Join(cur.path, name)
		// монтирование в child видно по таблице до обращения к нему: в запрещенную ФС не заходим вовсе
		fstype, isMount := g.at(child, cur.fstype == "autofs")
		if isMount && !pol.ok(fstype) {
			return -1, "", nil, perr(errSpecialFS)
		}
		// поиск имени в каталоге autofs монтирует его, если оно еще не смонтировано
		if cur.fstype == "autofs" && !isMount {
			return -1, "", nil, perr(errAutomount)
		}
		fd, err := unix.Openat(cur.fd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, "", nil, perr(err)
		}
		next := rdir{fd: fd, path: child, fstype: cur.fstype}
		if err := statAt(fd, "", &next.st); err != nil {
			unix.Close(fd)
			return -1, "", nil, perr(err)
		}
		if isMount {
			next.fstype = fstype
		} else if crossed(&cur.st, &next.st) {
			if t, ok := g.typeOf(child, &next.st); ok {
				if !pol.ok(t) {
					unix.Close(fd)
					return -1, "", nil, perr(errSpecialFS)
				}
				next.fstype = t
			}
		}
		if next.st.typ() == unix.S_IFLNK {
			target, err := readlinkAt(fd, "")
			unix.Close(fd)
			if err != nil {
				return -1, "", nil, perr(err)
			}
			if links++; !follow || links > 40 {
				return -1, "", nil, perr(unix.ELOOP)
			}
			if strings.HasPrefix(target, "/") {
				for len(stack) > 1 {
					unix.Close(stack[len(stack)-1].fd)
					stack = stack[:len(stack)-1]
				}
			}
			parts = append(strings.Split(target, "/"), parts...)
			continue
		}
		stack = append(stack, next)
	}
	top := stack[len(stack)-1]
	stack[len(stack)-1].fd = -1
	return top.fd, top.path, &top.st, nil
}

// crossed - b лежит на другом монтировании или устройстве, чем a
func crossed(a, b *fileStat) bool {
	if a.mnt != 0 && b.mnt != 0 {
		return a.mnt != b.mnt
	}
	return a.dev != b.dev
}

// reopenRegular открывает на чтение O_PATH-дескриптор pathfd (тот же inode, без нового разбора пути) и
// проверяет, что это обычный файл с тем же устройством и inode, что в want (nil - без сверки)
func reopenRegular(pathfd int, want *fileStat) (*os.File, error) {
	var st fileStat
	if err := statAt(pathfd, "", &st); err != nil {
		return nil, err
	}
	if st.typ() != unix.S_IFREG {
		return nil, errNotRegular
	}
	if want != nil && (st.dev != want.dev || st.ino != want.ino) {
		return nil, errFSChanged
	}
	f, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(pathfd), os.O_RDONLY, 0)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, err
	}
	return f, nil
}

// --- обход каталога ---

// walkEntry - запись каталога при обходе safeWalkDir (fs.DirEntry). dirfd и stat годятся только внутри
// вызова функции обхода
type walkEntry struct {
	name  string
	typ   fs.FileMode
	dirfd int
	st    *fileStat
	err   error
}

func (e *walkEntry) Name() string      { return e.name }
func (e *walkEntry) IsDir() bool       { return e.typ == fs.ModeDir }
func (e *walkEntry) Type() fs.FileMode { return e.typ }
func (e *walkEntry) Info() (fs.FileInfo, error) {
	st, err := e.stat()
	if err != nil {
		return nil, err
	}
	return &statInfo{name: e.name, st: *st}, nil
}

// stat - lstat записи без автомонтирования (один раз)
func (e *walkEntry) stat() (*fileStat, error) {
	if e.st == nil && e.err == nil {
		var st fileStat
		if e.err = statAt(e.dirfd, e.name, &st); e.err == nil {
			e.st = &st
		}
	}
	return e.st, e.err
}

// statInfo - fs.FileInfo по fileStat. Sys - *syscall.Stat_t: из него Syft берет владельца файла
type statInfo struct {
	name string
	st   fileStat
}

func (i *statInfo) Name() string       { return i.name }
func (i *statInfo) Size() int64        { return i.st.size }
func (i *statInfo) Mode() fs.FileMode  { return unixFileMode(i.st.mode) }
func (i *statInfo) ModTime() time.Time { return i.st.mtime }
func (i *statInfo) IsDir() bool        { return i.st.typ() == unix.S_IFDIR }
func (i *statInfo) Sys() any {
	return &syscall.Stat_t{Dev: i.st.dev, Ino: i.st.ino, Mode: i.st.mode, Uid: i.st.uid, Gid: i.st.gid, Size: i.st.size}
}

// unixFileMode - st_mode в fs.FileMode, как os.Lstat
func unixFileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	if m&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if m&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

var errSkippedFS = &wrappedErr{msg: "directory on a filesystem that is not scanned", base: errSpecialFS}

// safeWalkDir - filepath.WalkDir без гонок с подменой: каталоги открываются от дескриптора родителя
// (O_DIRECTORY|O_NOFOLLOW - не ссылка, не FIFO, не устройство) и сверяются со своим stat, записи читаются
// getdents64 (тип без stat). В каталог на ФС, которую pol запрещает (по mountinfo и id монтирования из statx),
// обход не заходит, точки autofs не трогает. Не зашел в каталог - fn вызывается второй раз с ошибкой, как у
// WalkDir при ошибке чтения. Порядок, SkipDir и SkipAll - как у WalkDir. Пути - root + "/" + имена.
func safeWalkDir(ctx context.Context, g *mountGuard, root string, pol fsPolicy, fn func(p string, d fs.DirEntry, err error) error) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		err = fn(root, nil, &os.PathError{Op: "open", Path: root, Err: err})
		if errors.Is(err, fs.SkipDir) || errors.Is(err, fs.SkipAll) {
			return nil
		}
		return err
	}
	defer unix.Close(fd)
	var st fileStat
	if err := statAt(fd, "", &st); err != nil {
		return &os.PathError{Op: "stat", Path: root, Err: err}
	}
	real, err := realPathOfFd(fd)
	if err != nil || !strings.HasPrefix(real, "/") {
		real = path.Clean(root)
	}
	w := &safeWalker{ctx: ctx, g: g, pol: pol, fn: fn}
	d := &walkEntry{name: path.Base(root), typ: fs.ModeDir, st: &st}
	switch err := fn(root, d, nil); {
	case errors.Is(err, fs.SkipDir) || errors.Is(err, fs.SkipAll):
		return nil
	case err != nil:
		return err
	}
	err = w.walk(fd, strings.TrimSuffix(root, "/"), strings.TrimSuffix(real, "/"), &st, g.rootType(real, &st), d)
	if errors.Is(err, fs.SkipAll) || errors.Is(err, fs.SkipDir) {
		return nil
	}
	return err
}

// safeWalkHook - для тестов: вызывается перед открытием каталога при обходе
var safeWalkHook func(p string)

type safeWalker struct {
	ctx context.Context
	g   *mountGuard
	pol fsPolicy
	fn  func(p string, d fs.DirEntry, err error) error
}

func (w *safeWalker) walk(fd int, p, real string, st *fileStat, fstype string, self *walkEntry) error {
	entries, err := readDirents(fd)
	if err != nil {
		if err := w.fn(p, self, &os.PathError{Op: "readdirent", Path: p, Err: err}); err != nil {
			if errors.Is(err, fs.SkipDir) {
				return nil
			}
			return err
		}
	}
	for i := range entries {
		e := &entries[i]
		e.dirfd = fd
		child := p + "/" + e.name
		if e.typ == fs.ModeIrregular { // DT_UNKNOWN: тип по lstat
			if s, err := e.stat(); err == nil {
				e.typ = unixFileMode(s.mode).Type()
			}
		}
		err := w.fn(child, e, nil)
		if errors.Is(err, fs.SkipDir) {
			if e.IsDir() {
				continue
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !e.IsDir() {
			continue
		}
		cfd, cst, ctype, err := w.enter(fd, e, child, real+"/"+e.name, st, fstype)
		if err != nil {
			if err := w.fn(child, e, &os.PathError{Op: "open", Path: child, Err: err}); err != nil && !errors.Is(err, fs.SkipDir) {
				return err
			}
			continue
		}
		err = w.walk(cfd, child, real+"/"+e.name, cst, ctype, e)
		unix.Close(cfd)
		if err != nil {
			return err
		}
	}
	return nil
}

// enter открывает подкаталог e, если в него можно зайти
func (w *safeWalker) enter(fd int, e *walkEntry, child, real string, parent *fileStat, fstype string) (int, *fileStat, string, error) {
	t, isMount := w.g.at(real, false)
	if isMount && !w.pol.ok(t) {
		return -1, nil, "", errSkippedFS
	}
	if fstype == "autofs" {
		return -1, nil, "", errAutomount
	}
	st, err := e.stat()
	if err != nil {
		return -1, nil, "", err
	}
	if st.typ() != unix.S_IFDIR {
		return -1, nil, "", errFSChanged
	}
	ctype := fstype
	if isMount {
		ctype = t
	} else if crossed(parent, st) {
		if t, ok := w.g.typeOf(real, st); ok {
			if !w.pol.ok(t) {
				return -1, nil, "", errSkippedFS
			}
			ctype = t
		}
	}
	if safeWalkHook != nil {
		safeWalkHook(child)
	}
	cfd, err := unix.Openat(fd, e.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, nil, "", err
	}
	var now fileStat
	if err := statAt(cfd, "", &now); err != nil || now.dev != st.dev || now.ino != st.ino {
		unix.Close(cfd)
		return -1, nil, "", errFSChanged
	}
	return cfd, st, ctype, nil
}

// readDirents читает каталог getdents64: имена и тип из d_type, по имени
func readDirents(fd int) ([]walkEntry, error) {
	var out []walkEntry
	buf := make([]byte, 32*1024)
	for {
		n, err := unix.Getdents(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return out, err
		}
		if n <= 0 {
			break
		}
		for off := 0; off+19 <= n; {
			// struct linux_dirent64 { u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }
			reclen := int(*(*uint16)(unsafe.Pointer(&buf[off+16])))
			if reclen < 19 || off+reclen > n {
				break
			}
			dtype := buf[off+18]
			name := buf[off+19 : off+reclen]
			if i := bytes.IndexByte(name, 0); i >= 0 {
				name = name[:i]
			}
			off += reclen
			if s := string(name); s != "." && s != ".." && s != "" {
				out = append(out, walkEntry{name: s, typ: direntType(dtype), dirfd: -1})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

func direntType(t uint8) fs.FileMode {
	switch t {
	case unix.DT_DIR:
		return fs.ModeDir
	case unix.DT_LNK:
		return fs.ModeSymlink
	case unix.DT_REG:
		return 0
	case unix.DT_FIFO:
		return fs.ModeNamedPipe
	case unix.DT_SOCK:
		return fs.ModeSocket
	case unix.DT_CHR:
		return fs.ModeDevice | fs.ModeCharDevice
	case unix.DT_BLK:
		return fs.ModeDevice
	}
	return fs.ModeIrregular
}

func realPathOfFd(fd int) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
}
