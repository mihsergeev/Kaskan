//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"golang.org/x/sys/unix"
)

// lowerPriority - сбор не должен мешать рабочей нагрузке хоста: минимальный
// приоритет CPU и диска, одно ядро, мягкий предел памяти. Действует на весь процесс,
// в том числе на горутины Syft при SBOM хоста и образов: GOMAXPROCS, заданный явно,
// Go не пересчитывает по cgroup, а каталогизаторы Syft идут последовательно
// (WithParallelism(1) в sbomConfig, одна и та же для хоста и образов).
//
// Предел кучи - по MemoryMax службы (memlimit.go), бюджет файлов Syft - под этот предел: при
// MemoryMax=1G это 384 МБ и 150 тыс. файлов. Раньше бюджет был 250 тыс. файлов при том же
// пределе: индекс Syft (около 2 КБ на файл) не помещался в 384 МБ, сборщик мусора работал без
// остановки, а в cgroup службы набегал 1 ГБ.
func lowerPriority() {
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(50)
	_, env := os.LookupEnv("GOMEMLIMIT")
	limit := agentMemLimit(env, debug.SetMemoryLimit(-1), cgroupMemoryMax())
	debug.SetMemoryLimit(limit)
	sbomFileBudget = sbomBudgetFor(limit)
	_ = unix.Setpriority(unix.PRIO_PROCESS, 0, 19)
	const ioprioClassIdle = 3
	const ioprioWhoProcess = 1
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, 0, uintptr(ioprioClassIdle<<13))
}

// collect собирает отчет. Ошибки отдельных разделов попадают в Errors,
// а не прерывают сбор: неполный отчет полезнее, чем никакого.
func collect(ctx context.Context, opt collectOptions) *Report {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	r := &Report{
		Schema:      SchemaVersion,
		Agent:       AgentInfo{Version: version, Mode: opt.Mode, Euid: os.Geteuid()},
		CollectedAt: start.UTC(),
		Packages:    []Package{},
		Listening:   []Listener{},
		Services:    []string{},
		Errors:      []string{},
		Host: Host{
			CPUVulns: map[string]string{}, Sysctl: map[string]string{}, Mounts: []Mount{},
			RebootPackages: []string{}, PackageManagers: []string{}, Kernel: Kernel{Installed: []string{}},
		},
		Docker: Docker{Containers: []Container{}, Images: []ImageSBOM{}},
		Hardening: Hardening{Files: []FileStat{}, LoginDefs: map[string]string{}, PwQuality: map[string]string{},
			DisabledModules: []string{}, LoadedModules: []string{}},
		Users: Users{
			Accounts: []Account{}, SudoNopasswd: []SudoRule{}, AuthorizedKeys: []AuthorizedKey{},
			PrivilegedGroups: map[string][]string{},
		},
	}
	sbomTmpFull.Store(0)
	if r.Agent.Euid != 0 {
		r.addErr("privileges", fmt.Errorf("running as uid %d: shadow, sudoers and sshd -T need root", r.Agent.Euid))
	}
	total := 11
	if !opt.NoSBOM {
		total += 4
	}
	done := 0
	step := func(name string, fn func()) {
		done++
		if opt.Progress != nil {
			opt.Progress(done, total, name)
		}
		defer func() {
			if p := recover(); p != nil {
				r.addErr(name, fmt.Errorf("panic: %v", p))
			}
		}()
		fn()
	}
	step("host", func() { collectHost(r) })
	step("packages", func() { collectPackages(ctx, r) })
	step("ssh", func() { collectSSH(ctx, r) })
	step("users", func() { collectUsers(ctx, r) })
	step("listening", func() { collectListening(r, uidNames(r)) })
	step("services", func() { collectServices(ctx, r) })
	step("firewall", func() { collectFirewall(ctx, r) })
	step("hardening", func() { collectHardening(r) })
	var images []imageRoot
	maxImages := imageLimit(opt.MaxImages)
	step("docker", func() { images = collectDockerImages(ctx, r, opt.KnownImages, maxImages) })
	// образы Kubernetes на containerd - после образов Docker, в оставшиеся места отчета
	step("containerd", func() { images = append(images, collectCRI(r, opt.KnownImages, maxImages-len(images))...) })
	limitBuilds(images, maxImageSBOMs)
	step("firewall ports", func() { collectFirewallPorts(r) })
	if !opt.NoSBOM {
		// SBOM - самая долгая часть; оставляем запас на образы и отправку отчета.
		// Образам с SBOM из панели время не нужно.
		budget := sbomReserve(uncachedImages(images), opt.Timeout)
		sctx, scancel := context.WithDeadline(ctx, deadlineMinus(ctx, budget))
		step("sbom", func() { collectSBOM(sctx, r) })
		scancel()
		// владельцы путей SBOM: только чтение списков dpkg, до 30 секунд (owners.go)
		step("file owners", func() { collectFileOwners(ctx, r) })
		// целостность пакетов-владельцев (MD5 против md5sums, до 45 секунд) и SHA-256 и buildinfo
		// бинарников (до 60 секунд): только чтение файлов, provenance.go. Запас образов не трогают
		pctx, pcancel := context.WithDeadline(ctx, deadlineMinus(ctx, budget-20*time.Second))
		step("file integrity", func() { collectFileIntegrity(pctx, r) })
		step("binaries", func() { collectBinaries(pctx, r) })
		pcancel()
		step("image sbom", func() { collectImageSBOMs(ctx, r, images) })
	}
	if note := tmpNote(); note != "" && !opt.NoSBOM {
		r.addErr("tmp", errors.New(note))
	}
	r.DurationMs = time.Since(start).Milliseconds()
	return r
}

// sbomReserve - сколько времени сбора оставить после SBOM хоста: 20 секунд на отправку и по 45 секунд на
// каждый образ без SBOM в панели, но на образы не больше трети времени сбора. SBOM хоста важнее: на
// сервере Kubernetes 15 образов забирали бы ~11 минут из 15 и SBOM хоста не успевал. Образы, которым
// не хватило времени, идут в отчет без SBOM и строятся в следующие сборы (кэш панели растет).
func sbomReserve(images int, timeout time.Duration) time.Duration {
	return 20*time.Second + min(time.Duration(images)*45*time.Second, timeout/3)
}

// imageLimit - предел образов в отчете: не меньше maxImageSBOMs (это принимает любая панель) и
// не больше maxReportImages.
func imageLimit(panel int) int {
	return min(max(panel, maxImageSBOMs), maxReportImages)
}

func deadlineMinus(ctx context.Context, d time.Duration) time.Time {
	dl, ok := ctx.Deadline()
	if !ok {
		return time.Now().Add(time.Hour)
	}
	if t := dl.Add(-d); t.After(time.Now()) {
		return t
	}
	return dl
}
