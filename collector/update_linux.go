//go:build linux

package main

// Самообновление на Linux: пути install.sh, службы systemd (агент и узлы проверки), подмена бинарника
// rename поверх штатного. Общий порядок проверки и установки - update.go.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Пути установки (install.sh). Тесты подставляют свои каталоги.
var (
	libexecDir     = "/usr/local/libexec/kaskan"
	updateStateDir = "/var/lib/kaskan"
	agentUnit      = "kaskan-agent.service"
	agentUnitFile  = "/etc/systemd/system/kaskan-agent.service"
	// узлы проверки (kaskan-agent probe) работают на том же бинарнике: после обновления
	// перезапускаются и они. probeUnit - прежняя одиночная служба (до узлов нескольких
	// панелей), экземпляры kaskan-probe@<имя> - по конфигам probeConfDir/probe-<имя>.conf
	probeUnit         = "kaskan-probe.service"
	probeUnitFile     = "/etc/systemd/system/kaskan-probe.service"
	probeTemplateFile = "/etc/systemd/system/kaskan-probe@.service"
	probeConfDir      = "/etc/kaskan"
	updateTimer       = "/etc/systemd/system/kaskan-agent-update.timer"
)

// probeInstanceRe - имя экземпляра узла (install.sh probe_instance: [a-z0-9-], до 24 знаков)
var probeInstanceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

// Файлы рядом с бинарником
const (
	agentBinName    = "kaskan-agent"
	versionFileName = "version"
)

// updateManifestFiles - манифест и подпись сборок Linux
func updateManifestFiles() (string, string) { return "manifest.txt", "manifest.sig" }

func parseUpdateManifest(data []byte) (releaseManifest, error) { return parseManifest(data) }

// manifestArtifact - строка манифеста для arch апдейтера: на Linux та же (amd64, arm64)
func manifestArtifact(arch string) string { return arch }

// syncDir - rename переживает сбой питания, только когда записан сам каталог
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// renameDurable - rename поверх; на диск его доводит syncDir каталога
func renameDurable(from, to string) error { return os.Rename(from, to) }

// ---------------------------------------------------------------- служба

type systemdService struct {
	unit, unitFile, bin string
}

// systemctl - путь к systemctl в системных каталогах (findTool), а не по PATH: `kaskan-agent update` руками
// запускают из оболочки root, и PATH мог бы подсунуть чужой systemctl. Без systemctl - "" (службы нет)
func systemctl() string {
	p, err := findTool("systemctl")
	if err != nil {
		return ""
	}
	return p
}

// systemctlCmd - systemctl с минимальным окружением
func systemctlCmd(args ...string) *exec.Cmd {
	cmd := exec.Command(systemctl(), args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd
}

func (s systemdService) Present() bool {
	if _, err := os.Stat(s.unitFile); err != nil {
		return false
	}
	return systemctl() != ""
}

func (s systemdService) Active() bool {
	return s.Present() && systemctlCmd("is-active", "--quiet", s.unit).Run() == nil
}

func (s systemdService) Restart() error {
	if out, err := systemctlCmd("restart", s.unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %v %s", s.unit, err, clip(strings.TrimSpace(string(out)), 200))
	}
	return nil
}

func (s systemdService) show() (map[string]string, error) {
	out, err := systemctlCmd("show", "-p", "ActiveState", "-p", "SubState", "-p", "MainPID",
		"-p", "NRestarts", s.unit).Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl show %s: %v", s.unit, err)
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			props[k] = v
		}
	}
	return props, nil
}

func (s systemdService) WaitHealthy(ctx context.Context, d time.Duration) error {
	return s.waitHealthy(ctx, d, s.show, os.Readlink)
}

func (s systemdService) waitHealthy(ctx context.Context, d time.Duration,
	show func() (map[string]string, error), readlink func(string) (string, error),
) error {
	first, err := show()
	if err != nil {
		return err
	}
	check := func(p map[string]string) error {
		if p["ActiveState"] != "active" || p["SubState"] != "running" {
			return fmt.Errorf("service is %s (%s)", p["ActiveState"], p["SubState"])
		}
		if p["MainPID"] != first["MainPID"] || p["MainPID"] == "0" || p["NRestarts"] != first["NRestarts"] {
			return errors.New("service restarted")
		}
		return nil
	}
	if err := check(first); err != nil {
		return err
	}
	// Type=simple может сообщить active/running, пока MainPID еще выполняет
	// systemd-executor. Даем этому же процессу время выполнить exec агента.
	const executor = "/usr/lib/systemd/systemd-executor"
	procExe := "/proc/" + first["MainPID"] + "/exe"
	exe, err := readlink(procExe)
	startupDeadline := time.Now().Add(3 * time.Second)
	for err == nil && exe == executor {
		remaining := time.Until(startupDeadline)
		if remaining <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(100*time.Millisecond, remaining)):
		}
		if !time.Now().Before(startupDeadline) {
			break
		}
		p, err := show()
		if err != nil {
			return err
		}
		if err := check(p); err != nil {
			return err
		}
		exe, err = readlink(procExe)
		if err != nil {
			return fmt.Errorf("cannot confirm service executable after systemd-executor: %w", err)
		}
	}
	// При обычном запуске ссылка может быть недоступна без CAP_SYS_PTRACE.
	if err == nil && exe != s.bin {
		return fmt.Errorf("service runs %s, not %s", exe, s.bin)
	}
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(3*time.Second, time.Until(deadline))):
		}
		p, err := show()
		if err != nil {
			return err
		}
		if err := check(p); err != nil {
			return err
		}
	}
	return nil
}

// serviceGroup - службы на одном бинарнике (агент и узел проверки). Active запоминает,
// какие из них работали: Restart и WaitHealthy касаются только их, остановленную владельцем
// службу обновление не запускает. Если Active не спрашивали (откат после прерванной
// проверки), перезапускаются все установленные.
type serviceGroup struct {
	members []serviceManager
	active  []serviceManager
}

func (g *serviceGroup) Present() bool {
	for _, m := range g.members {
		if m.Present() {
			return true
		}
	}
	return false
}

func (g *serviceGroup) Active() bool {
	g.active = nil
	for _, m := range g.members {
		if m.Active() {
			g.active = append(g.active, m)
		}
	}
	return len(g.active) > 0
}

func (g *serviceGroup) targets() []serviceManager {
	if len(g.active) > 0 {
		return g.active
	}
	var out []serviceManager
	for _, m := range g.members {
		if m.Present() {
			out = append(out, m)
		}
	}
	return out
}

func (g *serviceGroup) Restart() error {
	var errs []error
	for _, m := range g.targets() {
		if err := m.Restart(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (g *serviceGroup) WaitHealthy(ctx context.Context, d time.Duration) error {
	list := g.targets()
	errs := make([]error, len(list))
	var wg sync.WaitGroup
	for i, m := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = m.WaitHealthy(ctx, d)
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// probeInstances - экземпляры узлов проверки по конфигам dir/probe-<имя>.conf, по алфавиту.
// Прежний одиночный probe.conf и файлы с чужими именами - не экземпляры.
func probeInstances(dir string) []string {
	matches, _ := filepath.Glob(filepath.Join(dir, "probe-*.conf"))
	var out []string
	for _, m := range matches {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(m), "probe-"), ".conf")
		if probeInstanceRe.MatchString(name) {
			out = append(out, name)
		}
	}
	return out
}

// binServices - службы на бинарнике bin: агент, прежний одиночный узел и экземпляры узлов.
// Экземпляр «установлен», когда есть шаблон службы и его конфиг; работает ли он - Active.
func binServices(bin string) []serviceManager {
	out := []serviceManager{
		systemdService{unit: agentUnit, unitFile: agentUnitFile, bin: bin},
		systemdService{unit: probeUnit, unitFile: probeUnitFile, bin: bin},
	}
	for _, name := range probeInstances(probeConfDir) {
		out = append(out, systemdService{unit: "kaskan-probe@" + name + ".service", unitFile: probeTemplateFile, bin: bin})
	}
	return out
}

func newUpdater(panelURL string) (*updater, error) {
	u, err := checkPanelURL(panelURL)
	if err != nil {
		return nil, err
	}
	return &updater{
		base: u, http: newHTTPClient(nil, u.Hostname()), keys: trustedKeys, arch: runtime.GOARCH,
		dir: libexecDir, stateDir: updateStateDir,
		svc:    &serviceGroup{members: binServices(filepath.Join(libexecDir, "kaskan-agent"))},
		health: healthWait, now: time.Now, runVersion: execVersion, logf: log.Printf,
		idle: waitAgentIdle,
	}, nil
}

// execVersion - `path version`: новая сборка запускается и называет свою версию
func execVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(line), nil
}

// Файл released рядом с бинарником: SHA-256 установленной сборки и дата ее выпуска из
// подписанного манифеста. Пишут установщик (install_binary) и обновление (swap); файл про
// другую сборку (хэш не совпал) не в счет. Без него пересборку той же версии не с чем было
// сравнить, и после установки панель могла поставить любую подписанную пересборку этой
// версии, в том числе более старую, без поздних исправлений.
const releaseStampName = "released"

func readReleaseStamp(path string) (sha, released string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 1024))
	for _, line := range strings.Split(string(data), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch k {
		case "sha256":
			sha = v
		case "released":
			released = v
		}
	}
	if _, err := time.Parse(time.RFC3339, released); err != nil || len(sha) != 64 {
		return "", ""
	}
	return sha, released
}

func writeReleaseStamp(path, _, sha, released string) error {
	return writeSync(path, []byte("sha256 "+sha+"\nreleased "+released+"\n"), 0o644)
}

// swap - текущий бинарник в .prev (с его временем установки), новый на его место (rename
// атомарен), файлы version и released; прежний released - в released.prev для отката
func (u *updater) swap(newPath, ver, sha, released string) error {
	cur, err := os.ReadFile(u.bin())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if err := writeSync(u.bin()+".prev", cur, 0o755); err != nil {
			return fmt.Errorf("copy of the current binary: %w", err)
		}
		// время установки прежней сборки - запасная граница для пересборок после отката
		if fi, serr := os.Stat(u.bin()); serr == nil {
			_ = os.Chtimes(u.bin()+".prev", fi.ModTime(), fi.ModTime())
		}
	}
	_ = os.Remove(u.stampPath() + ".prev")
	if old, rerr := os.ReadFile(u.stampPath()); rerr == nil {
		if err := writeSync(u.stampPath()+".prev", old, 0o644); err != nil {
			return fmt.Errorf("copy of the release date: %w", err)
		}
	}
	if err := os.Rename(newPath, u.bin()); err != nil {
		return err
	}
	if err := writeReleaseStamp(u.stampPath(), ver, sha, released); err != nil {
		// без файла дата новой сборки остается в update.json (installedReleased)
		u.logf("release date file: %v", err)
	}
	if err := syncDir(u.dir); err != nil {
		u.logf("fsync %s: %v", u.dir, err)
	}
	// версия для установщика: его повторный запуск не поставит сборку старше
	if err := writeSync(filepath.Join(u.dir, "version"), []byte(ver+"\n"), 0o644); err != nil {
		u.logf("version file: %v", err)
	}
	return nil
}

// restore - файловая часть отката: прежний бинарник (.prev) на место, его дата выпуска и версия.
// Возвращает, что не получилось.
func (u *updater) restore(st *updateState) []string {
	if err := os.Rename(u.bin()+".prev", u.bin()); err != nil {
		return []string{"restore: " + err.Error()}
	}
	if err := os.Rename(u.stampPath()+".prev", u.stampPath()); err != nil {
		_ = os.Remove(u.stampPath()) // файл про новую сборку: по хэшу он и так не в счет
	}
	_ = syncDir(u.dir)
	_ = writeSync(filepath.Join(u.dir, versionFileName), []byte(st.From+"\n"), 0o644)
	return nil
}

// repair - на Linux бинарник заменяется одним rename: чинить после обрыва нечего
func (u *updater) repair() {}

// writeConfigFile - конфиг агента целиком, 0600 (auto-update on|off)
func writeConfigFile(path string, data []byte) error { return writeSync(path, data, 0o600) }

func cmdUpdate(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "agent config (panel url, auto_update)")
	cfgGlob := fs.String("config-glob", "",
		"configs of all probe nodes on this binary, e.g. /etc/kaskan/probe*.conf: their panels are checked in turn")
	panel := fs.String("panel", "", "panel url (default: from the config)")
	auto := fs.Bool("auto", false, "scheduled check: obeys auto_update, skips a version that rolled back")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "kaskan-agent update: run as root")
		return 2
	}
	paths := []string{*cfgPath}
	if *cfgGlob != "" {
		var err error
		if paths, err = filepath.Glob(*cfgGlob); err != nil {
			fmt.Fprintln(os.Stderr, "kaskan-agent update: --config-glob:", err)
			return 2
		}
	}
	msg, err := updateCommand(ctx, paths, *panel, *auto, newUpdater)
	if msg != "" {
		fmt.Println("kaskan-agent update:", msg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kaskan-agent update:", err)
		return 1
	}
	return 0
}

// ---------------------------------------------------------------- отчет панели

// updateReport - auto_update из конфига (nil, если таймера обновлений нет) и итог
// последней попытки из update.json
func updateReport(cfgPath string) (*bool, *agentUpdateInfo) {
	return updateReportFor(cfgPath, updateTimer)
}

// updateReportFor - то же для службы со своим таймером самообновления (узел проверки:
// kaskan-probe-update.timer). Бинарник и update.json у агента и узла общие.
func updateReportFor(cfgPath, timer string) (*bool, *agentUpdateInfo) {
	_, err := os.Stat(timer)
	return readUpdateReport(cfgPath, err == nil, filepath.Join(updateStateDir, "update.json"))
}

// ---------------------------------------------------------------- своя сборка

// runningBinary - файл, который сейчас работает. /proc/self/exe указывает на сам
// запущенный файл, даже если его уже заменили на диске (обновление до рестарта)
func runningBinary() string {
	if _, err := os.Stat("/proc/self/exe"); err == nil {
		return "/proc/self/exe"
	}
	p, _ := os.Executable()
	return p
}

// selfBuild - SHA-256 работающего бинарника и дата выпуска этой сборки. Дата берется из
// update.json, только если там записана именно эта сборка (первые 12 знаков хэша) и
// обновление не на середине; иначе пусто: дату по хэшу знает панель, если сборка ее.
// Не прочитать бинарник - пусто, панель покажет «сборка неизвестна».
func selfBuild(exe, statePath string) (sha, released string) {
	if exe == "" {
		return "", ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBinary+1))
	if err != nil || n > maxBinary {
		return "", ""
	}
	sha = hex.EncodeToString(h.Sum(nil))
	if statePath == "" {
		return sha, ""
	}
	st := readUpdateState(statePath)
	if st.Status == "pending" || len(st.Build) < 12 || !strings.HasPrefix(sha, st.Build) {
		return sha, ""
	}
	if _, err := time.Parse(time.RFC3339, st.Released); err == nil {
		released = st.Released
	}
	return sha, released
}
