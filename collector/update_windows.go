package main

// Самообновление на Windows - тот же порядок проверки, что на Linux (update.go): подписанный манифест своей
// платформы (manifest-windows.txt или manifest-windows-legacy.txt у сборки для Server 2008 R2 - 2012 R2), ключи,
// вшитые в exe, анти-откат, SHA-256, запуск новой сборки (`version`).
//
// Ставит обновление не служба: она работает под NT SERVICE\kaskan-agent без прав администратора и в
// C:\Program Files\Kaskan писать не может. Раз в 6 часов (со случайной задержкой до часа, и через 20 минут после
// загрузки) задача планировщика kaskan-agent-update от SYSTEM запускает `kaskan-agent.exe update --auto`.
// Задачу ставит установщик (install.ps1 или kaskan-agent.exe install) командой `kaskan-agent.exe update-task
// install`, ее описание лежит рядом с exe (kaskan-agent-update.xml): по нему служба сообщает панели, что
// самообновление установлено.
//
// Установка: новый exe под именем kaskan-agent.exe.new, проверка запуска; работающий kaskan-agent.exe (его
// выполняют и служба, и сам этот процесс) заменить нельзя, но переименовать можно - он уходит в
// kaskan-agent.exe.prev, новый встает на его место. Затем служба перезапускается, и в течение двух минут она
// должна работать без перезапусков и выйти на связь с панелью (служба после удачного опроса пишет
// state\poll.json со своим SHA-256). Нет - служба останавливается, .prev возвращается на место, служба
// запускается на прежней сборке, итог rolled_back в C:\ProgramData\Kaskan\update.json (служба его только
// читает и пересказывает панели).
//
// Выключатель - тот же: `kaskan-agent.exe auto-update off` пишет "auto_update": false в agent.conf, задача
// остается, но ничего не ставит (руками `kaskan-agent.exe update` - можно).

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// Файлы рядом с exe (C:\Program Files\Kaskan) - те же имена пишет install.ps1
const (
	agentBinName     = "kaskan-agent.exe"
	versionFileName  = "version.txt"
	releaseStampName = "release.json"
	// winHealthWait - сколько новая служба должна проработать без перезапусков; за это время она же должна
	// выйти на связь с панелью (первый опрос - сразу при старте, повтор при сбое - через 30 с)
	winHealthWait = 2 * time.Minute
)

func updateManifestFiles() (string, string) { return windowsManifest(legacyToolchain) }

func parseUpdateManifest(data []byte) (releaseManifest, error) {
	return parseWindowsManifest(data, legacyToolchain)
}

// manifestArtifact - строка манифеста Windows: arch агента windows-amd64[-legacy] -> amd64[-legacy]
func manifestArtifact(arch string) string { return strings.TrimPrefix(arch, "windows-") }

// syncDir - каталог на Windows для FlushFileBuffers не открыть; переносы идут с MOVEFILE_WRITE_THROUGH
func syncDir(string) error { return nil }

// renameDurable - замена файла с MOVEFILE_WRITE_THROUGH: syncDir на Windows ничего не делает, а os.Rename
// (MoveFileEx без этого флага) мог не пережить потерю питания - update.json (pending) и version.txt тоже
func renameDurable(from, to string) error { return moveReplace(from, to) }

// readReleaseStamp - release.json: SHA-256 установленной сборки и дата ее выпуска
func readReleaseStamp(path string) (sha, released string) {
	f, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 4096))
	var ri releaseInfo
	if json.Unmarshal([]byte(strings.TrimPrefix(string(data), "\xef\xbb\xbf")), &ri) != nil || !sha256HexRe.MatchString(ri.Build) {
		return "", ""
	}
	if _, err := time.Parse(time.RFC3339, ri.Released); err != nil {
		return "", ""
	}
	return ri.Build, ri.Released
}

func writeReleaseStamp(path, ver, sha, released string) error {
	ri, _ := json.Marshal(releaseInfo{Version: ver, Released: released, Build: sha})
	return writeSync(path, ri, 0o644)
}

// writeConfigFile - agent.conf тем же способом, что у установщика: владелец Administrators, закрытый DACL
func writeConfigFile(path string, data []byte) error {
	svcSID, err := windows.StringToSid(serviceSID(serviceName))
	if err != nil {
		return err
	}
	return writeConfig(path, data, svcSID)
}

// ---------------------------------------------------------------- служба

// winService - служба kaskan-agent в диспетчере служб. expectBuild задает сборку, которая после рестарта должна
// выйти на связь с панелью (pollFile, его пишет служба).
type winService struct {
	pollFile  string
	wantBuild string
	since     time.Time
}

func (s *winService) open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := openManager()
	if err != nil {
		return nil, nil, err
	}
	h, err := m.OpenService(serviceName)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, h, nil
}

func (s *winService) query() (running bool, pid uint32, err error) {
	m, h, err := s.open()
	if err != nil {
		return false, 0, err
	}
	defer m.Disconnect()
	defer h.Close()
	st, err := h.Query()
	if err != nil {
		return false, 0, err
	}
	return st.State == svc.Running, st.ProcessId, nil
}

func (s *winService) Present() bool {
	m, h, err := s.open()
	if err != nil {
		return false
	}
	h.Close()
	m.Disconnect()
	return true
}

func (s *winService) Active() bool {
	running, _, err := s.query()
	return err == nil && running
}

func (s *winService) Stop() error {
	_, err := stopService()
	return err
}

func (s *winService) Restart() error {
	if _, err := stopService(); err != nil {
		return err
	}
	return startService()
}

func (s *winService) expectBuild(sha string, since time.Time) { s.wantBuild, s.since = sha, since }

func (s *winService) WaitHealthy(ctx context.Context, d time.Duration) error {
	var polled func(pid uint32) bool
	if s.wantBuild != "" {
		want, since := s.wantBuild, s.since
		polled = func(pid uint32) bool {
			data, err := readLimited(s.pollFile, 4096)
			return err == nil && polledSince(data, want, since, pid)
		}
	}
	return waitServiceStable(ctx, d, 3*time.Second, s.query, polled)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

// ---------------------------------------------------------------- отметка опроса (служба)

var (
	pollNoteMu   sync.Mutex
	pollNoteLast time.Time
)

// notePoll - служба после удачного опроса: state\poll.json с SHA-256 своей сборки. Первый раз - сразу (его ждет
// обновление), дальше не чаще раза в час. Ошибка записи ни на что не влияет.
func notePoll(build string) {
	if build == "" {
		return
	}
	pollNoteMu.Lock()
	defer pollNoteMu.Unlock()
	if !pollNoteLast.IsZero() && time.Since(pollNoteLast) < time.Hour {
		return
	}
	now := time.Now()
	data, _ := json.Marshal(pollNote{Build: build, Version: version, At: now.UTC().Format(time.RFC3339),
		PID: uint32(os.Getpid())})
	// атомарно (временный файл и rename): обновление, которое ждет отметку, не прочтет половину файла.
	// Не записалось (файл как раз читают) - повтор на следующем опросе, а не через час
	if writeSync(filepath.Join(agentStateDirWin, pollNoteName), data, 0o644) == nil {
		pollNoteLast = now
	}
}

// ---------------------------------------------------------------- обновление

func newUpdater(panelURL string) (*updater, error) {
	u, err := checkPanelURL(panelURL)
	if err != nil {
		return nil, err
	}
	return &updater{
		base: u, http: newHTTPClient(nil, u.Hostname()), keys: trustedKeys, arch: agentArch,
		dir: installDir(), stateDir: kaskanDataDir,
		svc:    &winService{pollFile: filepath.Join(agentStateDirWin, pollNoteName)},
		health: winHealthWait, now: time.Now, runVersion: execVersion, logf: log.Printf,
		idle: waitAgentIdle,
	}, nil
}

// execVersion - `path version`: новая сборка запускается и называет свою версию
func execVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = []string{"SystemRoot=" + systemRoot()}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(line), nil
}

func systemRoot() string {
	if dir, err := windows.GetSystemWindowsDirectory(); err == nil && dir != "" {
		return dir
	}
	return `C:\Windows`
}

// moveFile - перенос без замены: работающий exe переименовать можно
func moveFile(from, to string) error {
	return windows.MoveFileEx(windows.StringToUTF16Ptr(from), windows.StringToUTF16Ptr(to), windows.MOVEFILE_WRITE_THROUGH)
}

// clearPrev - прежний kaskan-agent.exe.prev перед новым обновлением: удалить, а если он еще занят - в сторону
// под уникальным именем *.old (удалится при перезагрузке)
func clearPrev(prev string) error {
	if err := deleteEntry(prev, false); err == nil {
		return nil
	}
	return retireExe(prev)
}

// repair - прошлую проверку оборвали между двумя переносами в swap: штатного exe нет, а .prev есть
func (u *updater) repair() {
	// exe, отставленные прошлым откатом или обновлением (*.old): их процессы уже завершены
	removeRetired(u.dir)
	if _, err := os.Stat(u.bin()); !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := moveFile(u.bin()+".prev", u.bin()); err != nil && !notFound(err) {
		u.logf("restore %s: %v", u.bin(), err)
	}
}

// swap - работающий exe в .prev (rename), новый на его место, release.json и version.txt; прежний release.json -
// в release.json.prev для отката
func (u *updater) swap(newPath, ver, sha, released string) error {
	bin, prev := u.bin(), u.bin()+".prev"
	if err := clearPrev(prev); err != nil {
		return fmt.Errorf("remove the previous %s: %w", filepath.Base(prev), err)
	}
	_ = os.Remove(u.stampPath() + ".prev")
	if old, err := os.ReadFile(u.stampPath()); err == nil {
		if err := writeSync(u.stampPath()+".prev", old, 0o644); err != nil {
			return fmt.Errorf("copy of the release date: %w", err)
		}
	}
	if err := moveFile(bin, prev); err != nil && !notFound(err) {
		return fmt.Errorf("move the current exe aside: %w", err)
	}
	if err := moveReplace(newPath, bin); err != nil {
		if rerr := moveFile(prev, bin); rerr != nil {
			u.logf("put back %s: %v", bin, rerr)
		}
		return err
	}
	if err := writeReleaseStamp(u.stampPath(), ver, sha, released); err != nil {
		// без файла дата новой сборки остается в update.json (installedReleased)
		u.logf("release date file: %v", err)
	}
	// версия для установщика: его повторный запуск не поставит сборку старше
	if err := writeSync(filepath.Join(u.dir, versionFileName), []byte(ver+"\n"), 0o644); err != nil {
		u.logf("version file: %v", err)
	}
	return nil
}

// restore - файловая часть отката: служба останавливается (ее exe иначе не заменить), .prev - на место, его
// release.json и версия. Возвращает, что не получилось.
func (u *updater) restore(st *updateState) []string {
	var problems []string
	if s, ok := u.svc.(interface{ Stop() error }); ok {
		if err := s.Stop(); err != nil {
			problems = append(problems, "stop: "+err.Error())
		}
	}
	bin, prev := u.bin(), u.bin()+".prev"
	if _, err := os.Stat(prev); err != nil {
		return append(problems, "restore: "+err.Error())
	}
	if err := moveReplace(prev, bin); err != nil {
		// новый exe еще занят: в сторону под уникальным именем, затем прежний на место
		if rerr := retireExe(bin); rerr != nil {
			return append(problems, "restore: "+err.Error())
		}
		if err := moveFile(prev, bin); err != nil {
			return append(problems, "restore: "+err.Error())
		}
	}
	if err := moveReplace(u.stampPath()+".prev", u.stampPath()); err != nil {
		_ = os.Remove(u.stampPath()) // файл про новую сборку: по хэшу он и так не в счет
	}
	_ = writeSync(filepath.Join(u.dir, versionFileName), []byte(st.From+"\n"), 0o644)
	return problems
}

// ---------------------------------------------------------------- команды

func cmdUpdate(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "agent config (panel url, auto_update)")
	panel := fs.String("panel", "", "panel url (default: from the config)")
	auto := fs.Bool("auto", false, "scheduled check (the kaskan-agent-update task): obeys auto_update, skips a build that rolled back")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	if winEuid() != 0 {
		fmt.Fprintln(os.Stderr, "kaskan-agent update: run as administrator")
		return 2
	}
	// каталог данных создает установщик с закрытым DACL; без него обновлять нечего (и создавать его здесь нельзя)
	if attrs, exists, err := attrsOf(kaskanDataDir); err != nil || !exists || !isDir(attrs) || isReparse(attrs) {
		fmt.Fprintf(os.Stderr, "kaskan-agent update: the agent is not installed (no %s)\n", kaskanDataDir)
		return 2
	}
	msg, err := updateCommand(ctx, []string{*cfgPath}, *panel, *auto, newUpdater)
	if msg != "" {
		fmt.Println("kaskan-agent update:", msg)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kaskan-agent update:", err)
	}
	if *auto {
		// запуск задачей: вывод никто не видит, итог - в журнал «Приложение» (источник kaskan-agent)
		logUpdateEvent(msg, err)
	}
	if err != nil {
		return 1
	}
	return 0
}

func logUpdateEvent(msg string, err error) {
	el, oerr := eventlog.Open(serviceName)
	if oerr != nil {
		return
	}
	defer el.Close()
	switch {
	case err != nil:
		_ = el.Error(2, clip("kaskan-agent update: "+err.Error(), 2000))
	case strings.HasPrefix(msg, "updated"):
		_ = el.Info(1, clip("kaskan-agent update: "+msg, 2000))
	}
}

// updateReport - auto_update из конфига, если задача самообновления установлена (ее описание рядом с exe), и
// итог последней попытки из update.json
func updateReport(cfgPath string) (*bool, *agentUpdateInfo) {
	_, err := os.Stat(filepath.Join(installDir(), updateTaskFile))
	return readUpdateReport(cfgPath, err == nil, filepath.Join(kaskanDataDir, "update.json"))
}

// ---------------------------------------------------------------- задача планировщика

func schtasks(args ...string) (string, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	out, err := exec.Command(filepath.Join(sys, "schtasks.exe"), args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// installUpdateTask - задача kaskan-agent-update от SYSTEM: описание (XML, UTF-16) рядом с exe в dir, затем
// schtasks /Create /XML (есть и на Server 2008 R2). Повторная установка заменяет задачу (/F).
func installUpdateTask(dir string) error {
	exe := filepath.Join(dir, agentBinName)
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	xmlPath := filepath.Join(dir, updateTaskFile)
	if err := writeSync(xmlPath, updateTaskXML(exe, time.Now()), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", xmlPath, err)
	}
	if out, err := schtasks("/Create", "/TN", updateTaskName, "/XML", xmlPath, "/F"); err != nil {
		_ = os.Remove(xmlPath)
		return fmt.Errorf("schtasks /Create: %v %s", err, clip(out, 300))
	}
	return nil
}

// removeUpdateTask - задача и ее описание; нет задачи - не ошибка
func removeUpdateTask(dir string) error {
	if _, err := schtasks("/Query", "/TN", updateTaskName); err == nil {
		if out, err := schtasks("/Delete", "/TN", updateTaskName, "/F"); err != nil {
			return fmt.Errorf("schtasks /Delete: %v %s", err, clip(out, 300))
		}
	}
	if err := deleteEntry(filepath.Join(dir, updateTaskFile), false); err != nil {
		return err
	}
	return nil
}

// cmdUpdateTask - `kaskan-agent.exe update-task install|remove`: зовут установщики (install.ps1 и
// kaskan-agent.exe install / uninstall); руками - чтобы вернуть задачу, удаленную из планировщика
func cmdUpdateTask(args []string) int {
	if len(args) != 1 || (args[0] != "install" && args[0] != "remove") {
		usage()
		return 2
	}
	if winEuid() != 0 {
		fmt.Fprintln(os.Stderr, "kaskan-agent update-task: run as administrator")
		return 2
	}
	dir := installDir()
	if args[0] == "remove" {
		if err := removeUpdateTask(dir); err != nil {
			fmt.Fprintln(os.Stderr, "kaskan-agent update-task:", err)
			return 1
		}
		fmt.Println("kaskan-agent: the self-update task is removed")
		return 0
	}
	if err := installUpdateTask(dir); err != nil {
		fmt.Fprintln(os.Stderr, "kaskan-agent update-task:", err)
		return 1
	}
	fmt.Printf("kaskan-agent: self-update task %s is installed (SYSTEM, every 6 hours); off: \"%s\" auto-update off\n",
		updateTaskName, filepath.Join(dir, agentBinName))
	return 0
}
