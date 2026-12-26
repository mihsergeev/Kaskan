package main

// kaskan-agent.exe install / uninstall - установка самим exe, без PowerShell 5.1: для Windows Server 2008 R2 SP1
// - 2012 R2, где install.ps1 не работает (сборка Go 1.20, своя строка windows-amd64-legacy и свой манифест
// manifest-windows-legacy.txt). Тот же порядок и те же требования, что у install.ps1:
//
//  1. манифест сборок Windows с панели (публичный путь, без редиректов, до 4 КБ) и его подпись - одним из ключей
//     релиза, вшитых в этот exe (signing-keys.txt). Ключ с панели не принимается;
//  2. этот exe совпадает со сборкой своей строки манифеста по размеру и SHA-256; версия не ниже min_version;
//  3. токен установки - из переменной окружения KASKAN_TOKEN (удаляется сразу) или с клавиатуры без эха, не из
//     аргументов (они попадают в журналы аудита процессов);
//  4. каталог данных C:\ProgramData\Kaskan и state - сразу с защищенным DACL (без окна между созданием и
//     закрытием), существующий каталог проверяется, но его права не меняются; ссылки (reparse point) не
//     принимаются ни для каталогов, ни для содержимого. Все это - до регистрации: токен установки не тратится;
//  5. служба одним вызовом под NT SERVICE\kaskan-agent (не остается под LocalSystem), без привилегий, кроме
//     SeChangeNotifyPrivilege, с перезапуском при сбое; конфиг с токеном агента - новый файл, владелец
//     Administrators и DACL заданы явно.
//
// После установки - задача планировщика самообновления от SYSTEM (update_windows.go, `update-task install`).
//
// uninstall удаляет задачу самообновления, службу, источник журнала и только свои файлы по известным именам, по дескрипторам без перехода
// по ссылкам; каталог данных с чужими владельцем или правами не трогает вовсе. install и uninstall есть только в
// legacy-сборке и только для Windows 6.1 SP1 - 6.3: обычная ставится install.ps1. Агент на сервере по-прежнему
// только читает: install меняет только свои каталоги и свою службу.

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceAccount     = `NT SERVICE\` + serviceName
	serviceDisplayName = "Kaskan collector agent (read-only)"
	serviceDescription = "Kaskan: read-only collector. Sends reports to the panel, accepts no commands."
	sidAdministrators  = "S-1-5-32-544"
	sidSystem          = "S-1-5-18"
	// NT SERVICE\TrustedInstaller - владелец Program Files
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	// права службы в каталоге данных и в state - как в dataDirSDDL и stateDirSDDL, шире не принимается
	dataDirServiceMask  = 0x1200a9
	stateDirServiceMask = 0x1301bf
	// права, с которыми в каталог можно положить DLL: создание файлов и каталогов, удаление, смена DACL и владельца
	dirWriteMask = 0x2 | 0x4 | 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL |
		windows.GENERIC_WRITE | windows.MAXIMUM_ALLOWED
	// SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO (winsvc.h)
	serviceConfigRequiredPrivileges = 6
	serviceWait                     = 30 * time.Second
)

func installDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil && p != "" {
		return filepath.Join(p, "Kaskan")
	}
	return `C:\Program Files\Kaskan`
}

func say(format string, a ...any) { fmt.Printf("kaskan: "+format+"\n", a...) }

func cmdInstall(ctx context.Context, args []string) int {
	if err := checkInstallBuild(); err != nil {
		fmt.Fprintln(os.Stderr, "kaskan: error: "+err.Error())
		return 1
	}
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	panel := fs.String("panel", "", "panel url, https://...")
	verifyOnly := fs.Bool("verify", false, "only check this exe against the panel's signed manifest, install nothing")
	allowDowngrade := fs.Bool("allow-downgrade", false, "install over a newer installed version (a deliberate rollback)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: kaskan-agent install --panel https://PANEL [--verify] [--allow-downgrade]\n"+
			"The installation token is asked for without echo, or taken from the KASKAN_TOKEN environment variable.")
		return 2
	}
	if err := runInstall(ctx, *panel, *verifyOnly, *allowDowngrade); err != nil {
		fmt.Fprintln(os.Stderr, "kaskan: error: "+err.Error())
		return 1
	}
	return 0
}

func cmdUninstall(_ context.Context, args []string) int {
	if err := checkInstallBuild(); err != nil {
		fmt.Fprintln(os.Stderr, "kaskan: error: "+err.Error())
		return 1
	}
	if len(args) > 0 {
		fmt.Fprintln(os.Stderr, "usage: kaskan-agent uninstall")
		return 2
	}
	if err := runUninstall(); err != nil {
		fmt.Fprintln(os.Stderr, "kaskan: error: "+err.Error())
		return 1
	}
	return 0
}

func osVersion() (major, minor, build uint32) {
	v := windows.RtlGetVersion()
	return v.MajorVersion, v.MinorVersion, v.BuildNumber
}

// checkInstallBuild - install и uninstall только у legacy-сборки (Go 1.20) и только на Windows 6.1 SP1 - 6.3:
// обычную сборку и Windows Server 2016 и новее ставит install.ps1 (у него свои файлы и свое удаление)
func checkInstallBuild() error {
	if !legacyToolchain {
		return errors.New("this build is installed and removed with install.ps1 from the panel (Windows Server 2016 " +
			"and later); install and uninstall are in the build for Windows Server 2008 R2 SP1 - 2012 R2")
	}
	major, minor, build := osVersion()
	if major >= 10 {
		return fmt.Errorf("Windows %d.%d.%d: this kaskan-agent.exe is for Windows Server 2008 R2 SP1 - 2012 R2. "+
			"On Windows Server 2016 and later install the agent with install.ps1 (the Windows tab of the connection "+
			"in the panel) and remove it with its -Uninstall", major, minor, build)
	}
	return nil
}

func checkInstallOS() error {
	major, minor, build := osVersion()
	if major < 6 || (major == 6 && minor == 0) || (major == 6 && minor == 1 && build < 7601) {
		return fmt.Errorf("Windows %d.%d.%d is not supported: Windows Server 2008 R2 SP1 or later is needed",
			major, minor, build)
	}
	return nil
}

// checkDLLSearch - установщик работает от администратора: DLL, подложенная рядом с exe (например, в «Загрузки»),
// не должна загрузиться. main включает поиск только в System32 (SetDefaultDllDirectories). Если его нет (Server
// 2008 R2 без KB2533623), запуск разрешен только из каталога, куда пишут лишь SYSTEM, Administrators и
// TrustedInstaller; если есть - о таком каталоге только предупреждение.
func checkDLLSearch() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(self)
	if adminOnlyDir(dir) {
		return nil
	}
	if dllSearchErr != nil {
		return fmt.Errorf("this Windows has no safe DLL search (SetDefaultDllDirectories: %v; update KB2533623 adds "+
			"it), and %s can be written by accounts other than administrators: a DLL placed there would run with "+
			"administrator rights. Copy kaskan-agent.exe to a folder only administrators can write to (for example "+
			"create C:\\Program Files\\Kaskan-setup) and run it from there", dllSearchErr, dir)
	}
	say("warning: %s can be written by accounts other than administrators; keep kaskan-agent.exe in a folder only "+
		"administrators can write to (for example C:\\Program Files\\Kaskan-setup)", dir)
	return nil
}

// adminOnlyDir - владелец каталога и все, кто может в нем создавать или удалять, - SYSTEM, Administrators или
// TrustedInstaller (ACE только для наследования не в счет)
func adminOnlyDir(dir string) bool {
	trusted := wellKnown(sidSystem, sidAdministrators, sidTrustedInstaller)
	owner, sd, err := ownerOf(dir)
	if err != nil || !sidIn(owner, trusted) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false
		}
		switch {
		case ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE:
			return false
		case ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || uint32(ace.Mask)&dirWriteMask == 0:
			continue
		}
		if !sidIn((*windows.SID)(unsafe.Pointer(&ace.SidStart)), trusted) {
			return false
		}
	}
	return true
}

func requireAdmin() error {
	if winEuid() != 0 {
		return errors.New("administrator rights are needed: run the command prompt as administrator")
	}
	return nil
}

type installCtx struct {
	base     *url.URL
	http     *http.Client
	manifest releaseManifest
	art      releaseArtifact
	keyFP    string
	self     string
}

// panelGet - GET публичного пути панели без токена, ответ не больше limit
func (ic *installCtx) panelGet(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ic.base.String()+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "kaskan-agent/"+version+" install")
	resp, err := ic.http.Do(req)
	if err != nil {
		return nil, installPanelError(err, ic.base.String())
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, installPanelError(err, ic.base.String())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cannot download %s: the panel answered %d", path, resp.StatusCode)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

// checkSelf - подписанный манифест панели и совпадение этого exe с его строкой
func (ic *installCtx) checkSelf(ctx context.Context) error {
	mname, sname := windowsManifest(legacyToolchain)
	data, err := ic.panelGet(ctx, "/api/collector/"+mname, maxManifest)
	if err != nil {
		return err
	}
	sig, err := ic.panelGet(ctx, "/api/collector/"+sname, maxSignature)
	if err != nil {
		return err
	}
	if ic.keyFP, err = verifyManifest(data, sig, trustedKeys); err != nil {
		return fmt.Errorf("%v: this build cannot be trusted", err)
	}
	if ic.manifest, err = parseWindowsManifest(data, legacyToolchain); err != nil {
		return fmt.Errorf("%s: %v", mname, err)
	}
	arch := strings.TrimPrefix(agentArch, "windows-")
	art, ok := ic.manifest.Artifacts[arch]
	if !ok {
		return fmt.Errorf("the panel's signed manifest has no windows-%s build", arch)
	}
	ic.art = art
	if ic.manifest.MinVersion != "" && versionLess(version, ic.manifest.MinVersion) {
		return fmt.Errorf("this kaskan-agent.exe %s is older than the minimum version %s: download it from the panel again",
			version, ic.manifest.MinVersion)
	}
	if ic.self, err = os.Executable(); err != nil {
		return err
	}
	st, err := os.Stat(ic.self)
	if err != nil {
		return err
	}
	sum := fileSHA256(ic.self)
	if st.Size() != art.Size || sum != art.SHA256 {
		return fmt.Errorf("this kaskan-agent.exe (version %s, SHA-256 %s) is not the build the panel signed "+
			"(version %s, SHA-256 %s): download kaskan-agent.exe from this panel again", version, shortHex(sum),
			ic.manifest.Version, shortHex(art.SHA256))
	}
	rel := ""
	if ic.manifest.Released != "" {
		rel = " released " + ic.manifest.Released
	}
	say("signature and SHA-256 checked: version %s%s, windows-%s, release key %s", ic.manifest.Version, rel, arch, ic.keyFP)
	return nil
}

func shortHex(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	if s == "" {
		return "?"
	}
	return s
}

// readInstallToken - токен установки: из KASKAN_TOKEN (переменная сразу удаляется) или с клавиатуры без эха
func readInstallToken() (string, error) {
	tok := os.Getenv("KASKAN_TOKEN")
	_ = os.Unsetenv("KASKAN_TOKEN")
	if tok == "" {
		var err error
		if tok, err = readSecret("kaskan: paste the installation token and press Enter: "); err != nil {
			return "", err
		}
	}
	tok = strings.TrimSpace(tok)
	if !installTokenRe.MatchString(tok) {
		return "", errors.New("an installation token kse_... is needed: take the command from the panel")
	}
	return tok, nil
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) == nil {
		_ = windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
		defer func() {
			_ = windows.SetConsoleMode(h, mode)
			fmt.Fprintln(os.Stderr)
		}()
	}
	line, err := bufio.NewReaderSize(os.Stdin, 1024).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no installation token was entered")
	}
	return line, nil
}

func runInstall(ctx context.Context, panel string, verifyOnly, allowDowngrade bool) error {
	if err := checkInstallOS(); err != nil {
		return err
	}
	if err := checkDLLSearch(); err != nil {
		return err
	}
	if strings.TrimSpace(panel) == "" {
		return errors.New("set the panel address: --panel https://...")
	}
	base, err := checkPanelURL(panel)
	if err != nil {
		return err
	}
	if !verifyOnly {
		if err := requireAdmin(); err != nil {
			return err
		}
	}
	ic := &installCtx{base: base, http: newHTTPClient(nil, base.Hostname())}
	if err := ic.checkSelf(ctx); err != nil {
		return err
	}
	if verifyOnly {
		say("kaskan-agent.exe is the signed build %s, SHA-256 %s. Nothing is installed", ic.manifest.Version, ic.art.SHA256)
		return nil
	}
	dir := installDir()
	exe := filepath.Join(dir, "kaskan-agent.exe")
	if old := installedVersion(dir); old != "" && versionLess(ic.manifest.Version, old) {
		if !allowDowngrade {
			return fmt.Errorf("kaskan-agent %s is installed, and this exe is the older %s: the rollback is refused. "+
				"Run with --allow-downgrade if it is intended", old, ic.manifest.Version)
		}
		say("note: installing %s over the newer %s (--allow-downgrade)", ic.manifest.Version, old)
	}
	token, err := readInstallToken()
	if err != nil {
		return err
	}
	client := &panelClient{base: base, token: token, http: ic.http}
	if _, err := client.do(ctx, "/api/collector/hello", "application/json", []byte("{}")); err != nil {
		return installPanelError(err, base.String())
	}
	say("the panel answered: the token and this server's address are accepted")

	svcSID, err := windows.StringToSid(serviceSID(serviceName))
	if err != nil {
		return err
	}
	// каталог данных - до регистрации: если он чужой, токен установки не тратится
	if err := prepareDataDir(svcSID); err != nil {
		return err
	}
	if err := checkPendingRenames(dir, kaskanDataDir); err != nil {
		return err
	}
	if err := checkInstallDir(dir); err != nil {
		return err
	}
	// самообновление по задаче не должно идти посреди установки: тот же замок, что у kaskan-agent update. Ждем
	// до регистрации, чтобы токен установки не тратился зря
	// замок строгий, как у самообновления: не открылся - не ставим (раньше установка тихо шла без него)
	release, err := acquireLockCtx(ctx, filepath.Join(kaskanDataDir, "update.lock"), 4*time.Minute)
	if errors.Is(err, errCollectBusy) {
		return errors.New("a self-update check is running on this server: run install again in a few minutes")
	}
	if err != nil {
		return fmt.Errorf("the self-update lock: %w", err)
	}
	defer release()
	host, _ := os.Hostname()
	major, minor, build := osVersion()
	answer, err := client.do(ctx, "/api/collector/enroll", "application/json",
		enrollBody(host, fmt.Sprintf("%d.%d.%d", major, minor, build), strings.TrimPrefix(agentArch, "windows-")))
	if err != nil {
		return installPanelError(err, base.String())
	}
	agentToken := parseInstallAnswer(string(answer))["agent_token"]
	if !agentTokenRe.MatchString(agentToken) {
		return spentToken(errors.New("the panel did not issue an agent token"))
	}
	if err := finishInstall(ic, base, dir, exe, agentToken, svcSID); err != nil {
		return spentToken(err)
	}
	return nil
}

// spentToken - ошибка после регистрации: токен установки уже израсходован, подключение в панели ждет агента,
// которого не будет
func spentToken(err error) error {
	return fmt.Errorf("%w\nThe installation token is used up: delete this connection in the server's window in "+
		"the panel, create a new one and run install again", err)
}

func finishInstall(ic *installCtx, base *url.URL, dir, exe, agentToken string, svcSID *windows.SID) error {
	auto := keepAutoUpdate(dir)
	existed, err := stopService()
	if err != nil {
		return err
	}
	if err := copySelf(ic.self, exe, ic.art.SHA256); err != nil {
		return err
	}
	if err := writeReleaseFiles(dir, ic.manifest, ic.art.SHA256); err != nil {
		return err
	}
	if err := configureService(exe, defaultConfigPath, existed); err != nil {
		return err
	}
	cfg, _ := json.Marshal(agentConfig{Panel: base.String(), Token: agentToken, AutoUpdate: &auto})
	if err := writeConfig(defaultConfigPath, append(cfg, '\n'), svcSID); err != nil {
		return err
	}
	if err := eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info); err != nil &&
		!strings.Contains(err.Error(), "already exists") {
		return fmt.Errorf("event log source: %w", err)
	}
	if err := startService(); err != nil {
		return err
	}
	removeRetired(dir)
	switch err := installUpdateTask(dir); {
	case err != nil:
		say("warning: the self-update task is not installed (%v): the agent works but does not update itself. "+
			"Install the task: \"%s\" update-task install", err, exe)
	case !auto:
		say("self-update is off (\"auto_update\": false kept from the previous installation); on: \"%s\" auto-update on", exe)
	default:
		say("self-update: the %s task (SYSTEM) checks the panel for a signed build every 6 hours; off: \"%s\" auto-update off",
			updateTaskName, exe)
	}
	say("done: the %s service runs as %s; to remove it: \"%s\" uninstall", serviceName, serviceAccount, exe)
	return nil
}

// keepAutoUpdate - самообновление включено, если его не выключил владелец сервера: "auto_update": false в прежнем
// конфиге при уже установленной задаче самообновления. Установщики до самообновления на Windows писали false
// всегда, и без задачи это не выбор владельца.
func keepAutoUpdate(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, updateTaskFile)); err != nil {
		return true
	}
	cfg, err := loadAgentConfig(defaultConfigPath)
	return err != nil || cfg.autoUpdate()
}

func installedVersion(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "version.txt"))
	if err != nil || len(data) > 256 {
		return ""
	}
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimSpace(strings.TrimPrefix(line, "\xef\xbb\xbf"))
	if !releaseVersionRe.MatchString(line) {
		return ""
	}
	return line
}

// ---------------------------------------------------------------- файлы и права

func attrsOf(path string) (attrs uint32, exists bool, err error) {
	attrs, err = windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
		return 0, false, nil
	}
	return attrs, err == nil, err
}

func isReparse(attrs uint32) bool { return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 }
func isDir(attrs uint32) bool     { return attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 }

func securityAttributes(sddl string) (*windows.SecurityAttributes, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd}, nil
}

// newSecureDir - каталог сразу с нужным дескриптором; уже существующий не трогается (его проверит assertSecureDir)
func newSecureDir(path, sddl string) error {
	sa, err := securityAttributes(sddl)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(windows.StringToUTF16Ptr(path), sa)
	if err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return fmt.Errorf("create %s: %w", path, err)
	}
	return nil
}

func wellKnown(sids ...string) []*windows.SID {
	var out []*windows.SID
	for _, s := range sids {
		if sid, err := windows.StringToSid(s); err == nil {
			out = append(out, sid)
		}
	}
	return out
}

func ownerOf(path string) (*windows.SID, *windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: read permissions: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, nil, fmt.Errorf("%s: no owner", path)
	}
	return owner, sd, nil
}

// assertSecureDir - каталог наш: не ссылка, владелец Administrators или SYSTEM, наследование выключено, доступ
// только у SYSTEM, Administrators и службы, и у службы не больше svcMask (dataDirServiceMask, stateDirServiceMask).
// Права существующего каталога не меняются: смена DACL ушла бы на вложенные объекты, а внутри мог оказаться
// чужой junction. Чужой каталог ни install, ни uninstall не трогают: его удаляет администратор сам.
func assertSecureDir(path string, svcSID *windows.SID, svcMask uint32) error {
	attrs, exists, err := attrsOf(path)
	if err != nil || !exists {
		return fmt.Errorf("%s: %v", path, err)
	}
	if !isDir(attrs) || isReparse(attrs) {
		return fmt.Errorf("%s is a link or a file, not a directory: remove it and install again", path)
	}
	owner, sd, err := ownerOf(path)
	if err != nil {
		return err
	}
	bad := func() error {
		return fmt.Errorf("%s has a foreign owner or permissions (%s): another user may have created or changed it. "+
			"Check what is inside, remove it by hand and install again", path, owner.String())
	}
	if !sidIn(owner, wellKnown(sidAdministrators, sidSystem)) {
		return bad()
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		return bad()
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return bad()
	}
	allowed := append(wellKnown(sidSystem, sidAdministrators), svcSID)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return bad()
		}
		if t := ace.Header.AceType; t != windows.ACCESS_ALLOWED_ACE_TYPE && t != windows.ACCESS_DENIED_ACE_TYPE {
			return bad()
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sidIn(sid, allowed) {
			return bad()
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && sid.Equals(svcSID) && uint32(ace.Mask)&^svcMask != 0 {
			return bad()
		}
	}
	return nil
}

// assertDataContents - в каталоге данных только agent.conf[.new], update.json, update.lock и state с файлами, без ссылок, владельцы - свои
func assertDataContents(svcSID *windows.SID) error {
	owners := append(wellKnown(sidAdministrators, sidSystem), svcSID)
	check := func(path string, top bool, name string) error {
		attrs, _, err := attrsOf(path)
		ok := err == nil && !isReparse(attrs)
		if ok && top {
			ok = (isDir(attrs) && name == "state") || (!isDir(attrs) && ownedName(dataFiles, name))
		} else if ok {
			ok = !isDir(attrs)
		}
		if ok {
			owner, _, err := ownerOf(path)
			ok = err == nil && sidIn(owner, owners)
		}
		if !ok {
			return fmt.Errorf("%s holds a foreign object %s: check it, remove it by hand and install again",
				kaskanDataDir, path)
		}
		return nil
	}
	for _, d := range []string{kaskanDataDir, agentStateDirWin} {
		entries, err := os.ReadDir(d)
		if err != nil {
			if d == agentStateDirWin && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		for _, e := range entries {
			if err := check(filepath.Join(d, e.Name()), d == kaskanDataDir, e.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

func prepareDataDir(svcSID *windows.SID) error {
	svc := svcSID.String()
	for _, d := range []struct {
		path, sddl string
		mask       uint32
	}{{kaskanDataDir, dataDirSDDL(svc), dataDirServiceMask}, {agentStateDirWin, stateDirSDDL(svc), stateDirServiceMask}} {
		if _, exists, err := attrsOf(d.path); err != nil {
			return fmt.Errorf("%s: %w", d.path, err)
		} else if !exists {
			if err := newSecureDir(d.path, d.sddl); err != nil {
				return err
			}
		}
		// CreateDirectory не падает, если каталог успели создать раньше нас: проверка после создания
		if err := assertSecureDir(d.path, svcSID, d.mask); err != nil {
			return err
		}
	}
	return assertDataContents(svcSID)
}

// checkInstallDir - C:\Program Files\Kaskan: обычный каталог (права наследуются от Program Files), не ссылка
func checkInstallDir(dir string) error {
	attrs, exists, err := attrsOf(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if !exists {
		return os.Mkdir(dir, 0o755)
	}
	if !isDir(attrs) || isReparse(attrs) {
		return fmt.Errorf("%s is a link or a file, not a directory: remove it and install again", dir)
	}
	return nil
}

// checkPendingRenames - до регистрации (токен не тратится): нет ли операций при перезагрузке, которые удалят
// или подменят файлы агента (pendingConflicts). Тогда сначала перезагрузка.
func checkPendingRenames(dirs ...string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`,
		registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("Session Manager: %w", err)
	}
	defer k.Close()
	var found []string
	for _, name := range []string{"PendingFileRenameOperations", "PendingFileRenameOperations2"} {
		n, _, err := k.GetValue(name, nil)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
			return fmt.Errorf("%s: %w", name, err)
		}
		buf := make([]byte, n)
		if n, _, err = k.GetValue(name, buf); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		found = append(found, pendingConflicts(splitMultiSZ(buf[:n]), dirs, longPath)...)
	}
	if len(found) > 0 {
		return fmt.Errorf("Windows has file operations pending until the next reboot that would delete or replace "+
			"the agent's files (PendingFileRenameOperations): %s. Reboot the server first, then run install again",
			strings.Join(found, "; "))
	}
	return nil
}

// longPath - полный путь с длинными именами (C:\PROGRA~1 -> C:\Program Files). Несуществующий файл - через
// его каталог; если и его нет, путь как есть.
func longPath(p string) string {
	for _, q := range []string{p, filepath.Dir(p)} {
		u, err := windows.UTF16PtrFromString(q)
		if err != nil {
			return p
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n, err := windows.GetLongPathName(u, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 || int(n) >= len(buf) {
			continue
		}
		long := windows.UTF16ToString(buf[:n])
		if q == p {
			return long
		}
		return filepath.Join(long, filepath.Base(p))
	}
	return p
}

func samePath(a, b string) bool {
	a, _ = filepath.Abs(a)
	b, _ = filepath.Abs(b)
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func moveReplace(from, to string) error {
	return windows.MoveFileEx(windows.StringToUTF16Ptr(from), windows.StringToUTF16Ptr(to),
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// copySelf - этот exe в Program Files: копия под .new, сверка SHA-256, замена штатного
func copySelf(self, exe, sum string) error {
	if samePath(self, exe) {
		return nil
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := exe + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), io.LimitReader(in, maxAgentBinary+1))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != sum {
		err = errors.New("the copy of kaskan-agent.exe does not match its SHA-256")
	}
	if err == nil {
		err = moveReplace(tmp, exe)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install %s: %w", exe, err)
	}
	return nil
}

func writeReleaseFiles(dir string, m releaseManifest, sum string) error {
	if err := os.WriteFile(filepath.Join(dir, "version.txt"), []byte(m.Version+"\n"), 0o644); err != nil {
		return err
	}
	ri, _ := json.Marshal(releaseInfo{Version: m.Version, Released: m.Released, Build: sum})
	return os.WriteFile(filepath.Join(dir, "release.json"), ri, 0o644)
}

// writeConfig - agent.conf (path; auto-update пишет и другой путь из --config): новый файл (CREATE_NEW) сразу с дескриптором, затем владелец Administrators и
// защищенный DACL явно (при выключенном UAC владельцем стал бы сам администратор, и агент не стал бы читать
// конфиг), замена штатного и проверка теми же правилами, что у службы при чтении
func writeConfig(path string, data []byte, svcSID *windows.SID) error {
	tmp := path + ".new"
	if err := windows.DeleteFile(windows.StringToUTF16Ptr(tmp)); err != nil && err != windows.ERROR_FILE_NOT_FOUND {
		return fmt.Errorf("remove %s: %w", tmp, err)
	}
	sa, err := securityAttributes(confSDDL(svcSID.String()))
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(tmp), windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	f := os.NewFile(uintptr(h), tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		var dacl *windows.ACL
		if dacl, _, err = sa.SecurityDescriptor.DACL(); err == nil {
			err = windows.SetNamedSecurityInfo(tmp, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				wellKnown(sidAdministrators)[0], nil, dacl, nil)
		}
	}
	if err == nil {
		err = moveReplace(tmp, path)
	}
	if err != nil {
		_ = windows.DeleteFile(windows.StringToUTF16Ptr(tmp))
		return fmt.Errorf("write %s: %w", path, err)
	}
	owner, _, err := ownerOf(path)
	if err != nil || !owner.Equals(wellKnown(sidAdministrators)[0]) {
		return fmt.Errorf("could not make Administrators the owner of %s", path)
	}
	return checkConfigACL(path)
}

// ---------------------------------------------------------------- удаление
//
// uninstall удаляет только то, что поставил сам, по известным именам и по дескрипторам, открытым без перехода по
// ссылкам (FILE_FLAG_OPEN_REPARSE_POINT): junction или symlink удаляется сам, а не его цель, и удаляется тот же
// объект, что проверен. Остальное остается на месте, и uninstall называет его.

// fileBasicInfo - FILE_BASIC_INFO (нули во временах - не менять)
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

func notFound(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

// deleteEntry - удалить объект по дескриптору, открытому без перехода по ссылке: файл, ссылку (саму ссылку) или,
// при dirOK, пустой каталог. Обычный каталог при !dirOK не удаляется. Нет объекта - не ошибка.
func deleteEntry(path string, dirOK bool) error {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path),
		windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if notFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	if isDir(fi.FileAttributes) && !isReparse(fi.FileAttributes) && !dirOK {
		return fmt.Errorf("%s is a folder kaskan-agent did not create", path)
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_READONLY != 0 {
		bi := fileBasicInfo{FileAttributes: fi.FileAttributes &^ windows.FILE_ATTRIBUTE_READONLY}
		if bi.FileAttributes == 0 {
			bi.FileAttributes = windows.FILE_ATTRIBUTE_NORMAL
		}
		_ = windows.SetFileInformationByHandle(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&bi)),
			uint32(unsafe.Sizeof(bi)))
	}
	disposition := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disposition, 1); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

// retireExe - работающий exe удалить нельзя, но переименовать можно: уникальное имя *.old Windows удалит при
// перезагрузке. По старому пути на удаление ставить нельзя - следующая установка положит туда новую сборку.
func retireExe(path string) error {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	old := filepath.Join(filepath.Dir(path), "kaskan-agent.exe."+hex.EncodeToString(b[:])+".old")
	if err := windows.MoveFileEx(windows.StringToUTF16Ptr(path), windows.StringToUTF16Ptr(old), 0); err != nil {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return windows.MoveFileEx(windows.StringToUTF16Ptr(old), nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

// removeRetired - после установки: прежние exe, переименованные при uninstall, если их уже можно удалить
func removeRetired(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if retiredRe.MatchString(e.Name()) {
			_ = deleteEntry(filepath.Join(dir, e.Name()), false)
		}
	}
}

// removeInstallDir - C:\Program Files\Kaskan (пишут туда только администраторы): только свои файлы, затем
// каталог, если он пуст. pending - работающий exe переименован и удаляется при перезагрузке; left - чужое.
func removeInstallDir(dir string) (pending bool, left []string, err error) {
	attrs, exists, err := attrsOf(dir)
	if err != nil || !exists {
		return false, nil, err
	}
	if isReparse(attrs) {
		return false, nil, deleteEntry(dir, true) // сама ссылка, не ее цель
	}
	if !isDir(attrs) {
		return false, []string{dir}, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, nil, err
	}
	for _, e := range entries {
		name, path := e.Name(), filepath.Join(dir, e.Name())
		switch {
		case retiredRe.MatchString(name):
			if deleteEntry(path, false) != nil {
				// еще занят: уже стоит на удаление при перезагрузке, повтор не мешает
				_ = windows.MoveFileEx(windows.StringToUTF16Ptr(path), nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
				pending = true
			}
		case !ownedName(installFiles, name):
			left = append(left, path)
		case deleteEntry(path, false) == nil:
		case name == "kaskan-agent.exe" || name == "kaskan-agent.exe.prev":
			if err := retireExe(path); err != nil {
				return pending, left, err
			}
			pending = true
		default:
			left = append(left, path)
		}
	}
	switch {
	case len(left) > 0:
		return pending, left, nil
	case pending:
		// пустым каталог станет после перезагрузки; если до нее поставят агента снова, он не пуст и останется
		return true, nil, windows.MoveFileEx(windows.StringToUTF16Ptr(dir), nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
	return false, nil, deleteEntry(dir, true)
}

// removeDataDir - C:\ProgramData\Kaskan. Каталог с чужими владельцем или правами не трогается вовсе: в ProgramData
// его мог создать обычный пользователь, и внутри могут быть его ссылки. В своем - agent.conf[.new] и state.
func removeDataDir(svcSID *windows.SID) (left []string, err error) {
	if _, exists, err := attrsOf(kaskanDataDir); err != nil || !exists {
		return nil, err
	}
	if err := assertSecureDir(kaskanDataDir, svcSID, dataDirServiceMask); err != nil {
		return nil, fmt.Errorf("%s is not removed: %w", kaskanDataDir, err)
	}
	entries, err := os.ReadDir(kaskanDataDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		path := filepath.Join(kaskanDataDir, e.Name())
		switch {
		case e.Name() == "state":
			left = append(left, removeStateDir(svcSID)...)
		case !ownedName(dataFiles, e.Name()) || deleteEntry(path, false) != nil:
			left = append(left, path)
		}
	}
	if len(left) > 0 {
		return left, nil
	}
	return nil, deleteEntry(kaskanDataDir, true)
}

// removeStateDir - state: ссылка удаляется сама; свой каталог (те же проверки, что у каталога данных) - его файлы
// и ссылки, без спуска во вложенные каталоги, затем он сам
func removeStateDir(svcSID *windows.SID) (left []string) {
	attrs, exists, err := attrsOf(agentStateDirWin)
	switch {
	case err != nil:
		return []string{agentStateDirWin}
	case !exists:
		return nil
	case isReparse(attrs) || !isDir(attrs):
		if deleteEntry(agentStateDirWin, false) != nil {
			return []string{agentStateDirWin}
		}
		return nil
	case assertSecureDir(agentStateDirWin, svcSID, stateDirServiceMask) != nil:
		return []string{agentStateDirWin}
	}
	entries, err := os.ReadDir(agentStateDirWin)
	if err != nil {
		return []string{agentStateDirWin}
	}
	for _, e := range entries {
		if path := filepath.Join(agentStateDirWin, e.Name()); deleteEntry(path, false) != nil {
			left = append(left, path)
		}
	}
	if len(left) == 0 && deleteEntry(agentStateDirWin, true) != nil {
		left = append(left, agentStateDirWin)
	}
	return left
}

// ---------------------------------------------------------------- служба

func openManager() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("service manager: %w", err)
	}
	return m, nil
}

// stopService - остановить службу, если она есть; existed - служба уже была
func stopService() (existed bool, err error) {
	m, err := openManager()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, nil
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return true, err
	}
	if st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && st.State != svc.StopPending {
			return true, fmt.Errorf("stop %s: %w", serviceName, err)
		}
		if err := waitService(s, svc.Stopped); err != nil {
			return true, err
		}
	}
	return true, nil
}

func waitService(s *mgr.Service, want svc.State) error {
	deadline := time.Now().Add(serviceWait)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == want {
			return nil
		}
		if want == svc.Running && st.State == svc.Stopped {
			return fmt.Errorf("the %s service did not start: see the Application event log (source %s)",
				serviceName, serviceName)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the %s service did not reach state %d in %s", serviceName, want, serviceWait)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func multiSZ(items ...string) []uint16 {
	var out []uint16
	for _, s := range items {
		out = append(out, utf16.Encode([]rune(s))...)
		out = append(out, 0)
	}
	return append(out, 0)
}

// configureService - служба сразу под виртуальной учеткой (CreateService с учеткой: при сбое дальше не останется
// службы под LocalSystem), SID службы unrestricted, только SeChangeNotifyPrivilege, перезапуск при сбое
func configureService(exe, conf string, existed bool) error {
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: serviceAccount,
		DisplayName:      serviceDisplayName,
		Description:      serviceDescription,
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}
	var s *mgr.Service
	if !existed {
		if s, err = m.CreateService(serviceName, exe, cfg, "agent", "--config", conf); err != nil {
			return fmt.Errorf("create the %s service: %w", serviceName, err)
		}
	} else {
		if s, err = m.OpenService(serviceName); err != nil {
			return err
		}
		cfg.BinaryPathName = syscall.EscapeArg(exe) + " agent --config " + syscall.EscapeArg(conf)
		if err = s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("configure the %s service: %w", serviceName, err)
		}
	}
	defer s.Close()
	privs := multiSZ("SeChangeNotifyPrivilege")
	info := struct{ RequiredPrivileges *uint16 }{&privs[0]}
	if err := windows.ChangeServiceConfig2(s.Handle, serviceConfigRequiredPrivileges, (*byte)(unsafe.Pointer(&info))); err != nil {
		return fmt.Errorf("service privileges: %w", err)
	}
	actions := []mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.ServiceRestart, Delay: time.Minute}, {Type: mgr.ServiceRestart, Delay: time.Minute}}
	if err := s.SetRecoveryActions(actions, 86400); err != nil {
		return fmt.Errorf("service recovery: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("service recovery: %w", err)
	}
	return nil
}

func startService() error {
	m, err := openManager()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the %s service: %w", serviceName, err)
	}
	return waitService(s, svc.Running)
}

// waitUpdateCheck - schtasks /Delete не останавливает уже запущенную проверку обновления: она положила бы новый
// kaskan-agent.exe, version.txt и release.json в каталог установки после удаления (exe без службы и задачи).
// Поэтому до удаления файлов - тот же замок update.lock, что у проверки и установки: дождаться ее конца. Замок
// сразу отпускается (держать его нельзя: открытый файл не удалить), а новая проверка уже не начнется - задачи нет.
// Чужой каталог данных (не прошел assertSecureDir) не трогаем: removeDataDir его и так оставит
func waitUpdateCheck(svcSID *windows.SID) error {
	if attrs, exists, err := attrsOf(kaskanDataDir); err != nil || !exists || !isDir(attrs) || isReparse(attrs) {
		return nil
	}
	if assertSecureDir(kaskanDataDir, svcSID, dataDirServiceMask) != nil {
		return nil
	}
	release, err := acquireLockCtx(context.Background(), filepath.Join(kaskanDataDir, "update.lock"), 4*time.Minute)
	switch {
	case errors.Is(err, errCollectBusy):
		return errors.New("a self-update check is still running on this server: run uninstall again in a few minutes")
	case err != nil:
		return fmt.Errorf("the self-update lock: %w", err)
	}
	release()
	return nil
}

func runUninstall() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := checkDLLSearch(); err != nil {
		return err
	}
	svcSID, err := windows.StringToSid(serviceSID(serviceName))
	if err != nil {
		return err
	}
	// сначала задача самообновления: она не должна запуститься посреди удаления
	if err := removeUpdateTask(installDir()); err != nil {
		return fmt.Errorf("the self-update task: %w", err)
	}
	if err := waitUpdateCheck(svcSID); err != nil {
		return err
	}
	if existed, err := stopService(); err != nil {
		return err
	} else if existed {
		m, err := openManager()
		if err != nil {
			return err
		}
		s, err := m.OpenService(serviceName)
		if err == nil {
			err = s.Delete()
			s.Close()
		}
		m.Disconnect()
		if err != nil {
			return fmt.Errorf("delete the %s service: %w", serviceName, err)
		}
		say("the %s service is removed", serviceName)
	}
	_ = eventlog.Remove(serviceName)
	pending, left, err := removeInstallDir(installDir())
	if err != nil {
		return err
	}
	if pending {
		say("the running kaskan-agent.exe is renamed and is removed after a reboot")
	}
	dataLeft, err := removeDataDir(svcSID)
	if err != nil {
		return err
	}
	if left = append(left, dataLeft...); len(left) > 0 {
		return fmt.Errorf("the service is removed, these were left in place (kaskan-agent did not create them or "+
			"could not remove them): %s. Check them and remove them by hand", strings.Join(left, ", "))
	}
	say("the collector is removed completely (revoke the connection in the server's window in the panel)")
	return nil
}
