package main

// Служба агента на Windows: пути, конфиг с проверкой прав, своя сборка. Самообновление - задача
// планировщика от SYSTEM (update_windows.go): служба только сообщает его состояние панели.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const serviceName = "kaskan-agent"

// programData - C:\ProgramData по системной папке, а не по переменной окружения
func programData() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0); err == nil && p != "" {
		return p
	}
	return `C:\ProgramData`
}

// Пути агента в ProgramData. Задаются в initPlatformPaths, после hardenDLLSearch: KnownFolderPath грузит
// shell32.dll, а ее зависимости до SetDefaultDllDirectories искались бы и в каталоге exe (установщик
// запускают от администратора, exe может лежать в «Загрузках»). В инициализаторах пакета WinAPI нет.
var (
	kaskanDataDir     string
	defaultConfigPath string
	agentStateDirWin  string
	// agentArch - «windows-amd64»: панель не примет его за сборку linux-amd64 из manifest.txt; legacy-сборка
	// (Go 1.20, Server 2008 R2 - 2012 R2) - «windows-amd64-legacy», своя строка манифеста Windows
	agentArch = "windows-" + runtime.GOARCH + map[bool]string{true: "-legacy"}[legacyToolchain]
)

// initPlatformPaths - пути агента; в main сразу после hardenDLLSearch (тесты - в init файла тестов)
func initPlatformPaths() {
	kaskanDataDir = filepath.Join(programData(), "Kaskan")
	defaultConfigPath = filepath.Join(kaskanDataDir, "agent.conf")
	agentStateDirWin = filepath.Join(kaskanDataDir, "state")
	collectLockPath = filepath.Join(agentStateDirWin, "collect.lock")
}

// dllSearchErr - почему не удалось оставить поиск DLL только в System32 (nil - удалось), см. hardenDLLSearch
var dllSearchErr error

// hardenDLLSearch - первым делом в main: DLL, которые загружают системные библиотеки по имени, ищутся только в
// System32, а не в каталоге exe (установщик запускают от администратора, и exe может лежать в «Загрузках»).
// SetDefaultDllDirectories есть с Windows 8 / Server 2012, на Server 2008 R2 - с обновлением KB2533623; без него
// install и uninstall запускаются только из каталога, куда пишут лишь администраторы (checkDLLSearch).
func hardenDLLSearch() {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetDefaultDllDirectories")
	if dllSearchErr = proc.Find(); dllSearchErr != nil {
		return
	}
	if r, _, err := proc.Call(windows.LOAD_LIBRARY_SEARCH_SYSTEM32); r == 0 {
		dllSearchErr = err
	}
}

// maxReportImages - образов в отчете Windows нет (в опросе поле не уходит)
const maxReportImages = 0

const maxAgentBinary = 256 << 20

// releaseInfo - release.json рядом с бинарником (пишет install.ps1 из подписанного манифеста)
type releaseInfo struct {
	Version  string `json:"version"`
	Released string `json:"released"`
	Build    string `json:"build"`
}

// agentStart - SHA-256 работающего бинарника и дата выпуска, если release.json записан именно
// для этой сборки
func agentStart() (build, released string) {
	// метка незавершенной команды собирать (agent_pending.go) - в каталоге состояния, куда служба пишет
	if st, err := os.Stat(agentStateDirWin); err == nil && st.IsDir() {
		pendingCollectFile = filepath.Join(agentStateDirWin, pendingCollectName)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", ""
	}
	build = fileSHA256(exe)
	if build == "" {
		return "", ""
	}
	return build, releasedFor(build, filepath.Join(filepath.Dir(exe), "release.json"))
}

func fileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxAgentBinary+1))
	if err != nil || n > maxAgentBinary {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func releasedFor(build, path string) string {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 4096 {
		return ""
	}
	var ri releaseInfo
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &ri) != nil || ri.Build != build {
		return ""
	}
	if _, err := time.Parse(time.RFC3339, ri.Released); err != nil {
		return ""
	}
	return ri.Released
}

// loadAgentConfig читает конфиг, если его могут читать только SYSTEM, Administrators и учетка
// этого процесса (служба NT SERVICE\kaskan-agent): в нем токен агента.
func loadAgentConfig(path string) (agentConfig, error) {
	var cfg agentConfig
	if err := checkConfigACL(path); err != nil {
		return cfg, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	// PowerShell 5 пишет UTF-8 с BOM; json его не принимает
	err = json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &cfg)
	return cfg, err
}

// Доступ, при котором файл можно прочитать или изменить
const configAccessMask = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.GENERIC_ALL |
	windows.GENERIC_READ | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE

// checkConfigACL - аналог «chmod 600» на Windows: владелец - только SYSTEM или Administrators (так его ставят
// install.ps1, установщик exe и запись конфига самообновлением, writeConfig), разрешающие записи DACL - только
// SYSTEM, Administrators, учетка процесса и служба kaskan-agent. Ссылки (reparse point) не принимаются.
// Раньше владельцем допускались и служба, и учетка процесса: владелец может сменить DACL, а служба
// должна только читать конфиг.
func checkConfigACL(path string) error {
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(path))
	if err != nil {
		return err
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%s is a link: refusing to read the config through it", path)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: read permissions: %w", path, err)
	}
	allowed := trustedConfigSIDs()
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !sidIn(owner, configOwnerSIDs()) {
		who := "unknown"
		if err == nil && owner != nil {
			who = sidName(owner)
		}
		return fmt.Errorf("%s must be owned by Administrators or SYSTEM (owner: %s): reinstall with install.ps1", path, who)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%s has no access list: anyone can read it", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: read access list: %w", path, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("%s: unexpected access entry type %d: set the permissions with install.ps1", path, ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || uint32(ace.Mask)&uint32(configAccessMask) == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sidIn(sid, allowed) {
			return fmt.Errorf("%s must be readable only by SYSTEM, Administrators and the kaskan-agent service "+
				"(found access for %s): reinstall with install.ps1", path, sidName(sid))
		}
	}
	return nil
}

// configOwnerSIDs - допустимые владельцы конфига: SYSTEM и Administrators
func configOwnerSIDs() []*windows.SID {
	var out []*windows.SID
	for _, s := range []string{"S-1-5-18", "S-1-5-32-544"} {
		if sid, err := windows.StringToSid(s); err == nil {
			out = append(out, sid)
		}
	}
	return out
}

// trustedConfigSIDs - кому DACL конфига может давать доступ: владельцы, служба kaskan-agent и учетка процесса
func trustedConfigSIDs() []*windows.SID {
	out := configOwnerSIDs()
	// SID службы считается из имени (как sc showsid): LookupSID не находит его, когда службы нет (update --auto
	// после sc delete), и собственный конфиг отвергался бы
	if sid, err := windows.StringToSid(serviceSID(serviceName)); err == nil {
		out = append(out, sid)
	}
	// настоящий токен: псевдодескриптор GetCurrentProcessToken на Windows 7 / 2008 R2 не работает
	if tok, err := windows.OpenCurrentProcessToken(); err == nil {
		if u, err := tok.GetTokenUser(); err == nil {
			out = append(out, u.User.Sid)
		}
		tok.Close()
	}
	return out
}

func sidIn(sid *windows.SID, list []*windows.SID) bool {
	for _, s := range list {
		if windows.EqualSid(sid, s) {
			return true
		}
	}
	return false
}

func sidName(sid *windows.SID) string {
	if name, dom, _, err := sid.LookupAccount(""); err == nil {
		return strings.TrimPrefix(dom+`\`+name, `\`)
	}
	return sid.String()
}

// restartBeforeCollect - SBOM (Syft) на Windows не строится: перезапуск перед сбором не нужен
func restartBeforeCollect() bool { return false }

// sbomStuckAfter - только для журнала (restartBeforeCollect на Windows всегда false)
const sbomStuckAfter time.Duration = 0
