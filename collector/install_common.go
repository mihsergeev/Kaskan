package main

// Установка агента самим exe на Windows (kaskan-agent.exe install, install_windows.go): части без вызовов
// Windows, их тесты идут на любой ОС. Порядок и требования - как у install.ps1: подписанный манифест,
// вшитые ключи релиза, токен установки не в аргументах, каталог данных сразу с закрытым DACL.

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

var (
	installTokenRe = regexp.MustCompile(`^kse_[A-Za-z0-9_-]{1,200}$`)
	agentTokenRe   = regexp.MustCompile(`^ksa_[A-Za-z0-9_-]{1,200}$`)
	ipDeniedRe     = regexp.MustCompile(`"reason":"([0-9A-Fa-f.:]{1,64})"`)
	hostnameJunk   = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	// работающий exe, переименованный при uninstall: его удаляет Windows при перезагрузке
	retiredRe = regexp.MustCompile(`^kaskan-agent\.exe\.[0-9a-f]{12}\.old$`)
	// временный файл writeSync (имя.tmp-<pid>), оставшийся от оборванной записи
	tmpFileRe   = regexp.MustCompile(`^(.+)\.tmp-[0-9]{1,10}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Файлы агента на Windows по именам: установщики (install.ps1 и kaskan-agent.exe install / uninstall) удаляют и
// принимают только их. Самообновление добавляет к файлам установки .prev (прежняя сборка для отката) и
// описание задачи планировщика, к каталогу данных - update.json и замок update.lock.
var (
	installFiles = []string{"kaskan-agent.exe", "kaskan-agent.exe.new", "kaskan-agent.exe.prev", "version.txt",
		"release.json", "release.json.prev", "kaskan-agent-update.xml"}
	dataFiles = []string{"agent.conf", "agent.conf.new", "update.json", "update.lock"}
)

const (
	// updateTaskName - задача планировщика самообновления (корень библиотеки задач)
	updateTaskName = "kaskan-agent-update"
	// updateTaskFile - ее описание рядом с exe: по нему служба сообщает, что самообновление установлено
	updateTaskFile = "kaskan-agent-update.xml"
)

// ownedName - name - одно из имен list или временный файл writeSync от него (name.tmp-<pid>)
func ownedName(list []string, name string) bool {
	if has(list, name) {
		return true
	}
	m := tmpFileRe.FindStringSubmatch(name)
	return m != nil && has(list, m[1])
}

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// updateTaskXML - задача kaskan-agent-update (схема 1.2: есть с Windows 7 / Server 2008 R2) в UTF-16 с BOM, как
// ее ждет schtasks /XML: от SYSTEM, раз в 6 часов со случайной задержкой до часа (как таймер systemd на Linux:
// OnUnitActiveSec=6h, RandomizedDelaySec=1h) и через 20 минут после загрузки; пропущенный запуск - при первой
// возможности; одна копия за раз, не дольше часа. start - начало расписания (часы сервера, без пояса).
func updateTaskXML(exe string, start time.Time) []byte {
	esc := func(s string) string {
		var b bytes.Buffer
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	text := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Kaskan: installs a signed kaskan-agent update from the panel (kaskan-agent.exe update --auto). Off: kaskan-agent.exe auto-update off</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Repetition>
        <Interval>PT6H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>` + start.Format("2006-01-02T15:04:05") + `</StartBoundary>
      <Enabled>true</Enabled>
      <RandomDelay>PT1H</RandomDelay>
    </TimeTrigger>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT20M</Delay>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>"` + esc(exe) + `"</Command>
      <Arguments>update --auto</Arguments>
    </Exec>
  </Actions>
</Task>
`
	u := utf16.Encode([]rune(strings.ReplaceAll(text, "\n", "\r\n")))
	out := make([]byte, 2, 2+2*len(u))
	out[0], out[1] = 0xff, 0xfe
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

// splitMultiSZ - строки значения REG_MULTI_SZ (UTF-16LE) с пустыми: в PendingFileRenameOperations пустая цель
// значит «удалить». Снимается только завершающий нуль списка.
func splitMultiSZ(raw []byte) []string {
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	// «a\0\0\0» - строка a, пустая строка (удалить) и завершающий нуль списка
	if len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	var out []string
	from, text := 0, false
	for i, c := range u {
		if c == 0 {
			out = append(out, string(utf16.Decode(u[from:i])))
			from = i + 1
		} else {
			text = true
		}
	}
	if !text {
		return nil
	}
	if from < len(u) { // последняя строка без своего нуля
		out = append(out, string(utf16.Decode(u[from:])))
	}
	return out
}

// pendingConflicts - операции при перезагрузке (PendingFileRenameOperations: пары «источник, цель»), которые
// удалят или переименуют что-то в каталогах dirs или положат туда файл. Такая запись (от прежнего удаления
// руками или чужого инструмента) после перезагрузки удалила бы только что установленный exe. Не мешают наши
// kaskan-agent.exe.<12 hex>.old на удаление и удаление самого каталога: непустой каталог Windows не удаляет.
// canon приводит путь к полному длинному виду (8.3 -> длинные имена), nil - как есть.
func pendingConflicts(items, dirs []string, canon func(string) string) []string {
	norm := func(p string) string {
		p = strings.TrimPrefix(p, "!") // «!» перед целью - заменить существующий файл
		for _, pre := range []string{`\??\`, `\\?\`, `\\.\`} {
			p = strings.TrimPrefix(p, pre)
		}
		if canon != nil {
			p = canon(p)
		}
		return strings.TrimRight(strings.ToLower(p), `\`)
	}
	inside := func(p string) (root, in bool) {
		for _, d := range dirs {
			d = norm(d)
			if p == d {
				return true, true
			}
			if strings.HasPrefix(p, d+`\`) {
				return false, true
			}
		}
		return false, false
	}
	var out []string
	for i := 0; i < len(items); i += 2 {
		src, dst := items[i], ""
		if i+1 < len(items) {
			dst = items[i+1]
		}
		if src == "" {
			continue
		}
		s := norm(src)
		root, in := inside(s)
		if dst == "" {
			ours := !root && in && retiredRe.MatchString(s[strings.LastIndex(s, `\`)+1:])
			if in && !root && !ours {
				out = append(out, src)
			}
			continue
		}
		if _, din := inside(norm(dst)); in || din {
			out = append(out, src+" -> "+strings.TrimPrefix(dst, "!"))
		}
	}
	return out
}

// windowsManifest - манифест сборок Windows для этой сборки: у legacy (Go 1.20) свой, его не читает install.ps1
func windowsManifest(legacy bool) (manifest, signature string) {
	if legacy {
		return "manifest-windows-legacy.txt", "manifest-windows-legacy.sig"
	}
	return "manifest-windows.txt", "manifest-windows.sig"
}

func parseWindowsManifest(data []byte, legacy bool) (releaseManifest, error) {
	if legacy {
		return parseManifestLines(data, legacyArtifactRe)
	}
	return parseManifestLines(data, windowsArtifactRe)
}

// serviceSID - SID службы (NT SERVICE\имя): S-1-5-80- и SHA-1 имени в верхнем регистре (UTF-16LE), как его
// считает Windows (sc.exe showsid). Не зависит от того, создана ли служба.
func serviceSID(name string) string {
	u := utf16.Encode([]rune(strings.ToUpper(name)))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	h := sha1.Sum(b)
	parts := make([]string, 5)
	for i := range parts {
		parts[i] = fmt.Sprint(binary.LittleEndian.Uint32(h[4*i:]))
	}
	return "S-1-5-80-" + strings.Join(parts, "-")
}

// Дескрипторы каталога данных, как в install.ps1: владелец Administrators, DACL защищен от наследования из
// ProgramData (там Users могут создавать файлы и папки). Служба читает каталог и пишет только в state.
func dataDirSDDL(svc string) string {
	return "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + svc + ")"
}

func stateDirSDDL(svc string) string {
	return "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;" + svc + ")"
}

func confSDDL(svc string) string {
	return "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;" + svc + ")"
}

// enrollHostname - имя сервера для панели: только [A-Za-z0-9._-], до 200 знаков (как install.ps1)
func enrollHostname(name string) string {
	name = hostnameJunk.ReplaceAllString(name, "")
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

func enrollBody(hostname, osVersion, arch string) []byte {
	body, _ := json.Marshal(struct {
		Mode      string   `json:"mode"`
		Hostname  string   `json:"hostname"`
		OSID      string   `json:"os_id"`
		OSVersion string   `json:"os_version"`
		Arch      string   `json:"arch"`
		HostKeys  []string `json:"host_keys"`
	}{"agent", enrollHostname(hostname), "windows", osVersion, arch, []string{}})
	return body
}

// parseInstallAnswer - ответ панели на регистрацию: строки key=value
func parseInstallAnswer(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

// installPanelError - понятная причина отказа панели при установке
func installPanelError(err error, panel string) error {
	var pe panelError
	var trust panelTrustError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &trust), errors.As(err, &unknown):
		// сеть в порядке, не доверяем сертификату: «недоступна» здесь сбивает с толку
		return fmt.Errorf("%s answered, but its TLS certificate is not trusted (%v). A certificate from a public "+
			"CA is checked with the roots built into kaskan-agent.exe; for a private CA import its root into "+
			"Local Computer > Trusted Root Certification Authorities", panel, err)
	case errors.As(err, &host), errors.As(err, &invalid):
		return fmt.Errorf("%s answered, but its TLS certificate does not fit (%v): check the panel address "+
			"and its certificate", panel, err)
	case !errors.As(err, &pe):
		return fmt.Errorf("the panel is unreachable (%v): check that this server reaches %s over HTTPS", err, panel)
	}
	switch {
	case strings.Contains(pe.Body, `"ip_denied"`):
		ip := ""
		if m := ipDeniedRe.FindStringSubmatch(pe.Body); m != nil {
			ip = m[1]
		}
		return fmt.Errorf("the panel does not accept this server: the request came from %s. Allow the address "+
			"in the panel's connection window (the Allow button) and run the command again", ip)
	case pe.Code == 401:
		return errors.New("the panel did not accept the installation token (expired or already used?): " +
			"get the command in the panel again")
	case pe.Code == 429:
		return errors.New("too many failed attempts from this address: wait 15 minutes")
	}
	return fmt.Errorf("the panel answered %d", pe.Code)
}
