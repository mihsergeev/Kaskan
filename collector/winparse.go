package main

// Разбор данных Windows без вызовов Windows API: значения реестра и таблицы iphlpapi приходят
// сюда уже прочитанными (collect_windows.go), поэтому разбор проверяется тестами на фикстурах и
// на Linux. Сам сбор - только в *_windows.go.

import (
	"encoding/binary"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxWinPrograms = 5000
	maxWinHotfixes = 500
	maxWinFeatures = 500
)

// ---------------------------------------------------------------- ОС

// winVersion - значения HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
type winVersion struct {
	ProductName      string
	EditionID        string
	InstallationType string
	DisplayVersion   string
	ReleaseID        string
	CurrentBuild     string
	UBR              int
	BuildLabEx       string
	// CurrentVersion - «6.1», «6.3»; у Windows 10+ там навсегда «6.3», версия 10.0 - по сборке
	CurrentVersion string
	// KernelFile - версия файла ntoskrnl.exe (6.1.7601.28117): у 6.x нет UBR, ревизию ядра знает только файл
	KernelFile string
}

// win10Build - первая сборка Windows 10 / Server 2016 (10.0); ниже - Windows 6.x (2008 - 2012 R2, 7, 8.1)
const win10Build = 10240

var (
	winVersionRe = regexp.MustCompile(`^6\.[0-3]$`)
	fileVerRe    = regexp.MustCompile(`^\d{1,5}\.\d{1,5}\.\d{1,6}\.\d{1,7}$`)
)

// winNTVersion - «10.0» для сборок 10240+, иначе CurrentVersion из реестра («6.1»); не узнать - "".
func winNTVersion(build int, current string) string {
	if build >= win10Build {
		return "10.0"
	}
	if winVersionRe.MatchString(strings.TrimSpace(current)) {
		return strings.TrimSpace(current)
	}
	switch build {
	case 6002, 6003:
		return "6.0"
	case 7601:
		return "6.1"
	case 9200:
		return "6.2"
	case 9600:
		return "6.3"
	}
	return ""
}

// winOS - host.os, host.kernel и начало объекта windows из CurrentVersion. Windows 11 в
// ProductName по-прежнему пишет «Windows 10»: клиентская сборка 22000+ - это Windows 11.
func winOS(v winVersion) (OSInfo, Kernel, WindowsInfo) {
	build, _ := strconv.Atoi(strings.TrimSpace(v.CurrentBuild))
	kind := winInstallType(v.InstallationType)
	raw := clip(strings.TrimSpace(v.ProductName), 200)
	product := clip(raw, 100)
	// Windows 11 оставляет в ProductName «Windows 10 ...»: отличает его только сборка
	if build >= 22000 && strings.HasPrefix(product, "Windows 10") {
		product = "Windows 11" + strings.TrimPrefix(product, "Windows 10")
	}
	display := clip(strings.TrimSpace(v.DisplayVersion), 16)
	if display == "" {
		// Windows Server 2016/2019: DisplayVersion еще нет, есть ReleaseId (1607, 1809)
		display = clip(strings.TrimSpace(v.ReleaseID), 16)
	}
	name := "Windows"
	if strings.HasPrefix(kind, "Server") || strings.HasPrefix(product, "Windows Server") {
		name = "Windows Server"
	}
	if product == "" {
		product = name
	}
	osi := OSInfo{ID: "windows", Name: name, PrettyName: product, VersionCodename: display}
	k := Kernel{Installed: []string{}, Version: clip(strings.TrimSpace(v.BuildLabEx), 100)}
	nt := winNTVersion(build, v.CurrentVersion)
	kernelFile := strings.TrimSpace(v.KernelFile)
	// версия ядра - только у 6.x и только той же ветки (6.1.7601.x у сборки 7601): иначе файл чужой или подменен
	if build >= win10Build || !fileVerRe.MatchString(kernelFile) || nt == "" ||
		!strings.HasPrefix(kernelFile, fmt.Sprintf("%s.%d.", nt, build)) {
		kernelFile = ""
	}
	if build > 0 && nt != "" {
		osi.VersionID = fmt.Sprintf("%s.%d", nt, build)
		switch {
		case build >= win10Build:
			k.Release = fmt.Sprintf("%s.%d.%d", nt, build, v.UBR)
		case kernelFile != "":
			// у 6.x нет UBR: ревизия - версия файла ядра
			k.Release = kernelFile
		default:
			k.Release = fmt.Sprintf("%s.%d.0", nt, build)
		}
	}
	w := WindowsInfo{
		EditionID: clip(strings.TrimSpace(v.EditionID), 64), ProductNameRaw: raw, InstallationType: kind, DisplayVersion: display,
		Version: nt, Build: build, UBR: v.UBR, KernelBuild: kernelFile, Hotfixes: []Hotfix{}, Features: []string{},
		Security: winSecurityUnknown(),
	}
	return osi, k, w
}

// winInstallType - "Server" | "Server Core" | "Client"; другие значения (Nano Server) - как есть
func winInstallType(s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToLower(s) {
	case "server":
		return "Server"
	case "server core":
		return "Server Core"
	case "client":
		return "Client"
	}
	return clip(s, 32)
}

// winVirt - гипервизор по строкам BIOS (HKLM\HARDWARE\DESCRIPTION\System\BIOS), те же имена,
// что у detectVirt на Linux
func winVirt(manufacturer, product string) string {
	vendor := strings.ToLower(manufacturer + " " + product)
	for _, v := range []struct{ needle, name string }{
		{"qemu", "kvm"}, {"kvm", "kvm"}, {"vmware", "vmware"}, {"virtualbox", "virtualbox"},
		{"virtual machine", "hyper-v"}, {"xen", "xen"}, {"amazon", "aws"}, {"google", "gce"},
		{"openstack", "openstack"}, {"digitalocean", "kvm"}, {"hetzner", "kvm"},
	} {
		if strings.Contains(vendor, v.needle) {
			return v.name
		}
	}
	if strings.TrimSpace(vendor) == "" {
		return ""
	}
	return "none"
}

// ---------------------------------------------------------------- программы

// uninstallEntry - подраздел ...\CurrentVersion\Uninstall (64- или 32-битное представление)
type uninstallEntry struct {
	Key             string
	DisplayName     string
	DisplayVersion  string
	Publisher       string
	SystemComponent uint32
	ParentKeyName   string
	ReleaseType     string
	IsMinorUpgrade  uint32
	Arch            string // x64 | x86
}

// programArch - разрядность программы. Ветка реестра (WOW6432Node) говорит о разрядности установщика:
// 64-битные Chrome и Edge пишут запись удаления из 32-битного апдейтера. Каталог установки в 64-битном
// Program Files значит x64. pf64, pf86 - %ProgramFiles% и %ProgramFiles(x86)% 64-битного процесса.
func programArch(viewArch, installLocation, displayIcon, pf64, pf86 string) string {
	if viewArch != "x86" || pf64 == "" {
		return viewArch
	}
	norm := func(p string) string {
		p = strings.TrimSpace(p)
		// DisplayIcon: "C:\...\chrome.exe",0 - путь до номера значка
		if i := strings.LastIndex(p, ","); i > 0 && !strings.ContainsAny(p[i:], `\/`) {
			p = p[:i]
		}
		return strings.ToLower(strings.Trim(strings.TrimSpace(p), `"`))
	}
	under := func(p, dir string) bool {
		dir = strings.ToLower(strings.TrimRight(dir, `\`))
		return dir != "" && strings.HasPrefix(p, dir+`\`)
	}
	for _, p := range []string{installLocation, displayIcon} {
		p = norm(p)
		switch {
		case p == "":
			continue
		case under(p, pf86) && !strings.EqualFold(pf86, pf64):
			return "x86"
		case under(p, pf64):
			return "x64"
		}
	}
	return viewArch
}

var kbKeyRe = regexp.MustCompile(`(?i)^KB\d{6,8}`)

// winPrograms - установленные программы для packages: без системных компонентов
// (SystemComponent=1), без записей-обновлений (ParentKeyName, ReleaseType, KB...) и без
// повторов (одна программа бывает в обоих представлениях реестра).
func winPrograms(entries []uninstallEntry) []Package {
	seen := map[string]bool{}
	out := []Package{}
	for _, e := range entries {
		name := clip(strings.TrimSpace(e.DisplayName), 200)
		if name == "" || e.SystemComponent == 1 || e.IsMinorUpgrade == 1 || strings.TrimSpace(e.ParentKeyName) != "" ||
			kbKeyRe.MatchString(e.Key) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.ReleaseType)) {
		case "update", "hotfix", "security update", "service pack", "update rollup":
			continue
		}
		p := Package{Name: name, Version: clip(strings.TrimSpace(e.DisplayVersion), 100), Type: "windows-program",
			Source: clip(strings.TrimSpace(e.Publisher), 200), Arch: e.Arch}
		key := p.Name + "\x00" + p.Version + "\x00" + p.Source + "\x00" + p.Arch
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !strings.EqualFold(a.Name, b.Name) {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Arch < b.Arch
	})
	if len(out) > maxWinPrograms {
		out = out[:maxWinPrograms]
	}
	return out
}

// ---------------------------------------------------------------- обновления (KB)

// cbsPackage - подраздел Component Based Servicing\Packages: имя пакета, состояние и время установки
type cbsPackage struct {
	Name            string
	InstallLocation string
	CurrentState    uint32
	InstallTime     time.Time
}

var kbRe = regexp.MustCompile(`(?i)\bKB(\d{6,8})\b|[-_]KB(\d{6,8})[-_.~\\]`)

// cbsInstalled - пакет сейчас стоит: 0x70 установлен, 0x80 постоянный, 0x05 будет удален при
// перезагрузке (действует до нее). Ожидающие установки (0x60) еще не действуют, замененные
// (0x50) - уже нет.
func cbsInstalled(state uint32) bool { return state == 0x70 || state == 0x80 || state == 0x05 }

// cbsKB - номер KB пакета: из имени (Package_for_KB5041160~...) или, у накопительных
// (Package_for_RollupFix~...), из пути, откуда пакет ставился (...\Windows10.0-KB5041160-x64...)
func cbsKB(p cbsPackage) string {
	for _, s := range []string{p.Name, p.InstallLocation} {
		if m := kbRe.FindStringSubmatch(s); m != nil {
			return "KB" + m[1] + m[2]
		}
	}
	return ""
}

// winHotfixes - установленные KB по пакетам CBS (то же, из чего строится Win32_QuickFixEngineering,
// без WMI): одна запись на KB с самой ранней датой установки, новые первыми, не больше
// maxWinHotfixes. lastUpdate - время самой поздней установки (RFC 3339) или "".
func winHotfixes(pkgs []cbsPackage) (hotfixes []Hotfix, lastUpdate string) {
	first := map[string]time.Time{}
	var last time.Time
	for _, p := range pkgs {
		if !cbsInstalled(p.CurrentState) {
			continue
		}
		kb := cbsKB(p)
		if kb == "" {
			continue
		}
		t, ok := first[kb]
		if !ok || (!p.InstallTime.IsZero() && (t.IsZero() || p.InstallTime.Before(t))) {
			first[kb] = p.InstallTime
		}
		if p.InstallTime.After(last) {
			last = p.InstallTime
		}
	}
	hotfixes = []Hotfix{}
	for kb, t := range first {
		h := Hotfix{ID: kb}
		if !t.IsZero() {
			h.InstalledOn = t.UTC().Format("2006-01-02")
		}
		hotfixes = append(hotfixes, h)
	}
	sort.Slice(hotfixes, func(i, j int) bool {
		a, b := hotfixes[i], hotfixes[j]
		if a.InstalledOn != b.InstalledOn {
			return a.InstalledOn > b.InstalledOn
		}
		return a.ID > b.ID
	})
	if len(hotfixes) > maxWinHotfixes {
		hotfixes = hotfixes[:maxWinHotfixes]
	}
	if !last.IsZero() {
		lastUpdate = last.UTC().Format(time.RFC3339)
	}
	return hotfixes, lastUpdate
}

// filetime - FILETIME (100 нс с 1601-01-01) в time.Time; 0 - нулевое время
func filetime(v uint64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601-01-01 .. 1970-01-01 в 100 нс
	if v < epochDiff {
		return time.Time{}
	}
	d := v - epochDiff
	return time.Unix(int64(d/10000000), int64(d%10000000)*100).UTC()
}

// filetimeBytes - FILETIME из REG_BINARY (8 байт, little endian)
func filetimeBytes(b []byte) time.Time {
	if len(b) != 8 {
		return time.Time{}
	}
	return filetime(binary.LittleEndian.Uint64(b))
}

// ---------------------------------------------------------------- порты

// sockRow - строка таблицы GetExtendedTcpTable/GetExtendedUdpTable
type sockRow struct {
	Proto string
	Addr  string
	Port  int
	PID   int
}

// Размеры строк MIB_*_OWNER_PID: TCP 6 DWORD, TCP6 16+4+4+16+4+4+4+4, UDP 3 DWORD, UDP6 16+4+4+4
const (
	tcpRowSize   = 24
	tcp6RowSize  = 56
	udpRowSize   = 12
	udp6RowSize  = 28
	mibTCPListen = 2
)

// parseSockTable разбирает буфер таблицы (dwNumEntries и строки). proto: tcp, tcp6, udp, udp6.
// Порт в таблице - в сетевом порядке байт в младших двух байтах DWORD, адрес IPv4 - как в памяти.
func parseSockTable(buf []byte, proto string) ([]sockRow, error) {
	if len(buf) < 4 {
		return nil, fmt.Errorf("%s table: short buffer", proto)
	}
	n := int(binary.LittleEndian.Uint32(buf))
	size := map[string]int{"tcp": tcpRowSize, "tcp6": tcp6RowSize, "udp": udpRowSize, "udp6": udp6RowSize}[proto]
	if size == 0 {
		return nil, fmt.Errorf("unknown proto %q", proto)
	}
	if n < 0 || n > (len(buf)-4)/size {
		return nil, fmt.Errorf("%s table: %d rows do not fit %d bytes", proto, n, len(buf))
	}
	port := func(b []byte) int { return int(b[0])<<8 | int(b[1]) }
	dword := func(b []byte) int { return int(binary.LittleEndian.Uint32(b)) }
	rows := make([]sockRow, 0, n)
	for i := 0; i < n; i++ {
		r := buf[4+i*size : 4+(i+1)*size]
		var row sockRow
		switch proto {
		case "tcp":
			if dword(r[0:4]) != mibTCPListen {
				continue
			}
			row = sockRow{Addr: net.IP(r[4:8]).String(), Port: port(r[8:12]), PID: dword(r[20:24])}
		case "tcp6":
			if dword(r[48:52]) != mibTCPListen {
				continue
			}
			row = sockRow{Addr: ip16(r[0:16]), Port: port(r[20:24]), PID: dword(r[52:56])}
		case "udp":
			row = sockRow{Addr: net.IP(r[0:4]).String(), Port: port(r[4:8]), PID: dword(r[8:12])}
		case "udp6":
			row = sockRow{Addr: ip16(r[0:16]), Port: port(r[20:24]), PID: dword(r[24:28])}
		}
		row.Proto = proto
		rows = append(rows, row)
	}
	return rows, nil
}

func ip16(b []byte) string {
	ip := make(net.IP, 16)
	copy(ip, b)
	if v4 := ip.To4(); v4 != nil && !ip.Equal(net.IPv6zero) {
		return v4.String() // ::ffff:a.b.c.d
	}
	return ip.String()
}

// winListeners - строки таблиц в listening: без повторов, с именем процесса, сортировка как на Linux
func winListeners(rows []sockRow, procs map[int]string, users map[int]string) []Listener {
	seen := map[string]bool{}
	out := []Listener{}
	for _, s := range rows {
		key := fmt.Sprintf("%s|%s|%d", s.Proto, s.Addr, s.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		l := Listener{Proto: s.Proto, Address: s.Addr, Port: s.Port, PID: s.PID}
		switch s.PID {
		case 0:
			l.Process = "System Idle Process"
		case 4:
			// порты ядра (http.sys, SMB, WinRM через http.sys): процесс System
			l.Process = "System"
		default:
			l.Process = clip(procs[s.PID], 64)
		}
		l.User = users[s.PID]
		out = append(out, l)
		if len(out) >= 2000 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
	return out
}

// ---------------------------------------------------------------- учетки

// winMemberName - имя члена группы из NetLocalGroupGetMembers («ДОМЕН\имя»): локальные учетки
// (домен - имя компьютера) - просто имя, как в users.accounts; доменные и встроенные - как есть
func winMemberName(domainAndName, computer string) string {
	dom, name, ok := strings.Cut(domainAndName, `\`)
	if ok && computer != "" && strings.EqualFold(dom, computer) {
		return clip(name, 256)
	}
	return clip(domainAndName, 256)
}

// ---------------------------------------------------------------- безопасность

// windowsSecurityKeys - ключи windows.security: всегда все, неизвестное - "unknown"
var windowsSecurityKeys = []string{
	"smb1_enabled", "rdp_enabled", "rdp_nla", "defender_realtime", "defender_signature_age_days",
	"firewall_domain", "firewall_private", "firewall_public", "tls10_server", "tls11_server",
	"llmnr_disabled", "winrm_listener", "uac_enabled", "lsa_ppl", "credential_guard", "auto_update",
	"reboot_pending",
}

// svcState - состояние службы: "" - нет такой службы, иначе running | stopped | ...
type svcState string

const (
	svcAbsent  svcState = ""
	svcRunning svcState = "running"
	svcStopped svcState = "stopped"
)

// tlsProto - SCHANNEL\Protocols\TLS 1.x\Server
type tlsProto struct {
	Enabled           *uint32
	DisabledByDefault *uint32
}

// winSecInput - прочитанные значения реестра и состояния служб; nil - значения нет
type winSecInput struct {
	Build  int
	Server bool
	Now    time.Time

	SMB1Value       *uint32 // LanmanServer\Parameters\SMB1
	SMB1DriverStart *uint32 // Services\srv\Start (драйвер сервера SMB1), nil - драйвера нет

	DenyTS, DenyTSPolicy *uint32 // fDenyTSConnections: Terminal Server и политика
	NLA, NLAPolicy       *uint32 // UserAuthentication: RDP-Tcp и политика

	Defender                               svcState // WinDefend
	DisableRealtime, DisableRealtimePolicy *uint32
	SignaturesUpdated                      time.Time

	Firewall svcState   // MpsSvc
	FwLocal  [3]*uint32 // EnableFirewall: Domain, Standard (private), Public
	FwPolicy [3]*uint32 // то же из политики

	TLS10, TLS11 tlsProto

	EnableMulticast *uint32 // политика DNSClient

	WinRM          svcState
	WinRMListeners int  // подразделов WSMAN\Listener; -1 - раздел не прочитать (нет прав)
	WinRMPort      bool // слушается 5985/5986
	PortsKnown     bool // таблицы TCP прочитаны: отсутствие 5985/5986 что-то значит

	EnableLUA *uint32
	RunAsPPL  *uint32
	// LsaCfgFlags: Lsa и политика DeviceGuard
	LsaCfgFlags, LsaCfgFlagsPolicy *uint32

	NoAutoUpdate, AUOptions *uint32
	// AUOptionsLocal - AUOptions вне политики (...\WindowsUpdate\Auto Update): настройка панели
	// управления у Windows 6.x; у Windows 10+ этот ключ не действует
	AUOptionsLocal *uint32
	WUStart        *uint32 // Services\wuauserv\Start

	// RebootKeys - разделы-признаки ожидающей перезагрузки (WindowsUpdate RebootRequired, CBS RebootPending):
	// true - раздел есть, false - нет, nil - проверить не удалось. Пусто - не проверялось (unknown)
	RebootKeys []*bool

	// ServicesFailed - службы перечислить не удалось: состояние Defender, фаервола и WinRM неизвестно
	ServicesFailed bool
	// Unreadable - ключи security, у которых значение есть, но прочитать его не удалось (нет
	// доступа, другой тип): они unknown, а не умолчание Windows
	Unreadable map[string]bool
}

func tf(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// pick - значение политики, если задано, иначе локальное
func pick(policy, local *uint32) *uint32 {
	if policy != nil {
		return policy
	}
	return local
}

// winSecurityUnknown - все ключи windows.security со значением "unknown"
func winSecurityUnknown() map[string]string {
	s := map[string]string{}
	for _, k := range windowsSecurityKeys {
		s[k] = "unknown"
	}
	return s
}

// winSecurity - windows.security из прочитанных значений. Значения по умолчанию - как у Windows
// без настройки; где умолчание зависит от выпуска и его не узнать из реестра - "unknown".
func winSecurity(in winSecInput) map[string]string {
	s := winSecurityUnknown()
	// SMB1: сервер SMB1 - драйвер srv; с Windows Server 2019 / 10 1709 его нет без компонента SMB1
	switch {
	case in.SMB1Value != nil && *in.SMB1Value == 0:
		s["smb1_enabled"] = "false"
	case in.SMB1DriverStart == nil || *in.SMB1DriverStart == 4:
		s["smb1_enabled"] = "false"
	default:
		s["smb1_enabled"] = "true"
	}
	if v := pick(in.DenyTSPolicy, in.DenyTS); v != nil {
		s["rdp_enabled"] = tf(*v == 0)
	} else {
		s["rdp_enabled"] = "false" // по умолчанию подключения запрещены
	}
	if v := pick(in.NLAPolicy, in.NLA); v != nil {
		s["rdp_nla"] = tf(*v != 0)
	} else if in.Build <= 0 || in.Build >= 9200 {
		s["rdp_nla"] = "true" // по умолчанию с Windows Server 2012
	}
	legacy := in.Build > 0 && in.Build < win10Build
	switch {
	case in.Defender == svcAbsent && legacy && in.Server:
		// у Windows Server до 2016 встроенного антивируса нет: «выключен» было бы ложной находкой
	case in.Defender == svcAbsent:
		s["defender_realtime"] = "false"
	case in.Defender != svcRunning:
		s["defender_realtime"] = "false"
	default:
		v := pick(in.DisableRealtimePolicy, in.DisableRealtime)
		s["defender_realtime"] = tf(v == nil || *v == 0)
		if !in.SignaturesUpdated.IsZero() && !in.Now.IsZero() {
			days := int(in.Now.Sub(in.SignaturesUpdated).Hours() / 24)
			s["defender_signature_age_days"] = strconv.Itoa(maxOf(days, 0))
		}
	}
	for i, key := range []string{"firewall_domain", "firewall_private", "firewall_public"} {
		switch {
		case in.Firewall != svcRunning:
			s[key] = "false"
		default:
			v := pick(in.FwPolicy[i], in.FwLocal[i])
			s[key] = tf(v == nil || *v != 0)
		}
	}
	s["tls10_server"] = tlsState(in.TLS10, in.Build, true)
	// TLS 1.1 у Windows 7 / Server 2008 R2 и старше есть, но без настройки выключен
	s["tls11_server"] = tlsState(in.TLS11, in.Build, in.Build <= 0 || in.Build >= 9200)
	s["llmnr_disabled"] = tf(in.EnableMulticast != nil && *in.EnableMulticast == 0)
	// listener WinRM работает через HTTP.sys: открытый 5985/5986 виден в таблице TCP (процесс System)
	switch {
	case in.WinRMPort:
		s["winrm_listener"] = "true"
	case in.WinRM == svcRunning && in.WinRMListeners > 0:
		s["winrm_listener"] = "true" // listener настроен - возможно, на своем порту
	case in.PortsKnown:
		s["winrm_listener"] = "false"
	case in.ServicesFailed:
		s["winrm_listener"] = "unknown"
	case in.WinRM != svcRunning:
		s["winrm_listener"] = "false" // без службы WinRM listener не работает
	case in.WinRMListeners < 0:
		s["winrm_listener"] = "unknown"
	default:
		s["winrm_listener"] = "false"
	}
	s["uac_enabled"] = tf(in.EnableLUA == nil || *in.EnableLUA != 0)
	switch {
	case in.Build > 0 && in.Build < 9600:
		// защиты LSA (RunAsPPL) до Windows 8.1 / Server 2012 R2 нет: значение в реестре ничего не значит
	case in.RunAsPPL != nil:
		s["lsa_ppl"] = tf(*in.RunAsPPL == 1 || *in.RunAsPPL == 2)
	case !in.Server && in.Build >= 22621:
		// Windows 11 22H2+: на новых установках защита LSA бывает включена без значения в реестре
	default:
		s["lsa_ppl"] = "false"
	}
	switch v := pick(in.LsaCfgFlagsPolicy, in.LsaCfgFlags); {
	case legacy:
		// Credential Guard появился в Windows 10 / Server 2016
	case v != nil:
		s["credential_guard"] = tf(*v == 1 || *v == 2)
	case !in.Server && in.Build >= 22621:
		// Windows 11 22H2+ включает Credential Guard по умолчанию на подходящем железе
	default:
		s["credential_guard"] = "false"
	}
	switch {
	case in.WUStart != nil && *in.WUStart == 4:
		s["auto_update"] = "false"
	case in.NoAutoUpdate != nil && *in.NoAutoUpdate == 1:
		s["auto_update"] = "false"
	case in.AUOptions != nil:
		// 4 - скачивать и ставить по расписанию; 2, 3 - только уведомлять или скачивать
		s["auto_update"] = tf(*in.AUOptions == 4)
	case legacy && in.AUOptionsLocal != nil:
		// Windows 6.x: 1 - не проверять, 2 - уведомлять, 3 - скачивать, 4 - ставить автоматически
		s["auto_update"] = tf(*in.AUOptionsLocal == 4)
	case !in.Server:
		s["auto_update"] = "true"
	}
	s["reboot_pending"] = rebootState(in.RebootKeys)
	if in.ServicesFailed {
		for _, k := range []string{"defender_realtime", "defender_signature_age_days", "firewall_domain",
			"firewall_private", "firewall_public"} {
			s[k] = "unknown"
		}
	}
	for k := range in.Unreadable {
		if _, ok := s[k]; ok {
			s[k] = "unknown"
		}
	}
	return s
}

// rebootState - "true", если есть хоть один признак ожидающей перезагрузки; "unknown", если признаков нет,
// но какой-то раздел не прочитан (отказ в доступе - не «перезагрузка не нужна»); иначе "false"
func rebootState(keys []*bool) string {
	if len(keys) == 0 {
		return "unknown"
	}
	state := "false"
	for _, k := range keys {
		switch {
		case k == nil:
			state = "unknown"
		case *k:
			return "true"
		}
	}
	return state
}

// tlsState - TLS 1.0/1.1 на стороне сервера (SCHANNEL). Без настройки они включены до
// Windows 11 24H2 / Server 2025 (сборка 26100); там умолчание проверяем не по реестру - "unknown".
// onByDefault false - протокол у этой сборки без настройки выключен (TLS 1.1 у 2008 R2 и старше).
func tlsState(p tlsProto, build int, onByDefault bool) string {
	switch {
	case p.Enabled != nil && *p.Enabled == 0:
		return "false"
	case p.DisabledByDefault != nil && *p.DisabledByDefault != 0:
		return "false"
	case p.Enabled != nil:
		return "true"
	case build > 0 && build < 26100:
		return tf(onByDefault)
	}
	return "unknown"
}

// winFirewall - сводка фаервола для общего раздела firewall
func winFirewall(sec map[string]string, inboundBlock [3]*uint32, rules int) Firewall {
	fw := Firewall{Backend: "windows-firewall", Rules: rules}
	policy := ""
	for i, key := range []string{"firewall_domain", "firewall_private", "firewall_public"} {
		if sec[key] != "true" {
			continue
		}
		fw.Active = true
		// DefaultInboundAction: 1 (или нет значения) - блокировать, 0 - разрешать
		if v := inboundBlock[i]; v != nil && *v == 0 {
			policy = "accept"
		} else if policy == "" {
			policy = "drop"
		}
	}
	fw.InputPolicy = policy
	return fw
}

// fwRuleActiveInbound - правило из FirewallRules («v2.30|Action=Allow|Active=TRUE|Dir=In|...»)
// включено и для входящих
func fwRuleActiveInbound(rule string) bool {
	return strings.Contains(rule, "|Active=TRUE|") && strings.Contains(rule, "|Dir=In|")
}

// imagePathExe - путь к exe из ImagePath службы: в кавычках или до первого пробела после .exe
func imagePathExe(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			return s[1 : end+1]
		}
		return ""
	}
	if i := strings.Index(strings.ToLower(s), ".exe"); i >= 0 {
		return s[:i+4]
	}
	return s
}

// ---------------------------------------------------------------- продукты Microsoft поверх ОС

const maxMSProducts = 200

var (
	msBuildRe   = regexp.MustCompile(`^\d{1,5}(?:\.\d{1,6}){1,3}$`)
	dotnetVerRe = regexp.MustCompile(`^\d{1,2}\.\d{1,2}\.\d{1,4}$`)
)

// exchangeSetup - значения HKLM\SOFTWARE\Microsoft\ExchangeServer\v15\Setup
type exchangeSetup struct {
	InstallPath                                        string
	ProductMajor, ProductMinor, BuildMajor, BuildMinor *uint32
}

// exchangeProduct - Exchange Server по разделу Setup и версии файла Bin\ExSetup.exe. Раздел Setup знает только
// накопительное обновление (CU): обновления безопасности (SU) его не меняют, поэтому сборку с SU берем из
// ExSetup.exe (так же ее определяет Microsoft, Get-Command ExSetup.exe). exsetup "" - файл не прочитан: версия
// не собрана, и панель не будет гадать по CU.
func exchangeProduct(s exchangeSetup, exsetup, readErr string) MSProduct {
	p := MSProduct{Kind: "exchange", Name: "Microsoft Exchange Server", Source: "ExSetup.exe"}
	if s.ProductMajor != nil && s.ProductMinor != nil && s.BuildMajor != nil && s.BuildMinor != nil {
		p.Base = fmt.Sprintf("%d.%d.%d.%d", *s.ProductMajor, *s.ProductMinor, *s.BuildMajor, *s.BuildMinor)
	}
	switch {
	case msBuildRe.MatchString(exsetup):
		p.Version = exsetup
	case readErr != "":
		p.Error = clip(readErr, 200)
	default:
		p.Error = "ExSetup.exe version is not readable"
	}
	return p
}

// sqlInstance - экземпляр SQL Server: PatchLevel раздела <id>\Setup - текущая сборка с CU и GDR (Version -
// базовая версия выпуска, ее берем, только если PatchLevel нет).
func sqlInstance(name, id, patchLevel, version, edition, arch, readErr string) MSProduct {
	p := MSProduct{Kind: "sqlserver", Name: clip(id, 100), Instance: clip(name, 100), Edition: clip(edition, 100),
		Arch: arch, Source: "PatchLevel"}
	switch {
	case msBuildRe.MatchString(patchLevel):
		p.Version = patchLevel
	case msBuildRe.MatchString(version):
		p.Version, p.Source = version, "Version"
	case readErr != "":
		p.Error = clip(readErr, 200)
	default:
		p.Error = "PatchLevel is not readable"
	}
	return p
}

// dotnetShared - общие среды .NET (Core/5+) из каталогов dotnet\shared\<framework>\<версия> и dotnet\sdk\<версия>:
// так их находит сам dotnet (--list-runtimes). Каталоги-версии вида 8.0.11; превью (9.0.0-rc.2...) не берутся.
func dotnetShared(kind, arch string, dirs []string) []MSProduct {
	out := []MSProduct{}
	for _, d := range dirs {
		if !dotnetVerRe.MatchString(d) {
			continue
		}
		out = append(out, MSProduct{Kind: kind, Version: d, Arch: arch, Source: "directory"})
	}
	return out
}

// ndpRelease - .NET Framework 4.x по значению Release раздела NDP\v4\Full (таблица Microsoft «Determine which .NET
// Framework versions are installed»): только для показа, исправления Framework - отдельные накопительные KB.
func ndpRelease(release *uint32, version string) MSProduct {
	p := MSProduct{Kind: "dotnetfx", Name: ".NET Framework", Source: "NDP\\v4\\Full"}
	if release == nil {
		p.Error = "Release is not readable"
		return p
	}
	p.Base = strconv.FormatUint(uint64(*release), 10)
	for _, r := range []struct {
		min uint32
		v   string
	}{{533320, "4.8.1"}, {528040, "4.8"}, {461808, "4.7.2"}, {461308, "4.7.1"}, {460798, "4.7"}, {394802, "4.6.2"},
		{394254, "4.6.1"}, {393295, "4.6"}, {379893, "4.5.2"}, {378675, "4.5.1"}, {378389, "4.5"}} {
		if *release >= r.min {
			p.Name = ".NET Framework " + r.v
			break
		}
	}
	if msBuildRe.MatchString(version) {
		p.Version = version
	}
	return p
}

// officeC2R - Office/Microsoft 365 Apps «нажми и работай» (ClickToRun\Configuration): только для показа - у
// Microsoft 365 Apps в MSRC нет сборки исправления (ссылка на заметки о выпуске), см. app/match/msproducts.py.
func officeC2R(version, releaseIDs, channel string) MSProduct {
	p := MSProduct{Kind: "office-c2r", Name: clip(releaseIDs, 200), Base: clip(channel, 200),
		Source: "ClickToRun"}
	if msBuildRe.MatchString(version) {
		p.Version = version
	} else {
		p.Error = "VersionToReport is not readable"
	}
	return p
}

// limitProducts - не больше maxMSProducts, порядок постоянный (вид, версия, экземпляр)
func limitProducts(in []MSProduct) []MSProduct {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Instance != b.Instance {
			return a.Instance < b.Instance
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.Version < b.Version
	})
	if len(in) > maxMSProducts {
		in = in[:maxMSProducts]
	}
	return in
}
