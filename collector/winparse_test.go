package main

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"time"
)

func u32(v uint32) *uint32 { return &v }

func TestWinOSServerAndClient(t *testing.T) {
	osi, k, w := winOS(winVersion{ProductName: "Windows Server 2022 Datacenter", EditionID: "ServerDatacenter",
		InstallationType: "Server", DisplayVersion: "21H2", CurrentBuild: "20348", UBR: 2582,
		BuildLabEx: "20348.1.amd64fre.fe_release.210507-1500"})
	if osi.ID != "windows" || osi.Name != "Windows Server" || osi.PrettyName != "Windows Server 2022 Datacenter" ||
		osi.VersionID != "10.0.20348" || osi.VersionCodename != "21H2" {
		t.Fatalf("server os: %+v", osi)
	}
	if k.Release != "10.0.20348.2582" || w.Build != 20348 || w.UBR != 2582 || w.InstallationType != "Server" ||
		w.EditionID != "ServerDatacenter" || w.DisplayVersion != "21H2" {
		t.Fatalf("server kernel/windows: %+v %+v", k, w)
	}
	// Windows 11 пишет в ProductName «Windows 10»
	osi, _, w = winOS(winVersion{ProductName: "Windows 10 Pro", InstallationType: "Client", DisplayVersion: "24H2",
		CurrentBuild: "26100", UBR: 1742})
	if osi.Name != "Windows" || osi.PrettyName != "Windows 11 Pro" || w.InstallationType != "Client" ||
		w.ProductNameRaw != "Windows 10 Pro" {
		t.Fatalf("client: %+v %+v", osi, w)
	}
	// эталон Windows 11 Pro 25H2: правило - только по сборке, вид установки не важен
	osi, _, w = winOS(winVersion{ProductName: "Windows 10 Pro", DisplayVersion: "25H2", CurrentBuild: "26200", UBR: 8037})
	if osi.PrettyName != "Windows 11 Pro" || w.ProductNameRaw != "Windows 10 Pro" || osi.VersionID != "10.0.26200" {
		t.Fatalf("25h2: %+v %+v", osi, w)
	}
	// Windows 10 и серверы с теми же сборками не трогаются
	osi, _, w = winOS(winVersion{ProductName: "Windows 10 Enterprise", InstallationType: "Client", CurrentBuild: "19045"})
	if osi.PrettyName != "Windows 10 Enterprise" || w.ProductNameRaw != "Windows 10 Enterprise" {
		t.Fatalf("win10: %+v %+v", osi, w)
	}
	osi, _, w = winOS(winVersion{ProductName: "Windows Server 2025 Datacenter", InstallationType: "Server",
		CurrentBuild: "26100"})
	if osi.PrettyName != "Windows Server 2025 Datacenter" || w.ProductNameRaw != osi.PrettyName {
		t.Fatalf("2025: %+v %+v", osi, w)
	}
	// Server 2016: нет DisplayVersion, есть ReleaseId; Server Core
	osi, _, w = winOS(winVersion{ProductName: "Windows Server 2016 Standard", InstallationType: "Server Core",
		ReleaseID: "1607", CurrentBuild: "14393", UBR: 7259})
	if osi.VersionCodename != "1607" || w.InstallationType != "Server Core" || osi.Name != "Windows Server" {
		t.Fatalf("2016 core: %+v %+v", osi, w)
	}
	if w.Hotfixes == nil || w.Features == nil || w.Security == nil {
		t.Fatal("lists must be empty, not null")
	}
}

func TestWinPrograms(t *testing.T) {
	got := winPrograms([]uninstallEntry{
		{Key: "{A}", DisplayName: "7-Zip 23.01 (x64)", DisplayVersion: "23.01", Publisher: "Igor Pavlov", Arch: "x64"},
		{Key: "{A2}", DisplayName: "7-Zip 23.01 (x64)", DisplayVersion: "23.01", Publisher: "Igor Pavlov", Arch: "x64"},
		{Key: "{B}", DisplayName: "Microsoft Visual C++ 2015-2022 Redistributable (x86)", DisplayVersion: "14.38.33135.0",
			Publisher: "Microsoft Corporation", Arch: "x86"},
		{Key: "{C}", DisplayName: "Hidden runtime", SystemComponent: 1, Arch: "x64"},
		{Key: "{D}", DisplayName: "Security Update for Foo (KB2345678)", ParentKeyName: "Foo", Arch: "x86"},
		{Key: "{E}", DisplayName: "Update for Bar", ReleaseType: "Security Update", Arch: "x86"},
		{Key: "KB5005463", DisplayName: "PC Health Check", Arch: "x64"},
		{Key: "{F}", DisplayName: "   ", Arch: "x64"},
		{Key: "{G}", DisplayName: "Minor", IsMinorUpgrade: 1, Arch: "x64"},
		{Key: "{H}", DisplayName: "Notepad++ (64-bit x64)", DisplayVersion: "8.6.2", Publisher: "Notepad++ Team", Arch: "x64"},
	})
	want := []Package{
		{Name: "7-Zip 23.01 (x64)", Version: "23.01", Arch: "x64", Type: "windows-program", Source: "Igor Pavlov"},
		{Name: "Microsoft Visual C++ 2015-2022 Redistributable (x86)", Version: "14.38.33135.0", Arch: "x86",
			Type: "windows-program", Source: "Microsoft Corporation"},
		{Name: "Notepad++ (64-bit x64)", Version: "8.6.2", Arch: "x64", Type: "windows-program", Source: "Notepad++ Team"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("programs:\n got %+v\nwant %+v", got, want)
	}
	if winPrograms(nil) == nil {
		t.Fatal("no programs must be an empty list")
	}
}

func TestWinHotfixes(t *testing.T) {
	d := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	got, last := winHotfixes([]cbsPackage{
		{Name: "Package_for_KB5041160~31bf3856ad364e35~amd64~~20348.2582.1.6", CurrentState: 0x70, InstallTime: d("2026-11-12T03:04:05Z")},
		{Name: "Package_1_for_KB5041160~31bf3856ad364e35~amd64~~20348.2582.1.6", CurrentState: 0x70, InstallTime: d("2026-11-11T22:00:00Z")},
		{Name: "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.2849.1.10", CurrentState: 0x05,
			InstallLocation: `\\?\C:\Windows\SoftwareDistribution\Download\abc\metadata\Windows10.0-KB5044281-x64\`, InstallTime: d("2026-11-20T01:00:00Z")},
		// ожидает перезагрузки - еще не действует
		{Name: "Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.2966.1.8", CurrentState: 0x60,
			InstallLocation: `\\?\C:\Windows\SoftwareDistribution\Download\def\metadata\Windows10.0-KB5046616-x64\`, InstallTime: d("2026-12-01T01:00:00Z")},
		// заменен новым
		{Name: "Package_for_KB5030216~31bf3856ad364e35~amd64~~20348.1.1.1", CurrentState: 0x50, InstallTime: d("2026-01-01T00:00:00Z")},
		{Name: "Package_for_ServicingStack_2575~31bf3856ad364e35~amd64~~20348.2575.1.3", CurrentState: 0x70,
			InstallLocation: `\\?\C:\Windows\SoftwareDistribution\Download\x\SSU-20348.2575-x64.cab`},
		{Name: "Package_for_KB890830~31bf3856ad364e35~amd64~~1.0.0.0", CurrentState: 0x80},
	})
	want := []Hotfix{{ID: "KB5044281", InstalledOn: "2026-11-20"}, {ID: "KB5041160", InstalledOn: "2026-11-11"},
		{ID: "KB890830", InstalledOn: ""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hotfixes:\n got %+v\nwant %+v", got, want)
	}
	if last != "2026-11-20T01:00:00Z" {
		t.Fatalf("last update %q", last)
	}
	if h, l := winHotfixes(nil); h == nil || len(h) != 0 || l != "" {
		t.Fatalf("empty: %v %q", h, l)
	}
}

func TestFiletime(t *testing.T) {
	// 2026-11-12T03:04:05Z
	want := time.Date(2026, 11, 12, 3, 4, 5, 0, time.UTC)
	ft := uint64(want.Unix())*10000000 + 116444736000000000
	if got := filetime(ft); !got.Equal(want) {
		t.Fatalf("filetime %v", got)
	}
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, ft)
	if got := filetimeBytes(b); !got.Equal(want) {
		t.Fatalf("filetimeBytes %v", got)
	}
	if !filetime(0).IsZero() || !filetimeBytes([]byte{1, 2}).IsZero() || !filetime(5).IsZero() {
		t.Fatal("bad values must give zero time")
	}
}

// таблица в формате GetExtendedTcpTable: dwNumEntries и строки
func sockTableBytes(rows ...[]uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(len(rows)))
	for _, r := range rows {
		for _, v := range r {
			b = binary.LittleEndian.AppendUint32(b, v)
		}
	}
	return b
}

// порт в сетевом порядке в младших байтах DWORD
func nport(p uint16) uint32 { return uint32(p>>8) | uint32(p&0xff)<<8 }

// IPv4 как в памяти (a.b.c.d)
func naddr(a, b, c, d byte) uint32 { return binary.LittleEndian.Uint32([]byte{a, b, c, d}) }

func TestParseSockTable(t *testing.T) {
	tcp := sockTableBytes(
		[]uint32{2, naddr(0, 0, 0, 0), nport(3389), 0, 0, 1104},
		[]uint32{2, naddr(192, 0, 2, 10), nport(443), 0, 0, 4},
		[]uint32{5, naddr(192, 0, 2, 10), nport(50000), naddr(192, 0, 2, 20), nport(443), 900}, // ESTABLISHED
	)
	rows, err := parseSockTable(tcp, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	want := []sockRow{{"tcp", "0.0.0.0", 3389, 1104}, {"tcp", "192.0.2.10", 443, 4}}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("tcp: %+v", rows)
	}
	// tcp6: адрес 16 байт, scope, порт, удаленный адрес 16, scope, порт, состояние, pid
	row6 := make([]uint32, 14)
	row6[0], row6[3] = 0, 0x01000000 // ::1 (последний байт адреса = 1)
	row6[5] = nport(5985)
	row6[12], row6[13] = 2, 1234
	rows, err = parseSockTable(sockTableBytes(row6), "tcp6")
	if err != nil || len(rows) != 1 || rows[0].Addr != "::1" || rows[0].Port != 5985 || rows[0].PID != 1234 {
		t.Fatalf("tcp6: %+v %v", rows, err)
	}
	udp := sockTableBytes([]uint32{naddr(127, 0, 0, 1), nport(53), 2200})
	rows, err = parseSockTable(udp, "udp")
	if err != nil || len(rows) != 1 || rows[0] != (sockRow{"udp", "127.0.0.1", 53, 2200}) {
		t.Fatalf("udp: %+v %v", rows, err)
	}
	udp6 := sockTableBytes([]uint32{0, 0, 0, 0, 0, nport(500), 3300})
	rows, err = parseSockTable(udp6, "udp6")
	if err != nil || len(rows) != 1 || rows[0] != (sockRow{"udp6", "::", 500, 3300}) {
		t.Fatalf("udp6: %+v %v", rows, err)
	}
	// число строк больше буфера - ошибка, а не выход за границу
	bad := sockTableBytes([]uint32{2, 0, 0, 0, 0, 1})
	binary.LittleEndian.PutUint32(bad, 1000)
	if _, err := parseSockTable(bad, "tcp"); err == nil {
		t.Fatal("oversized count must fail")
	}
	if _, err := parseSockTable([]byte{1}, "udp"); err == nil {
		t.Fatal("short buffer must fail")
	}
}

func TestWinListeners(t *testing.T) {
	got := winListeners([]sockRow{
		{"tcp", "0.0.0.0", 3389, 1104}, {"tcp", "0.0.0.0", 3389, 1104}, {"tcp", "192.0.2.10", 445, 4},
		{"udp", "0.0.0.0", 123, 1500},
	}, map[int]string{1104: "svchost.exe", 1500: "svchost.exe"}, map[int]string{1104: `NT AUTHORITY\NETWORK SERVICE`})
	want := []Listener{
		{Proto: "tcp", Address: "192.0.2.10", Port: 445, PID: 4, Process: "System"},
		{Proto: "tcp", Address: "0.0.0.0", Port: 3389, PID: 1104, Process: "svchost.exe", User: `NT AUTHORITY\NETWORK SERVICE`},
		{Proto: "udp", Address: "0.0.0.0", Port: 123, PID: 1500, Process: "svchost.exe"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("listeners:\n got %+v\nwant %+v", got, want)
	}
}

func TestWinMemberName(t *testing.T) {
	for in, want := range map[string]string{
		`WIN-HOST\Administrator`:   "Administrator",
		`win-host\ops`:             "ops",
		`EXAMPLE\Domain Admins`:    `EXAMPLE\Domain Admins`,
		`NT AUTHORITY\INTERACTIVE`: `NT AUTHORITY\INTERACTIVE`,
		`nodomain`:                 "nodomain",
	} {
		if got := winMemberName(in, "WIN-HOST"); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestWinSecurityDefaultsServer2022(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	s := winSecurity(winSecInput{
		Build: 20348, Server: true, Now: now,
		SMB1DriverStart: nil, // драйвера SMB1 нет
		DenyTS:          u32(0), NLA: u32(1),
		Defender: svcRunning, SignaturesUpdated: now.Add(-50 * time.Hour),
		Firewall: svcRunning, FwLocal: [3]*uint32{u32(1), u32(1), u32(0)},
		WinRM: svcRunning, WinRMListeners: 1,
		WUStart: u32(3),
	})
	want := map[string]string{
		"smb1_enabled": "false", "rdp_enabled": "true", "rdp_nla": "true", "defender_realtime": "true",
		"defender_signature_age_days": "2", "firewall_domain": "true", "firewall_private": "true",
		"firewall_public": "false", "tls10_server": "true", "tls11_server": "true", "llmnr_disabled": "false",
		"winrm_listener": "true", "uac_enabled": "true", "lsa_ppl": "false", "credential_guard": "false",
		"auto_update": "unknown", "reboot_pending": "unknown",
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("security:\n got %v\nwant %v", s, want)
	}
	if len(s) != len(windowsSecurityKeys) {
		t.Fatalf("all keys must be present: %d", len(s))
	}
}

// Эталон Windows Server 2022 Standard Evaluation 20348.587 (снят PowerShell): NLA и UAC выключены,
// RunAsPPL и EnableMulticast нет, WinRM запущена и слушает 5985 процессом System, сигнатуры Defender
// от образа - 2326 дней
func TestWinSecurityServer2022Baseline(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	s := winSecurity(winSecInput{
		Build: 20348, Server: true, Now: now,
		DenyTS: u32(0), NLA: u32(0),
		Defender: svcRunning, SignaturesUpdated: now.Add(-2326*24*time.Hour - time.Hour),
		Firewall: svcRunning, FwLocal: [3]*uint32{u32(1), u32(1), u32(1)},
		WinRM: svcRunning, WinRMPort: true,
		EnableLUA: u32(0),
	})
	for k, want := range map[string]string{
		"smb1_enabled": "false", "rdp_enabled": "true", "rdp_nla": "false", "defender_realtime": "true",
		"defender_signature_age_days": "2326", "firewall_domain": "true", "firewall_private": "true",
		"firewall_public": "true", "llmnr_disabled": "false", "winrm_listener": "true", "uac_enabled": "false",
		"lsa_ppl": "false",
	} {
		if s[k] != want {
			t.Errorf("%s: got %q want %q", k, s[k], want)
		}
	}
}

// Отказ в доступе к значению и сбой перечисления служб - unknown, а не умолчание Windows
func TestWinSecurityUnreadable(t *testing.T) {
	s := winSecurity(winSecInput{
		Build: 20348, Server: true, Now: time.Now(),
		ServicesFailed: true, // Defender, фаервол, WinRM - по службам
		Unreadable: map[string]bool{"uac_enabled": true, "lsa_ppl": true, "rdp_nla": true,
			"tls10_server": true, "no_such_key": true},
	})
	for _, k := range []string{"uac_enabled", "lsa_ppl", "rdp_nla", "tls10_server", "defender_realtime",
		"defender_signature_age_days", "firewall_domain", "firewall_private", "firewall_public", "winrm_listener"} {
		if s[k] != "unknown" {
			t.Errorf("%s: got %q, want unknown", k, s[k])
		}
	}
	// отсутствие значения - умолчание Windows
	if s["tls11_server"] != "true" || s["llmnr_disabled"] != "false" || s["rdp_enabled"] != "false" {
		t.Errorf("defaults: %v", s)
	}
	if _, ok := s["no_such_key"]; ok || len(s) != len(windowsSecurityKeys) {
		t.Errorf("keys: %v", s)
	}
	// WinRM виден по порту и без списка служб и раздела Listener
	s = winSecurity(winSecInput{Build: 20348, Server: true, ServicesFailed: true, WinRMPort: true,
		WinRMListeners: -1})
	if s["winrm_listener"] != "true" {
		t.Errorf("winrm by port: %q", s["winrm_listener"])
	}
	// раздел WSMAN\Listener службе агента не прочитать (ACL: BA, WinRM, Wecsvc) - решают служба и порты
	for _, c := range []struct {
		name string
		in   winSecInput
		want string
	}{
		{"running, ports read, no 5985/5986", winSecInput{WinRM: svcRunning, WinRMListeners: -1, PortsKnown: true}, "false"},
		{"stopped (Win11 default)", winSecInput{WinRM: svcStopped, WinRMListeners: -1}, "false"},
		{"absent", winSecInput{WinRM: svcAbsent, WinRMListeners: -1}, "false"},
		{"running, ports unknown", winSecInput{WinRM: svcRunning, WinRMListeners: -1}, "unknown"},
		{"services unknown, ports read", winSecInput{ServicesFailed: true, WinRMListeners: -1, PortsKnown: true}, "false"},
		{"services and ports unknown", winSecInput{ServicesFailed: true, WinRMListeners: -1}, "unknown"},
		{"listener on its own port", winSecInput{WinRM: svcRunning, WinRMListeners: 1, PortsKnown: true}, "true"},
		{"port open", winSecInput{WinRM: svcRunning, WinRMListeners: -1, PortsKnown: true, WinRMPort: true}, "true"},
	} {
		c.in.Build, c.in.Server = 7601, true
		if got := winSecurity(c.in)["winrm_listener"]; got != c.want {
			t.Errorf("winrm %s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Ожидающая перезагрузка: раздел есть - true; не прочитать раздел - unknown, а не «перезагрузка не нужна»
func TestWinRebootPending(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name string
		keys []*bool
		want string
	}{
		{"none", []*bool{&no, &no}, "false"},
		{"windows update", []*bool{&yes, &no}, "true"},
		{"cbs", []*bool{&no, &yes}, "true"},
		{"present wins over unreadable", []*bool{nil, &yes}, "true"},
		{"unreadable", []*bool{nil, &no}, "unknown"},
		{"both unreadable", []*bool{nil, nil}, "unknown"},
		{"not checked", nil, "unknown"},
	} {
		if got := winSecurity(winSecInput{Build: 20348, Server: true, RebootKeys: c.keys})["reboot_pending"]; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestWinSecurityHardenedAndPolicies(t *testing.T) {
	s := winSecurity(winSecInput{
		Build: 17763, Server: true,
		SMB1Value: u32(1), SMB1DriverStart: u32(3),
		DenyTS: u32(0), DenyTSPolicy: u32(1), // политика запрещает RDP
		NLA: u32(1), NLAPolicy: u32(0),
		Defender: svcRunning, DisableRealtime: u32(0), DisableRealtimePolicy: u32(1),
		Firewall: svcRunning, FwLocal: [3]*uint32{u32(0), u32(0), u32(0)}, FwPolicy: [3]*uint32{u32(1), nil, nil},
		TLS10: tlsProto{Enabled: u32(0)}, TLS11: tlsProto{Enabled: u32(1), DisabledByDefault: u32(1)},
		EnableMulticast: u32(0), WinRM: svcStopped, WinRMListeners: 1,
		EnableLUA: u32(0), RunAsPPL: u32(2), LsaCfgFlags: u32(0), LsaCfgFlagsPolicy: u32(1),
		AUOptions: u32(4),
	})
	for k, want := range map[string]string{
		"smb1_enabled": "true", "rdp_enabled": "false", "rdp_nla": "false", "defender_realtime": "false",
		"defender_signature_age_days": "unknown", "firewall_domain": "true", "firewall_private": "false",
		"tls10_server": "false", "tls11_server": "false", "llmnr_disabled": "true", "winrm_listener": "false",
		"uac_enabled": "false", "lsa_ppl": "true", "credential_guard": "true", "auto_update": "true",
	} {
		if s[k] != want {
			t.Errorf("%s: got %q want %q", k, s[k], want)
		}
	}
	// службы фаервола и Defender остановлены, обновления выключены, WinRM слушает порт
	s = winSecurity(winSecInput{Build: 26100, Firewall: svcStopped, Defender: svcAbsent, NoAutoUpdate: u32(1),
		WinRMPort: true, SMB1Value: u32(0), SMB1DriverStart: u32(2)})
	for k, want := range map[string]string{
		"firewall_domain": "false", "firewall_public": "false", "defender_realtime": "false",
		"auto_update": "false", "winrm_listener": "true", "smb1_enabled": "false",
		"tls10_server": "unknown", "lsa_ppl": "unknown", "credential_guard": "unknown",
	} {
		if s[k] != want {
			t.Errorf("%s: got %q want %q", k, s[k], want)
		}
	}
	if s := winSecurity(winSecInput{WUStart: u32(4), AUOptions: u32(4)}); s["auto_update"] != "false" {
		t.Errorf("disabled wuauserv: %q", s["auto_update"])
	}
}

func TestWinFirewall(t *testing.T) {
	sec := map[string]string{"firewall_domain": "true", "firewall_private": "true", "firewall_public": "false"}
	fw := winFirewall(sec, [3]*uint32{nil, u32(1), u32(0)}, 42)
	if !fw.Active || fw.InputPolicy != "drop" || fw.Backend != "windows-firewall" || fw.Rules != 42 {
		t.Fatalf("firewall: %+v", fw)
	}
	fw = winFirewall(sec, [3]*uint32{u32(0), nil, nil}, 0)
	if fw.InputPolicy != "accept" {
		t.Fatalf("allow inbound: %+v", fw)
	}
	fw = winFirewall(map[string]string{}, [3]*uint32{}, 0)
	if fw.Active || fw.InputPolicy != "" {
		t.Fatalf("off: %+v", fw)
	}
	if !fwRuleActiveInbound("v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|Name=RDP|") ||
		fwRuleActiveInbound("v2.30|Action=Allow|Active=FALSE|Dir=In|Protocol=6|") ||
		fwRuleActiveInbound("v2.30|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|") {
		t.Fatal("rule filter")
	}
}

func TestImagePathExeAndVirt(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\OpenSSH\sshd.exe"`:              `C:\Program Files\OpenSSH\sshd.exe`,
		`C:\Windows\System32\OpenSSH\sshd.exe -d`:          `C:\Windows\System32\OpenSSH\sshd.exe`,
		`"C:\Program Files\Kaskan\kaskan-agent.exe" agent`: `C:\Program Files\Kaskan\kaskan-agent.exe`,
		`"broken`: "",
	} {
		if got := imagePathExe(in); got != want {
			t.Errorf("%q: got %q", in, got)
		}
	}
	for _, c := range []struct{ m, p, want string }{
		{"Microsoft Corporation", "Virtual Machine", "hyper-v"}, {"QEMU", "Standard PC (Q35 + ICH9, 2009)", "kvm"},
		{"VMware, Inc.", "VMware7,1", "vmware"}, {"Dell Inc.", "PowerEdge R750", "none"}, {"", "", ""},
	} {
		if got := winVirt(c.m, c.p); got != c.want {
			t.Errorf("%s/%s: %q", c.m, c.p, got)
		}
	}
	if !strings.Contains(strings.Join(windowsSecurityKeys, ","), "auto_update") {
		t.Fatal("keys")
	}
}

// Эталоны Windows Server 2008 R2 SP1 и 2012 R2 (lab/windows/baseline-server*.txt): у 6.x нет UBR, версия -
// CurrentVersion, ревизия ядра - версия файла ntoskrnl.exe
func TestWinOSLegacy(t *testing.T) {
	osi, k, w := winOS(winVersion{ProductName: "Windows Server 2008 R2 Standard", EditionID: "ServerStandard",
		InstallationType: "Server", CurrentVersion: "6.1", CurrentBuild: "7601",
		BuildLabEx: "7601.17514.amd64fre.win7sp1_rtm.101119-1850", KernelFile: "6.1.7601.17514"})
	if osi.VersionID != "6.1.7601" || k.Release != "6.1.7601.17514" || w.Version != "6.1" ||
		w.KernelBuild != "6.1.7601.17514" || w.Build != 7601 || w.UBR != 0 || osi.Name != "Windows Server" {
		t.Fatalf("2008 r2: %+v %+v %+v", osi, k, w)
	}
	osi, k, w = winOS(winVersion{ProductName: "Windows Server 2012 R2 Standard Evaluation", InstallationType: "Server",
		CurrentVersion: "6.3", CurrentBuild: "9600", KernelFile: "6.3.9600.17031"})
	if osi.VersionID != "6.3.9600" || k.Release != "6.3.9600.17031" || w.Version != "6.3" || w.KernelBuild != "6.3.9600.17031" {
		t.Fatalf("2012 r2: %+v %+v %+v", osi, k, w)
	}
	// версия ядра другой ветки (подмененный или чужой файл) не берется; CurrentVersion нет - по сборке
	osi, k, w = winOS(winVersion{InstallationType: "Server", CurrentBuild: "9200", KernelFile: "10.0.20348.1"})
	if osi.VersionID != "6.2.9200" || k.Release != "6.2.9200.0" || w.KernelBuild != "" || w.Version != "6.2" {
		t.Fatalf("2012 bad kernel: %+v %+v %+v", osi, k, w)
	}
	// Windows 10+: CurrentVersion там навсегда «6.3», версия - 10.0, файл ядра не нужен
	osi, k, w = winOS(winVersion{InstallationType: "Server", CurrentVersion: "6.3", CurrentBuild: "20348", UBR: 587,
		KernelFile: "10.0.20348.587"})
	if osi.VersionID != "10.0.20348" || k.Release != "10.0.20348.587" || w.Version != "10.0" || w.KernelBuild != "" {
		t.Fatalf("2022: %+v %+v %+v", osi, k, w)
	}
}

// Эталон Windows Server 2008 R2 SP1 без обновлений: SMB1 не настроен (сервер SMB1 включен), RDP без NLA, UAC
// выключен, Defender нет, SCHANNEL не настроен, AUOptions=1 (обновления не проверяются)
func TestWinSecurityServer2008R2Baseline(t *testing.T) {
	s := winSecurity(winSecInput{
		Build: 7601, Server: true, Now: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC),
		SMB1DriverStart: u32(3), DenyTS: u32(0), NLA: u32(0), EnableLUA: u32(0),
		Defender: svcAbsent, Firewall: svcRunning, WinRM: svcRunning,
		AUOptionsLocal: u32(1), WUStart: u32(2),
	})
	want := map[string]string{
		"smb1_enabled": "true", "rdp_enabled": "true", "rdp_nla": "false",
		// встроенного антивируса у серверов до 2016 нет: не «выключен», а неизвестно
		"defender_realtime": "unknown", "defender_signature_age_days": "unknown",
		"firewall_domain": "true", "firewall_private": "true", "firewall_public": "true",
		// TLS 1.1 у 2008 R2 без настройки выключен, TLS 1.0 включен
		"tls10_server": "true", "tls11_server": "false", "llmnr_disabled": "false", "winrm_listener": "false",
		"uac_enabled": "false", "lsa_ppl": "unknown", "credential_guard": "unknown", "auto_update": "false",
		"reboot_pending": "unknown",
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("security:\n got %v\nwant %v", s, want)
	}
	// NLA без значения у 2008 R2 - не умолчание 2012+, а неизвестно; AUOptions=4 - обновления ставятся сами
	s = winSecurity(winSecInput{Build: 7601, Server: true, Firewall: svcRunning, AUOptionsLocal: u32(4)})
	if s["rdp_nla"] != "unknown" || s["auto_update"] != "true" {
		t.Fatalf("2008 r2 defaults: %v", s)
	}
}

// Эталон 2012 R2: TLS 1.1 включен по умолчанию (с 2012), RunAsPPL уже есть - без значения выключен, Credential
// Guard нет; политика AU важнее локального AUOptions
func TestWinSecurityServer2012R2Baseline(t *testing.T) {
	s := winSecurity(winSecInput{
		Build: 9600, Server: true, SMB1DriverStart: u32(3), DenyTS: u32(0), NLA: u32(0), EnableLUA: u32(0),
		Defender: svcAbsent, Firewall: svcRunning, WinRM: svcRunning, WinRMPort: true, AUOptionsLocal: u32(1),
	})
	for k, want := range map[string]string{
		"tls10_server": "true", "tls11_server": "true", "lsa_ppl": "false", "credential_guard": "unknown",
		"defender_realtime": "unknown", "auto_update": "false", "winrm_listener": "true", "rdp_nla": "false",
	} {
		if s[k] != want {
			t.Errorf("%s: got %q want %q", k, s[k], want)
		}
	}
	s = winSecurity(winSecInput{Build: 9600, Server: true, AUOptions: u32(4), AUOptionsLocal: u32(1)})
	if s["auto_update"] != "true" {
		t.Fatalf("policy must win: %v", s["auto_update"])
	}
	// клиентская Windows 8.1 без Defender - «выключен», как у Windows 10
	s = winSecurity(winSecInput{Build: 9600, Defender: svcAbsent})
	if s["defender_realtime"] != "false" {
		t.Fatalf("8.1 client: %v", s["defender_realtime"])
	}
}

func TestProgramArch(t *testing.T) {
	pf64, pf86 := `C:\Program Files`, `C:\Program Files (x86)`
	for _, c := range []struct {
		view, loc, icon, want string
	}{
		// 64-битный Chrome: запись в WOW6432Node (32-битный апдейтер), установлен в Program Files
		{"x86", `C:\Program Files\Google\Chrome\Application`, `C:\Program Files\Google\Chrome\Application\chrome.exe,0`, "x64"},
		{"x86", "", `"C:\Program Files\Microsoft\Edge\Application\msedge.exe",0`, "x64"},
		{"x86", `c:\program files (x86)\Notepad++\`, "", "x86"},
		{"x86", "", `C:\Program Files (x86)\7-Zip\7zFM.exe`, "x86"},
		{"x86", "", "", "x86"},                           // не по чему судить
		{"x86", `D:\Apps\Tool`, "", "x86"},               // вне Program Files
		{"x64", `C:\Program Files (x86)\Odd`, "", "x64"}, // 64-битная ветка не меняется
		{"x86", `C:\Program FilesX\Tool`, "", "x86"},     // похожее имя каталога
	} {
		if got := programArch(c.view, c.loc, c.icon, pf64, pf86); got != c.want {
			t.Errorf("%s %q %q: %s, want %s", c.view, c.loc, c.icon, got, c.want)
		}
	}
	if got := programArch("x86", `C:\Program Files\Google\Chrome`, "", "", ""); got != "x86" {
		t.Errorf("no ProgramFiles: %s", got)
	}
	// одна программа в обоих представлениях после поправки - одна запись
	got := winPrograms([]uninstallEntry{
		{Key: "a", DisplayName: "Google Chrome", DisplayVersion: "158.0", Publisher: "Google LLC", Arch: "x64"},
		{Key: "b", DisplayName: "Google Chrome", DisplayVersion: "158.0", Publisher: "Google LLC",
			Arch: programArch("x86", `C:\Program Files\Google\Chrome\Application`, "", pf64, pf86)},
	})
	if len(got) != 1 || got[0].Arch != "x64" {
		t.Errorf("dedupe: %+v", got)
	}
}

func TestMSProducts(t *testing.T) {
	u := func(v uint32) *uint32 { return &v }
	// Exchange 2019 CU15: раздел Setup знает только CU (1748.10), сборку с SU - ExSetup.exe
	ex := exchangeProduct(exchangeSetup{InstallPath: `C:\Program Files\Microsoft\Exchange Server\V15\`,
		ProductMajor: u(15), ProductMinor: u(2), BuildMajor: u(1748), BuildMinor: u(10)}, "15.2.1748.55", "")
	if ex.Version != "15.2.1748.55" || ex.Base != "15.2.1748.10" || ex.Error != "" {
		t.Fatalf("exchange %+v", ex)
	}
	// ExSetup.exe не прочитан: версии нет, причина - в Error («не собрано»), по CU панель не гадает
	ex = exchangeProduct(exchangeSetup{ProductMajor: u(15), ProductMinor: u(2), BuildMajor: u(1748), BuildMinor: u(10)},
		"", "ExSetup.exe: Access is denied.")
	if ex.Version != "" || ex.Error != "ExSetup.exe: Access is denied." || ex.Base != "15.2.1748.10" {
		t.Fatalf("exchange no access %+v", ex)
	}
	sq := sqlInstance("SQLEXPRESS", "MSSQL16.SQLEXPRESS", "16.0.4335.5", "16.0.1000.6", "Express Edition", "x64", "")
	if sq.Version != "16.0.4335.5" || sq.Source != "PatchLevel" || sq.Instance != "SQLEXPRESS" {
		t.Fatalf("sql %+v", sq)
	}
	if sq = sqlInstance("A", "MSSQL15.A", "", "15.0.2000.5", "", "x64", ""); sq.Version != "15.0.2000.5" || sq.Source != "Version" {
		t.Fatalf("sql version fallback %+v", sq)
	}
	if sq = sqlInstance("A", "MSSQL15.A", "", "", "", "x64", "registry Setup: Access is denied."); sq.Version != "" || sq.Error == "" {
		t.Fatalf("sql no access %+v", sq)
	}
	dn := dotnetShared("dotnet", "x64", []string{"8.0.11", "9.0.0-rc.2.24473.5", "10.0.1", "junk"})
	if len(dn) != 2 || dn[0].Version != "8.0.11" || dn[1].Version != "10.0.1" || dn[0].Arch != "x64" {
		t.Fatalf("dotnet %+v", dn)
	}
	if fx := ndpRelease(u(533325), "4.8.09032"); fx.Name != ".NET Framework 4.8.1" || fx.Base != "533325" || fx.Version != "4.8.09032" {
		t.Fatalf("ndp %+v", fx)
	}
	if fx := ndpRelease(u(528449), ""); fx.Name != ".NET Framework 4.8" {
		t.Fatalf("ndp 4.8 %+v", fx)
	}
	if o := officeC2R("16.0.19328.20190", "O365ProPlusRetail", "Current"); o.Version != "16.0.19328.20190" || o.Error != "" {
		t.Fatalf("office %+v", o)
	}
	got := limitProducts([]MSProduct{{Kind: "sqlserver", Instance: "B"}, {Kind: "dotnet", Version: "8.0.1"},
		{Kind: "sqlserver", Instance: "A"}})
	if got[0].Kind != "dotnet" || got[1].Instance != "A" {
		t.Fatalf("order %+v", got)
	}
}
