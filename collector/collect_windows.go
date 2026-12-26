package main

// Сбор отчета на Windows. Только чтение: реестр (HKLM, только на чтение), таблицы соединений
// iphlpapi, список служб от Service Control Manager, учетки и группы через NetAPI. Ни
// PowerShell, ни WMI, ни других внешних программ агент не запускает и ничего не меняет.
//
// Что видно без прав администратора (служба работает под виртуальной учеткой
// NT SERVICE\kaskan-agent): почти все - реестр HKLM, который читают обычные пользователи, порты,
// службы, учетки и члены групп. Не видно: владельцы процессов чужих служб (listening[].user
// пусто, имя процесса есть), значения, закрытые от пользователей политикой реестра.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	regCurrentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	regCBSPackages    = `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`
	regServices       = `SYSTEM\CurrentControlSet\Services`
	regFirewallPolicy = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	regFirewallGPO    = `SOFTWARE\Policies\Microsoft\WindowsFirewall`
)

// lowerPriority - как на Linux: сбор не должен мешать нагрузке сервера. Фоновый режим процесса
// снижает приоритет CPU, ввода-вывода и памяти; одно ядро, мягкий предел памяти.
func lowerPriority() {
	runtime.GOMAXPROCS(1)
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(384 << 20)
	_ = windows.SetPriorityClass(windows.CurrentProcess(), windows.PROCESS_MODE_BACKGROUND_BEGIN)
}

// collect собирает отчет Windows. Ошибки отдельных разделов - в Errors, сбор идет дальше.
func collect(ctx context.Context, opt collectOptions) *Report {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	r := &Report{
		Schema:      SchemaVersion,
		Agent:       AgentInfo{Version: version, Mode: opt.Mode, Euid: winEuid()},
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
		Users: Users{
			Accounts: []Account{}, UID0: []string{}, EmptyPassword: []string{}, SudoNopasswd: []SudoRule{},
			AuthorizedKeys: []AuthorizedKey{}, PrivilegedGroups: map[string][]string{},
		},
		SSH: SSHInfo{Config: map[string]string{}},
	}
	if r.Agent.Euid != 0 {
		r.addErr("privileges", fmt.Errorf("running as %s without administrator rights: owners of other "+
			"services' processes are not collected", currentUserName()))
	}
	var svcs map[string]svcState
	portsOK := false // таблицы TCP прочитаны: по ним видно, слушает ли WinRM
	// раздел упал - объект windows все равно полный: пустые списки и все ключи security
	win := WindowsInfo{Hotfixes: []Hotfix{}, Features: []string{}, Security: winSecurityUnknown(),
		Products: []MSProduct{}}
	steps := []struct {
		name string
		fn   func()
	}{
		{"host", func() { win = collectWinHost(r) }},
		{"services", func() { svcs = collectWinServices(r) }},
		{"packages", func() { collectWinPrograms(r) }},
		{"updates", func() { collectWinHotfixes(r, &win) }},
		{"products", func() { win.Products = collectWinProducts(r) }},
		{"users", func() { collectWinUsers(r) }},
		{"listening", func() { portsOK = collectWinListening(r) }},
		{"ssh", func() { collectWinSSH(r, svcs) }},
		{"security", func() { collectWinSecurity(r, &win, svcs, portsOK) }},
	}
	for i, s := range steps {
		if ctx.Err() != nil {
			r.addErr(s.name, ctx.Err())
			break
		}
		if opt.Progress != nil {
			opt.Progress(i+1, len(steps), s.name)
		}
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.addErr(s.name, fmt.Errorf("panic: %v", p))
				}
			}()
			s.fn()
		}()
	}
	r.Windows = &win
	if svcs["docker"] != svcAbsent || svcs["com.docker.service"] != svcAbsent {
		r.addErr("docker", errors.New("containers on Windows are not collected yet"))
	}
	r.addErr("sbom", errors.New("not collected on Windows yet: installed programs are in packages"))
	r.DurationMs = time.Since(start).Milliseconds()
	return r
}

// winEuid - 0, если процесс с правами администратора (повышенный токен или SYSTEM), иначе -1:
// у Windows нет uid, а 0 в отчете значит «видно все»
func winEuid() int {
	// настоящий токен, а не псевдодескриптор GetCurrentProcessToken: тот работает только с Windows 8,
	// а на Windows 7 / Server 2008 R2 любой запрос по нему - ошибка («нет прав администратора»)
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return -1
	}
	defer tok.Close()
	if tok.IsElevated() {
		return 0
	}
	if u, err := tok.GetTokenUser(); err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return 0
	}
	return -1
}

func currentUserName() string {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "unknown user"
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "unknown user"
	}
	name, dom, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	return dom + `\` + name
}

// ---------------------------------------------------------------- хост

func collectWinHost(r *Report) WindowsInfo {
	h := &r.Host
	h.Hostname, _ = os.Hostname()
	h.Addresses = hostAddresses()
	h.MachineID = regString(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	var v winVersion
	if k, err := regKey(regCurrentVersion); err != nil {
		r.addErr("host", fmt.Errorf("CurrentVersion: %w", err))
	} else {
		v = winVersion{
			ProductName: keyString(k, "ProductName"), EditionID: keyString(k, "EditionID"),
			InstallationType: keyString(k, "InstallationType"), DisplayVersion: keyString(k, "DisplayVersion"),
			ReleaseID: keyString(k, "ReleaseId"), CurrentBuild: keyString(k, "CurrentBuildNumber"),
			BuildLabEx: keyString(k, "BuildLabEx"), CurrentVersion: keyString(k, "CurrentVersion"),
		}
		if v.CurrentBuild == "" {
			v.CurrentBuild = keyString(k, "CurrentBuild")
		}
		if u := keyDword(k, "UBR"); u != nil {
			v.UBR = int(*u)
		}
		k.Close()
	}
	if b, _ := strconv.Atoi(strings.TrimSpace(v.CurrentBuild)); b > 0 && b < win10Build {
		// у Windows 6.x нет UBR: ревизию ядра знает версия файла ntoskrnl.exe
		if sys, err := windows.GetSystemDirectory(); err == nil {
			v.KernelFile = fileVersion(sys + `\ntoskrnl.exe`)
		}
	}
	var win WindowsInfo
	h.OS, h.Kernel, win = winOS(v)
	if win.Build == 0 {
		// реестр не прочитан: номер сборки знает само ядро
		maj, min, build := windows.RtlGetNtVersionNumbers()
		win.Build = int(build & 0xffff)
		h.OS.VersionID = fmt.Sprintf("%d.%d.%d", maj, min, win.Build)
		h.Kernel.Release = h.OS.VersionID
	}
	h.Arch = runtime.GOARCH
	h.UptimeSec = int64(windows.DurationSinceBoot() / time.Second)
	h.MemoryTotalMB = totalMemoryMB()
	h.Timezone = clip(regString(`SYSTEM\CurrentControlSet\Control\TimeZoneInformation`, "TimeZoneKeyName"), 64)
	h.CPU = CPU{Model: clip(regString(`HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString"), 128),
		Cores: runtime.NumCPU()}
	bios := `HARDWARE\DESCRIPTION\System\BIOS`
	h.Virtualization = winVirt(regString(bios, "SystemManufacturer"), regString(bios, "SystemProductName"))
	// RebootRequired - в разделе security (reboot_pending): там же видно, что ключи не прочитать
	win.Features = serverFeatures()
	return win
}

// serverFeatures - роли и компоненты Windows Server с InstallState=1 из кэша Server Manager
// (его читают и обычные пользователи). На клиентских Windows раздела нет - список пуст.
func serverFeatures() []string {
	k, err := regKey(`SOFTWARE\Microsoft\ServerManager\ServicingStorage\ServerComponentCache`)
	if err != nil {
		return []string{}
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	out := []string{}
	for _, n := range names {
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v := keyDword(sk, "InstallState"); v != nil && *v == 1 {
			out = append(out, clip(n, 100))
		}
		sk.Close()
		if len(out) >= maxWinFeatures {
			break
		}
	}
	return uniqueStrings(out)
}

// ---------------------------------------------------------------- программы и обновления

func collectWinPrograms(r *Report) {
	var entries []uninstallEntry
	path := `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	for _, view := range []struct {
		access uint32
		arch   string
	}{{registry.WOW64_64KEY, "x64"}, {registry.WOW64_32KEY, "x86"}} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|view.access)
		if err != nil {
			r.addErr("packages", fmt.Errorf("uninstall %s: %w", view.arch, err))
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE|view.access)
			if err != nil {
				continue
			}
			e := uninstallEntry{Key: n, DisplayName: keyString(sk, "DisplayName"), DisplayVersion: keyString(sk, "DisplayVersion"),
				Publisher: keyString(sk, "Publisher"), ParentKeyName: keyString(sk, "ParentKeyName"),
				ReleaseType: keyString(sk, "ReleaseType"),
				Arch: programArch(view.arch, keyString(sk, "InstallLocation"), keyString(sk, "DisplayIcon"),
					os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"))}
			if v := keyDword(sk, "SystemComponent"); v != nil {
				e.SystemComponent = *v
			}
			if v := keyDword(sk, "IsMinorUpgrade"); v != nil {
				e.IsMinorUpgrade = *v
			}
			sk.Close()
			entries = append(entries, e)
			if len(entries) >= 4*maxWinPrograms {
				break
			}
		}
		k.Close()
	}
	r.Packages = winPrograms(entries)
}

func collectWinHotfixes(r *Report, win *WindowsInfo) {
	k, err := regKey(regCBSPackages)
	if err != nil {
		r.addErr("updates", fmt.Errorf("component based servicing: %w", err))
		return
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		r.addErr("updates", err)
	}
	var pkgs []cbsPackage
	for _, n := range names {
		// только пакеты обновлений: с KB в имени и накопительные (RollupFix)
		if !strings.Contains(n, "KB") && !strings.Contains(n, "RollupFix") {
			continue
		}
		sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		p := cbsPackage{Name: n, InstallLocation: keyString(sk, "InstallLocation")}
		if v := keyDword(sk, "CurrentState"); v != nil {
			p.CurrentState = *v
		}
		hi, lo := keyDword(sk, "InstallTimeHigh"), keyDword(sk, "InstallTimeLow")
		if hi != nil && lo != nil {
			p.InstallTime = filetime(uint64(*hi)<<32 | uint64(*lo))
		}
		sk.Close()
		pkgs = append(pkgs, p)
	}
	win.Hotfixes, win.LastUpdateAt = winHotfixes(pkgs)
}

// ---------------------------------------------------------------- продукты Microsoft

// collectWinProducts - Exchange, экземпляры SQL Server, .NET (Core/5+ и Framework), Office «нажми и работай».
// Только чтение реестра, каталогов и версий файлов; без прав администратора разделы обычно открыты группе Users.
// Нет доступа - продукт с Error («не собрано»), а не пропуск: иначе панель сочла бы его отсутствующим.
func collectWinProducts(r *Report) []MSProduct {
	out := []MSProduct{}
	for _, v := range []string{"v15", "v14"} {
		k, err := regKey(`SOFTWARE\Microsoft\ExchangeServer\` + v + `\Setup`)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			out = append(out, exchangeProduct(exchangeSetup{}, "", "registry Setup: "+err.Error()))
			continue
		}
		s := exchangeSetup{InstallPath: keyString(k, "MsiInstallPath"), ProductMajor: keyDword(k, "MsiProductMajor"),
			ProductMinor: keyDword(k, "MsiProductMinor"), BuildMajor: keyDword(k, "MsiBuildMajor"),
			BuildMinor: keyDword(k, "MsiBuildMinor")}
		k.Close()
		ver, readErr := "", ""
		if s.InstallPath == "" {
			readErr = "MsiInstallPath is not set"
		} else if v, err := fileVersionErr(strings.TrimRight(s.InstallPath, `\`) + `\Bin\ExSetup.exe`); err != nil {
			readErr = "ExSetup.exe: " + err.Error()
		} else {
			ver = v
		}
		out = append(out, exchangeProduct(s, ver, readErr))
	}
	for _, view := range []struct {
		access uint32
		arch   string
	}{{registry.WOW64_64KEY, "x64"}, {registry.WOW64_32KEY, "x86"}} {
		root := `SOFTWARE\Microsoft\Microsoft SQL Server`
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\Instance Names\SQL`, registry.QUERY_VALUE|view.access)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			out = append(out, sqlInstance("", "", "", "", "", view.arch, "registry Instance Names: "+err.Error()))
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			id := keyString(k, n)
			if id == "" || strings.ContainsAny(id, `\/`) {
				continue
			}
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+id+`\Setup`, registry.QUERY_VALUE|view.access)
			if err != nil {
				out = append(out, sqlInstance(n, id, "", "", "", view.arch, "registry Setup: "+err.Error()))
				continue
			}
			out = append(out, sqlInstance(n, id, keyString(sk, "PatchLevel"), keyString(sk, "Version"),
				keyString(sk, "Edition"), view.arch, ""))
			sk.Close()
		}
		k.Close()
	}
	for _, pf := range []struct{ dir, arch string }{{os.Getenv("ProgramW6432"), "x64"}, {os.Getenv("ProgramFiles(x86)"), "x86"}} {
		if pf.dir == "" {
			continue
		}
		base := strings.TrimRight(pf.dir, `\`) + `\dotnet`
		for _, d := range []struct{ sub, kind string }{
			{`shared\Microsoft.NETCore.App`, "dotnet"}, {`shared\Microsoft.AspNetCore.App`, "aspnetcore"},
			{`shared\Microsoft.WindowsDesktop.App`, "windowsdesktop"}, {`sdk`, "dotnet-sdk"},
		} {
			entries, err := os.ReadDir(base + `\` + d.sub)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					r.addErr("products", fmt.Errorf("%s: %w", d.sub, err))
				}
				continue
			}
			var dirs []string
			for _, e := range entries {
				if e.IsDir() {
					dirs = append(dirs, e.Name())
				}
			}
			out = append(out, dotnetShared(d.kind, pf.arch, dirs)...)
		}
	}
	ndp := `SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`
	if k, err := regKey(ndp); err == nil {
		out = append(out, ndpRelease(keyDword(k, "Release"), keyString(k, "Version")))
		k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		out = append(out, ndpRelease(nil, ""))
	}
	if k, err := regKey(`SOFTWARE\Microsoft\Office\ClickToRun\Configuration`); err == nil {
		channel := keyString(k, "UpdateChannel")
		if channel == "" {
			channel = keyString(k, "CDNBaseUrl")
		}
		out = append(out, officeC2R(keyString(k, "VersionToReport"), keyString(k, "ProductReleaseIds"), channel))
		k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		out = append(out, officeC2R("", "", ""))
	}
	return limitProducts(out)
}

// ---------------------------------------------------------------- службы

// collectWinServices - работающие службы (имена) в services и состояние всех служб для
// проверок. Права - только SC_MANAGER_ENUMERATE_SERVICE, их есть у обычных пользователей.
// collectWinServices - работающие службы в отчет и состояние всех служб; nil - перечислить не
// удалось, и настройки, зависящие от служб (Defender, фаервол, WinRM), будут unknown
func collectWinServices(r *Report) map[string]svcState {
	state := map[string]svcState{}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		r.addErr("services", fmt.Errorf("service control manager: %w", err))
		return nil
	}
	defer windows.CloseServiceHandle(m)
	var need, count, resume uint32
	size := uint32(256 << 10)
	var running []string
	for try := 0; try < 8; try++ {
		buf := make([]byte, size)
		err := windows.EnumServicesStatusEx(m, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32,
			windows.SERVICE_STATE_ALL, &buf[0], size, &need, &count, &resume, nil)
		if count > 0 {
			for _, s := range enumServices(buf, count) {
				name := windows.UTF16PtrToString(s.ServiceName)
				st := svcStopped
				if s.ServiceStatusProcess.CurrentState == windows.SERVICE_RUNNING {
					st = svcRunning
					running = append(running, clip(name, 128))
				}
				state[strings.ToLower(name)] = st
			}
		}
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			r.addErr("services", fmt.Errorf("EnumServicesStatusEx: %w", err))
			r.Services = uniqueSortedStrings(running, 1000)
			return nil
		}
		if need > size {
			size = minOf(need+4096, 8<<20)
		}
	}
	r.Services = uniqueSortedStrings(running, 1000)
	return state
}

// ---------------------------------------------------------------- учетки

func collectWinUsers(r *Report) {
	users, err := localUsers()
	if err != nil {
		r.addErr("users", err)
	}
	for _, u := range users {
		r.Users.Accounts = append(r.Users.Accounts, Account{Name: clip(u.Name, 256), Login: u.Enabled,
			Password: "unknown"})
	}
	computer, _ := os.Hostname()
	if n, err := windows.ComputerName(); err == nil {
		computer = n // имя NetBIOS - домен локальных учеток в «ДОМЕН\имя»
	}
	for _, g := range []struct{ sid, name string }{
		{"S-1-5-32-544", "Administrators"}, {"S-1-5-32-555", "Remote Desktop Users"},
		{"S-1-5-32-580", "Remote Management Users"}, {"S-1-5-32-551", "Backup Operators"},
		{"S-1-5-32-578", "Hyper-V Administrators"},
	} {
		members, err := groupMembers(g.sid)
		if err != nil {
			if g.sid == "S-1-5-32-544" {
				r.addErr("users", err)
			}
			continue
		}
		names := []string{}
		for _, m := range members {
			names = append(names, winMemberName(m, computer))
		}
		names = uniqueStrings(names)
		if g.sid == "S-1-5-32-544" {
			r.Users.UID0 = names
		}
		if len(names) > 0 {
			r.Users.PrivilegedGroups[g.name] = names
		}
	}
}

// ---------------------------------------------------------------- порты

// collectWinListening - слушающие сокеты; true - таблицы TCP (IPv4 и IPv6) прочитаны целиком
func collectWinListening(r *Report) (tcpOK bool) {
	tcpOK = true
	var rows []sockRow
	for _, t := range []struct {
		proto string
		udp   bool
		af    uint32
	}{{"tcp", false, windows.AF_INET}, {"tcp6", false, windows.AF_INET6}, {"udp", true, windows.AF_INET}, {"udp6", true, windows.AF_INET6}} {
		buf, err := sockTable(t.udp, t.af)
		if err != nil {
			r.addErr("listening", fmt.Errorf("%s: %w", t.proto, err))
			tcpOK = tcpOK && t.udp
			continue
		}
		got, err := parseSockTable(buf, t.proto)
		if err != nil {
			r.addErr("listening", err)
			tcpOK = tcpOK && t.udp
		}
		rows = append(rows, got...)
	}
	procs, err := processNames()
	if err != nil {
		r.addErr("listening", fmt.Errorf("process list: %w", err))
	}
	users := map[int]string{}
	for _, s := range rows {
		if _, ok := users[s.PID]; !ok && s.PID > 4 {
			users[s.PID] = clip(processUser(s.PID), 128)
		}
	}
	r.Listening = winListeners(rows, procs, users)
	return tcpOK
}

// ---------------------------------------------------------------- SSH

// collectWinSSH - OpenSSH Server: служба sshd установлена и работает. Версия - из ресурса
// версии sshd.exe; sshd -T не запускается, config пуст.
func collectWinSSH(r *Report, svcs map[string]svcState) {
	if svcs["sshd"] != svcRunning {
		return
	}
	r.SSH.Present = true
	exe := imagePathExe(regString(regServices+`\sshd`, "ImagePath"))
	if exe == "" {
		return
	}
	// ImagePath - REG_EXPAND_SZ: переменные Windows (%SystemRoot%, %ProgramFiles%) раскрывает система. os.ExpandEnv
	// понимал только $VAR и портил пути с $, и sshd.exe в %ProgramFiles%\OpenSSH оставался без версии
	if full, err := registry.ExpandString(exe); err == nil {
		exe = full
	}
	if v := fileVersion(exe); v != "" {
		parts := strings.SplitN(v, ".", 3)
		if len(parts) >= 2 {
			r.SSH.Version = "OpenSSH_for_Windows_" + parts[0] + "." + parts[1]
		}
	}
}

// ---------------------------------------------------------------- безопасность и фаервол

func collectWinSecurity(r *Report, win *WindowsInfo, svcs map[string]svcState, portsOK bool) {
	server := strings.HasPrefix(win.InstallationType, "Server") || strings.HasPrefix(r.Host.OS.Name, "Windows Server")
	in := winSecInput{Build: win.Build, Server: server, Now: time.Now(), ServicesFailed: svcs == nil,
		Unreadable: map[string]bool{}}
	// rd - значение для ключа security; отказ в доступе делает этот ключ unknown
	rd := func(key, path, name string) *uint32 {
		v, ok := regDwordR(path, name)
		if !ok {
			in.Unreadable[key] = true
		}
		return v
	}
	in.SMB1Value = rd("smb1_enabled", regServices+`\LanmanServer\Parameters`, "SMB1")
	in.SMB1DriverStart = rd("smb1_enabled", regServices+`\srv`, "Start")
	ts := `SYSTEM\CurrentControlSet\Control\Terminal Server`
	tsPolicy := `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	in.DenyTS, in.DenyTSPolicy = rd("rdp_enabled", ts, "fDenyTSConnections"), rd("rdp_enabled", tsPolicy, "fDenyTSConnections")
	in.NLA, in.NLAPolicy = rd("rdp_nla", ts+`\WinStations\RDP-Tcp`, "UserAuthentication"), rd("rdp_nla", tsPolicy, "UserAuthentication")
	in.Defender = svcs["windefend"]
	in.DisableRealtime = rd("defender_realtime", `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring")
	in.DisableRealtimePolicy = rd("defender_realtime", `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring")
	if k, err := regKey(`SOFTWARE\Microsoft\Windows Defender\Signature Updates`); err == nil {
		// AVSignatureApplied - дата самих сигнатур (ее показывает Get-MpComputerStatus как
		// AntivirusSignatureLastUpdated); SignaturesLastUpdated - время последней проверки обновлений,
		// оно свежее и на сервере, где сигнатуры не обновлялись годами
		for _, name := range []string{"AVSignatureApplied", "SignaturesLastUpdated"} {
			if b, _, err := k.GetBinaryValue(name); err == nil {
				if t := filetimeBytes(b); !t.IsZero() {
					in.SignaturesUpdated = t
					break
				}
			}
		}
		k.Close()
	}
	in.Firewall = svcs["mpssvc"]
	var inbound [3]*uint32
	for i, p := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		key := []string{"firewall_domain", "firewall_private", "firewall_public"}[i]
		in.FwLocal[i] = rd(key, regFirewallPolicy+`\`+p, "EnableFirewall")
		inbound[i] = regDword(regFirewallPolicy+`\`+p, "DefaultInboundAction")
		gpo := []string{"DomainProfile", "PrivateProfile", "PublicProfile"}[i]
		in.FwPolicy[i] = rd(key, regFirewallGPO+`\`+gpo, "EnableFirewall")
		if v := regDword(regFirewallGPO+`\`+gpo, "DefaultInboundAction"); v != nil {
			inbound[i] = v
		}
	}
	schannel := `SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\`
	for _, t := range []struct {
		name, key string
		dst       *tlsProto
	}{{"TLS 1.0", "tls10_server", &in.TLS10}, {"TLS 1.1", "tls11_server", &in.TLS11}} {
		t.dst.Enabled = rd(t.key, schannel+t.name+`\Server`, "Enabled")
		t.dst.DisabledByDefault = rd(t.key, schannel+t.name+`\Server`, "DisabledByDefault")
	}
	in.EnableMulticast = rd("llmnr_disabled", `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast")
	in.WinRM = svcs["winrm"]
	// раздел WSMAN\Listener читают только администраторы и службы WinRM/Wecsvc: служба агента получает отказ,
	// и решение тогда по состоянию службы WinRM и портам 5985/5986 (winSecurity)
	if k, err := regKey(`SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener`); err == nil {
		names, _ := k.ReadSubKeyNames(64)
		in.WinRMListeners = len(names)
		k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		in.WinRMListeners = -1
	}
	in.PortsKnown = portsOK
	for _, l := range r.Listening {
		if strings.HasPrefix(l.Proto, "tcp") && (l.Port == 5985 || l.Port == 5986) {
			in.WinRMPort = true
		}
	}
	in.EnableLUA = rd("uac_enabled", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, "EnableLUA")
	in.RunAsPPL = rd("lsa_ppl", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL")
	in.LsaCfgFlags = rd("credential_guard", `SYSTEM\CurrentControlSet\Control\Lsa`, "LsaCfgFlags")
	in.LsaCfgFlagsPolicy = rd("credential_guard", `SOFTWARE\Policies\Microsoft\Windows\DeviceGuard`, "LsaCfgFlags")
	au := `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	in.NoAutoUpdate, in.AUOptions = rd("auto_update", au, "NoAutoUpdate"), rd("auto_update", au, "AUOptions")
	in.AUOptionsLocal = rd("auto_update", `SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update`, "AUOptions")
	in.WUStart = rd("auto_update", regServices+`\wuauserv`, "Start")
	in.RebootKeys = []*bool{
		regPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`),
		regPresent(`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`),
	}
	win.Security = winSecurity(in)
	r.Host.RebootRequired = win.Security["reboot_pending"] == "true"
	if win.Security["auto_update"] == "true" {
		r.Host.AutoUpdates = "windows-update"
	}
	r.Firewall = winFirewall(win.Security, inbound, firewallRules())
}

// firewallRules - включенные правила для входящих: локальные и из групповой политики
func firewallRules() int {
	n := 0
	for _, path := range []string{regFirewallPolicy + `\FirewallRules`, regFirewallGPO + `\FirewallRules`} {
		k, err := regKey(path)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, name := range names {
			if v, _, err := k.GetStringValue(name); err == nil && fwRuleActiveInbound(v) {
				n++
			}
		}
		k.Close()
	}
	return n
}

// ---------------------------------------------------------------- помощники

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniqueSortedStrings(in []string, limit int) []string {
	out := uniqueStrings(in)
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
