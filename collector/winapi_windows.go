package main

// Вызовы Windows API, которых нет в golang.org/x/sys/windows, и помощники чтения реестра.
// Все вызовы только читают: таблицы соединений, сведения о памяти, члены групп.

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modNetapi32 = windows.NewLazySystemDLL("netapi32.dll")

	procGetExtendedTCPTable     = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable     = modIphlpapi.NewProc("GetExtendedUdpTable")
	procGlobalMemoryStatusEx    = modKernel32.NewProc("GlobalMemoryStatusEx")
	procNetLocalGroupGetMembers = modNetapi32.NewProc("NetLocalGroupGetMembers")
)

const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	udpTableOwnerPID         = 1 // UDP_TABLE_OWNER_PID
	maxSockTable             = 32 << 20
)

// sockTable - буфер GetExtendedTcpTable/GetExtendedUdpTable для семейства af (AF_INET, AF_INET6)
func sockTable(udp bool, af uint32) ([]byte, error) {
	proc, class := procGetExtendedTCPTable, uintptr(tcpTableOwnerPIDListener)
	if udp {
		proc, class = procGetExtendedUDPTable, uintptr(udpTableOwnerPID)
	}
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(64 << 10)
	for try := 0; try < 5; try++ {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(af), class, 0)
		switch windows.Errno(r) {
		case windows.ERROR_SUCCESS:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			if size > maxSockTable {
				return nil, errors.New("socket table too large")
			}
			size += 4096
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("socket table keeps growing")
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func totalMemoryMB() int64 {
	if procGlobalMemoryStatusEx.Find() != nil {
		return 0
	}
	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return 0
	}
	return int64(m.TotalPhys >> 20)
}

// localGroupMembers2 - LOCALGROUP_MEMBERS_INFO_2
type localGroupMembers2 struct {
	SID           *windows.SID
	SIDUsage      uint32
	DomainAndName *uint16
}

// groupMembers - «ДОМЕН\имя» членов локальной группы с этим SID (S-1-5-32-544 и т. п.).
// Имя группы берется по SID: оно зависит от языка системы («Администраторы»).
func groupMembers(sidStr string) ([]string, error) {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return nil, err
	}
	group, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, fmt.Errorf("group %s: %w", sidStr, err)
	}
	if err := procNetLocalGroupGetMembers.Find(); err != nil {
		return nil, err
	}
	gname, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return nil, err
	}
	var out []string
	var resume uintptr
	for {
		var buf *byte
		var read, total uint32
		r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(gname)), 2,
			uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)),
			uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != 0 && windows.Errno(r) != windows.ERROR_MORE_DATA {
			return out, fmt.Errorf("NetLocalGroupGetMembers %s: %w", group, windows.Errno(r))
		}
		if buf != nil {
			items := unsafe.Slice((*localGroupMembers2)(unsafe.Pointer(buf)), read)
			for _, m := range items {
				out = append(out, windows.UTF16PtrToString(m.DomainAndName))
			}
			_ = windows.NetApiBufferFree(buf)
		}
		if r == 0 || len(out) >= 1000 {
			return out, nil
		}
	}
}

// userInfo1 - USER_INFO_1 (пароль Windows не отдает: поле всегда пустое)
type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

const (
	ufAccountDisable = 0x0002
	filterNormalAcct = 0x0002 // FILTER_NORMAL_ACCOUNT
)

type winUser struct {
	Name    string
	Enabled bool
}

func localUsers() ([]winUser, error) {
	var out []winUser
	var resume uint32
	for {
		var buf *byte
		var read, total uint32
		err := windows.NetUserEnum(nil, 1, filterNormalAcct, &buf, 0xFFFFFFFF, &read, &total, &resume)
		if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
			return out, fmt.Errorf("NetUserEnum: %w", err)
		}
		if buf != nil {
			for _, u := range unsafe.Slice((*userInfo1)(unsafe.Pointer(buf)), read) {
				out = append(out, winUser{Name: windows.UTF16PtrToString(u.Name), Enabled: u.Flags&ufAccountDisable == 0})
			}
			_ = windows.NetApiBufferFree(buf)
		}
		if err == nil || len(out) >= 5000 {
			return out, nil
		}
	}
}

// processNames - PID -> имя exe по снимку процессов: снимок не требует прав на сами процессы
func processNames() (map[int]string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	out := map[int]string{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[int(e.ProcessID)] = windows.UTF16ToString(e.ExeFile[:])
	}
	return out, nil
}

// processUser - владелец процесса «ДОМЕН\имя»; без прав на процесс (службы SYSTEM для
// непривилегированной учетки) - пусто
func processUser(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	name, dom, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		return u.User.Sid.String()
	}
	return dom + `\` + name
}

// fileVersion - версия файла из ресурса VS_FIXEDFILEINFO («9.5.0.0»)
func fileVersion(path string) string {
	v, _ := fileVersionErr(path)
	return v
}

// fileVersionErr - то же с причиной, почему версии нет (файла нет, нет доступа)
func fileVersionErr(path string) (string, error) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil {
		return "", err
	}
	if size == 0 || size > 1<<20 {
		return "", fmt.Errorf("version resource size %d", size)
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return "", err
	}
	var fixed *windows.VS_FIXEDFILEINFO
	var n uint32
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\`, unsafe.Pointer(&fixed), &n) != nil || fixed == nil {
		return "", errors.New("no fixed file version")
	}
	return fmt.Sprintf("%d.%d.%d.%d", fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff), nil
}

// ---------------------------------------------------------------- реестр

// regKey открывает раздел HKLM только на чтение, в 64-битном представлении
func regKey(path string) (registry.Key, error) {
	return registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
}

func regString(path, name string) string {
	k, err := regKey(path)
	if err != nil {
		return ""
	}
	defer k.Close()
	return keyString(k, name)
}

func keyString(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// regDword - DWORD из HKLM; nil - нет раздела или значения
func regDword(path, name string) *uint32 {
	v, _ := regDwordR(path, name)
	return v
}

// regDwordR - DWORD из HKLM с признаком, удалось ли прочитать: nil и true - раздела или
// значения нет (действует умолчание Windows); false - прочитать не удалось (нет доступа,
// другой тип значения), такую настройку нельзя считать ни включенной, ни выключенной.
func regDwordR(path, name string) (*uint32, bool) {
	k, err := regKey(path)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, true
	}
	if err != nil || (typ != registry.DWORD && typ != registry.QWORD) {
		return nil, false
	}
	x := uint32(v)
	return &x, true
}

func keyDword(k registry.Key, name string) *uint32 {
	v, typ, err := k.GetIntegerValue(name)
	if err != nil || (typ != registry.DWORD && typ != registry.QWORD) {
		return nil
	}
	x := uint32(v)
	return &x
}

// regPresent - есть ли раздел HKLM: true/false; nil - проверить не удалось (нет доступа и т.п.)
func regPresent(path string) *bool {
	k, err := regKey(path)
	if errors.Is(err, registry.ErrNotExist) {
		f := false
		return &f
	}
	if err != nil {
		return nil
	}
	k.Close()
	t := true
	return &t
}

// enumServices - записи ENUM_SERVICE_STATUS_PROCESS из буфера EnumServicesStatusEx
func enumServices(buf []byte, n uint32) []windows.ENUM_SERVICE_STATUS_PROCESS {
	if n == 0 || uintptr(len(buf)) < uintptr(n)*unsafe.Sizeof(windows.ENUM_SERVICE_STATUS_PROCESS{}) {
		return nil
	}
	return unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), n)
}
