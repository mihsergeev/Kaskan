package main

import (
	"encoding/json"
	"time"
)

// SchemaVersion - версия формата отчета. Панель отвергает отчеты незнакомой версии.
const SchemaVersion = 1

// Report - все, что коллектор собрал на хосте за один запуск.
// Здесь нет ни содержимого файлов, ни хэшей паролей, ни самих ключей:
// только факты о конфигурации, версии и отпечатки.
type Report struct {
	Schema      int             `json:"schema"`
	Agent       AgentInfo       `json:"agent"`
	CollectedAt time.Time       `json:"collected_at"`
	DurationMs  int64           `json:"duration_ms"`
	Host        Host            `json:"host"`
	Packages    []Package       `json:"packages"`
	Listening   []Listener      `json:"listening"`
	Services    []string        `json:"services"`
	SSH         SSHInfo         `json:"ssh"`
	Users       Users           `json:"users"`
	Firewall    Firewall        `json:"firewall"`
	Docker      Docker          `json:"docker"`
	Hardening   Hardening       `json:"hardening"`
	SBOM        json.RawMessage `json:"sbom,omitempty"`
	SBOMStats   *SBOMStats      `json:"sbom_stats,omitempty"`
	// владельцы файлов SBOM из списков dpkg (owners.go): решения Ubuntu по копии компонента
	FileOwners *FileOwners `json:"file_owners,omitempty"`
	// сверка файлов пакетов-владельцев с md5sums dpkg и SHA-256/сборка бинарников (provenance.go)
	FileIntegrity *FileIntegrity `json:"file_integrity,omitempty"`
	Binaries      *Binaries      `json:"binaries,omitempty"`
	// Windows - только у отчетов с Windows (host.os.id = "windows"): сборка, обновления, роли и
	// настройки безопасности из реестра (collect_windows.go). У Linux поля нет.
	Windows *WindowsInfo `json:"windows,omitempty"`
	Errors  []string     `json:"errors"`
	// прочитанные правила фаервола до расчета итога по портам (в отчет не идут)
	fw *fwRaw
}

type AgentInfo struct {
	Version string `json:"version"`
	Mode    string `json:"mode"`
	Euid    int    `json:"euid"`
}

type OSInfo struct {
	ID              string `json:"id"`
	IDLike          string `json:"id_like"`
	VersionID       string `json:"version_id"`
	VersionCodename string `json:"version_codename"`
	Name            string `json:"name"`
	PrettyName      string `json:"pretty_name"`
}

type Kernel struct {
	Release   string   `json:"release"`
	Version   string   `json:"version"`
	Installed []string `json:"installed"`
	Livepatch bool     `json:"livepatch"`
}

type CPU struct {
	Model     string `json:"model"`
	Cores     int    `json:"cores"`
	Microcode string `json:"microcode"`
}

type Mount struct {
	Path    string `json:"path"`
	FSType  string `json:"fstype"`
	Options string `json:"options"`
}

type Host struct {
	Hostname        string            `json:"hostname"`
	MachineID       string            `json:"machine_id"`
	OS              OSInfo            `json:"os"`
	Kernel          Kernel            `json:"kernel"`
	Arch            string            `json:"arch"`
	UptimeSec       int64             `json:"uptime_s"`
	Virtualization  string            `json:"virtualization"`
	CPU             CPU               `json:"cpu"`
	CPUVulns        map[string]string `json:"cpu_vulnerabilities"`
	RebootRequired  bool              `json:"reboot_required"`
	RebootPackages  []string          `json:"reboot_packages"`
	AppArmor        string            `json:"apparmor"`
	SELinux         string            `json:"selinux"`
	Sysctl          map[string]string `json:"sysctl"`
	Mounts          []Mount           `json:"mounts"`
	MemoryTotalMB   int64             `json:"memory_total_mb"`
	Timezone        string            `json:"timezone"`
	AutoUpdates     string            `json:"auto_updates"`
	PackageManagers []string          `json:"package_managers"`
	// Kubernetes - узел кластера и его дистрибутив (k0s, k3s, rke2, microk8s, kubeadm,
	// kubelet - неизвестный); пусто - нет. Агент только отмечает это и в кластер не ходит.
	Kubernetes string `json:"kubernetes,omitempty"`
	// Addresses - адреса интерфейсов (без loopback и link-local): панель по ним понимает,
	// есть ли у сервера свой публичный адрес или он за NAT.
	Addresses []string `json:"addresses,omitempty"`
}

// Package - пакет ОС (dpkg, rpm, apk, snap). Пакеты языков приходят в SBOM.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	Type          string `json:"type"`
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	User    string `json:"user,omitempty"`
}

type SSHInfo struct {
	Present bool              `json:"present"`
	Version string            `json:"version"`
	Config  map[string]string `json:"config"`
	Error   string            `json:"error,omitempty"`
}

type Account struct {
	Name     string `json:"name"`
	UID      int    `json:"uid"`
	Shell    string `json:"shell"`
	Login    bool   `json:"login"`
	Password string `json:"password"` // set | empty | locked | none | unknown - сам хэш не передается
}

type SudoRule struct {
	File string `json:"file"`
	Rule string `json:"rule"`
}

type AuthorizedKey struct {
	User        string   `json:"user"`
	File        string   `json:"file"`
	Type        string   `json:"type"`
	Fingerprint string   `json:"fingerprint"`
	Comment     string   `json:"comment"`
	Options     []string `json:"options"`
}

type Users struct {
	Accounts         []Account           `json:"accounts"`
	UID0             []string            `json:"uid0"`
	EmptyPassword    []string            `json:"empty_password"`
	SudoNopasswd     []SudoRule          `json:"sudo_nopasswd"`
	PrivilegedGroups map[string][]string `json:"privileged_groups"`
	AuthorizedKeys   []AuthorizedKey     `json:"authorized_keys"`
}

type Firewall struct {
	Active      bool   `json:"active"`
	Backend     string `json:"backend"`
	InputPolicy string `json:"input_policy"`
	Rules       int    `json:"rules"`
	UFW         string `json:"ufw"`
	Firewalld   string `json:"firewalld"`
	// доступность слушающих портов по правилам (firewall.go); null - не считалась
	Ports []PortAccess `json:"ports"`
	// nft_missing - nft не установлен, прочитаны только правила iptables
	PortsNote string `json:"ports_note,omitempty"`
	// фильтруют ли входящие базовые цепочки hook input всех источников (fwinput.go);
	// null - не считалось
	Input *FirewallInput `json:"input,omitempty"`
}

type Docker struct {
	Present    bool          `json:"present"`
	Version    string        `json:"version"`
	Daemon     *DockerDaemon `json:"daemon,omitempty"`
	Containers []Container   `json:"containers"`
	Images     []ImageSBOM   `json:"images"`
}

type SBOMStats struct {
	Format     string         `json:"format"`
	Components int            `json:"components"`
	ByType     map[string]int `json:"by_type"`
	DurationMs int64          `json:"duration_ms"`
	// из них подсчет файлов перед SBOM хоста (sbomCount)
	CountMs int64  `json:"count_ms,omitempty"`
	Error   string `json:"error,omitempty"`
	// SBOM образа отложен до следующих сборов (limitBuilds): не сбой, Error - пояснение
	Queued bool `json:"queued,omitempty"`
	// каталоги, пропущенные сверх бюджета файлов (sbomFileBudget): «/data: 267020»
	Skipped []string `json:"skipped,omitempty"`
}

// WindowsInfo - сведения Windows, которых нет в общих полях отчета. Значения Security - строки
// "true" | "false" | "unknown" или число строкой; набор ключей постоянный (windowsSecurityKeys),
// неизвестное значение - "unknown", а не пропуск ключа.
type WindowsInfo struct {
	EditionID        string            `json:"edition_id"`
	ProductNameRaw   string            `json:"product_name_raw"` // ProductName как в реестре (до 200 символов)
	InstallationType string            `json:"installation_type"`
	DisplayVersion   string            `json:"display_version"`
	Version          string            `json:"version"` // «10.0» или «6.x» (2008 - 2012 R2, 7, 8.1)
	Build            int               `json:"build"`
	UBR              int               `json:"ubr"`
	KernelBuild      string            `json:"kernel_build"` // версия ntoskrnl.exe у 6.x (UBR там нет), иначе ""
	Hotfixes         []Hotfix          `json:"hotfixes"`
	LastUpdateAt     string            `json:"last_update_at"`
	Features         []string          `json:"features"`
	Security         map[string]string `json:"security"`
	// Products - продукты Microsoft поверх ОС (Exchange, SQL Server, .NET, Office) для сопоставления с MSRC.
	// Пустой список - агент проверил и ничего не нашел; старые агенты поля не присылают (панель: «не собрано»)
	Products []MSProduct `json:"products"`
}

// MSProduct - установленный продукт Microsoft: вид, версия сборки и откуда она взята. Error - продукт найден,
// но версию прочитать не удалось (нет прав у NT SERVICE\kaskan-agent): панель покажет «не собрано», а не
// «уязвимостей нет».
type MSProduct struct {
	// exchange | sqlserver | dotnet | aspnetcore | windowsdesktop | dotnet-sdk | dotnetfx | office-c2r
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version"`
	// Exchange - версия из раздела Setup (CU без SU); .NET Framework - Release; Office - канал
	Base     string `json:"base,omitempty"`
	Instance string `json:"instance,omitempty"` // экземпляр SQL Server
	Edition  string `json:"edition,omitempty"`
	Arch     string `json:"arch,omitempty"` // x64 | x86
	Source   string `json:"source,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Hotfix - установленное обновление: KB и дата установки (YYYY-MM-DD или "")
type Hotfix struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on"`
}
