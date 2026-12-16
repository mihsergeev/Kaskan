package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// testdata/windows-report.json - отчет агента с Windows 11 (локальный сбор без прав
// администратора), обезличенный: имя хоста, учетки и адреса заменены синтетикой. Тест держит
// общий контракт отчета Windows (сессия win-panel разбирает его в backend/app/collector/report.py).
func TestWindowsReportFixtureContract(t *testing.T) {
	data, err := os.ReadFile("testdata/windows-report.json")
	if err != nil {
		t.Fatal(err)
	}
	// все поля фикстуры известны Report: формат не разошелся с кодом
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Report
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("fixture does not match Report: %v", err)
	}
	if r.Schema != SchemaVersion || r.Host.OS.ID != "windows" || r.Windows == nil {
		t.Fatalf("windows marker: schema %d os %q windows %v", r.Schema, r.Host.OS.ID, r.Windows != nil)
	}
	if !regexp.MustCompile(`^10\.0\.\d+$`).MatchString(r.Host.OS.VersionID) ||
		!regexp.MustCompile(`^10\.0\.\d+\.\d+$`).MatchString(r.Host.Kernel.Release) || r.Host.Arch != "amd64" {
		t.Fatalf("os/kernel: %+v %+v %q", r.Host.OS, r.Host.Kernel, r.Host.Arch)
	}
	if r.Host.OS.Name != "Windows" && r.Host.OS.Name != "Windows Server" {
		t.Fatalf("os name %q", r.Host.OS.Name)
	}
	w := r.Windows
	if r.Host.OS.VersionID != "10.0."+strconv.Itoa(w.Build) || w.UBR <= 0 {
		t.Fatalf("build: %s vs %d.%d", r.Host.OS.VersionID, w.Build, w.UBR)
	}
	// pretty_name - исправленное имя (Windows 11), product_name_raw - как в реестре
	if want, _, _ := winOS(winVersion{ProductName: w.ProductNameRaw, InstallationType: w.InstallationType,
		CurrentBuild: strconv.Itoa(w.Build)}); w.ProductNameRaw == "" || r.Host.OS.PrettyName != want.PrettyName {
		t.Fatalf("product name: raw %q pretty %q", w.ProductNameRaw, r.Host.OS.PrettyName)
	}
	switch w.InstallationType {
	case "Server", "Server Core", "Client":
	default:
		t.Fatalf("installation_type %q", w.InstallationType)
	}
	kb := regexp.MustCompile(`^KB\d{6,8}$`)
	day := regexp.MustCompile(`^(\d{4}-\d\d-\d\d)?$`)
	if len(w.Hotfixes) == 0 || len(w.Hotfixes) > maxWinHotfixes {
		t.Fatalf("hotfixes: %d", len(w.Hotfixes))
	}
	for _, h := range w.Hotfixes {
		if !kb.MatchString(h.ID) || !day.MatchString(h.InstalledOn) {
			t.Fatalf("hotfix %+v", h)
		}
	}
	if len(w.Security) != len(windowsSecurityKeys) {
		t.Fatalf("security keys: %d", len(w.Security))
	}
	num := regexp.MustCompile(`^\d+$`)
	for _, k := range windowsSecurityKeys {
		v, ok := w.Security[k]
		if !ok || (v != "true" && v != "false" && v != "unknown" && !num.MatchString(v)) {
			t.Fatalf("security %s = %q", k, v)
		}
	}
	for _, p := range r.Packages {
		if p.Type != "windows-program" || p.Name == "" {
			t.Fatalf("package %+v", p)
		}
	}
	for _, a := range r.Users.Accounts {
		if a.UID != 0 || a.Shell != "" || (a.Password != "set" && a.Password != "empty" && a.Password != "unknown") {
			t.Fatalf("account %+v", a)
		}
	}
	if len(r.Users.UID0) == 0 || r.Docker.Present || len(r.SBOM) != 0 {
		t.Fatalf("uid0 %v docker %v sbom %d", r.Users.UID0, r.Docker.Present, len(r.SBOM))
	}
	// адреса в фикстуре - только документационные, локальные и link-local
	_, doc, _ := net.ParseCIDR("192.0.2.0/24")
	for _, l := range r.Listening {
		ip := net.ParseIP(l.Address)
		if ip == nil || !(ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || doc.Contains(ip)) {
			t.Fatalf("listener address %q is not synthetic", l.Address)
		}
	}
}
