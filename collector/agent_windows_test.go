package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// пути агента в тестах - как в main после hardenDLLSearch
func init() { initPlatformPaths() }

// setDACL - защищенный DACL файла по SDDL (без наследования)
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func currentUserSID(t *testing.T) string {
	// настоящий токен: псевдодескриптор GetCurrentProcessToken на Windows 7 / Server 2008 R2 не работает
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func TestLoadAgentConfigACL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.conf")
	// PowerShell 5 пишет UTF-8 с BOM
	data := "\xef\xbb\xbf" + `{"panel":"https://panel.example.invalid","token":"ksa_0123456789abcdefghij","auto_update":false}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	me := currentUserSID(t)
	setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me+")")
	cfg, err := loadAgentConfig(path)
	if err != nil {
		t.Fatalf("restricted config must load: %v", err)
	}
	if cfg.Panel != "https://panel.example.invalid" || cfg.autoUpdate() {
		t.Fatalf("config: %+v", cfg)
	}
	// чтение для Users (BU) или Everyone (WD) - отказ
	for _, extra := range []string{"(A;;FR;;;BU)", "(A;;FR;;;WD)", "(A;;FA;;;AU)"} {
		setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me+")"+extra)
		if _, err := loadAgentConfig(path); err == nil || !strings.Contains(err.Error(), "readable only") {
			t.Fatalf("%s: want refusal, got %v", extra, err)
		}
	}
	// запрет и записи только для наследования не мешают
	setDACL(t, path, "D:P(D;;FA;;;BG)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me+")(A;OICIIO;FA;;;BU)")
	if _, err := loadAgentConfig(path); err != nil {
		t.Fatalf("deny and inherit-only entries: %v", err)
	}
	setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+me+")")
}

func TestReleasedFor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "release.json")
	build := strings.Repeat("ab", 32)
	if err := os.WriteFile(path, []byte(`{"version":"0.20.0","released":"2026-12-01T10:00:00Z","build":"`+build+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := releasedFor(build, path); got != "2026-12-01T10:00:00Z" {
		t.Fatalf("released %q", got)
	}
	if got := releasedFor(strings.Repeat("cd", 32), path); got != "" {
		t.Fatalf("other build must not get the date: %q", got)
	}
	if got := releasedFor(build, filepath.Join(dir, "none.json")); got != "" {
		t.Fatalf("missing file: %q", got)
	}
}

func TestCollectLockWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "collect.lock")
	release, err := acquireCollectLock(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	old := collectLockPoll
	collectLockPoll = 20 * time.Millisecond
	defer func() { collectLockPoll = old }()
	if _, err := acquireCollectLock(path, 50*time.Millisecond); !errors.Is(err, errCollectBusy) {
		t.Fatalf("second lock: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := acquireCollectLockCtx(ctx, path, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait: %v", err)
	}
	release()
	again, err := acquireCollectLock(path, 0)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
	// нет каталога состояния (запуск без установки) - сбор без замка
	free, err := acquireCollectLock(filepath.Join(t.TempDir(), "missing", "collect.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	free()
}

// Каталог состояния, который служба превратила в junction (или жесткая ссылка вместо файла замка): замок не
// создается там, куда ведет ссылка. Раньше CreateFile по полному пути от SYSTEM (самообновление) и
// администратора (collect) создавал collect.lock в чужом каталоге (Server 2022, 28.12.2026)
func TestCollectLockNotThroughLinks(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	state := filepath.Join(base, "state")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(filepath.Join(sys, "cmd.exe"), "/c", "mklink", "/J", state, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	lock := filepath.Join(state, "collect.lock")
	if _, err := acquireLockCtx(context.Background(), lock, 0); !errors.Is(err, errLockUnavailable) {
		t.Fatalf("strict lock through a junction: %v", err)
	}
	// сбор идет без замка, как без прав на каталог
	free, err := acquireCollectLock(lock, 0)
	if err != nil {
		t.Fatal(err)
	}
	free()
	if _, err := os.Lstat(filepath.Join(target, "collect.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file created behind the junction: %v", err)
	}
	// жесткая ссылка на чужой файл и каталог с именем замка
	other := filepath.Join(target, "other.txt")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "plain")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(dir, "collect.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLockCtx(context.Background(), filepath.Join(dir, "collect.lock"), 0); !errors.Is(err, errLockUnavailable) {
		t.Fatalf("hard link as the lock: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.lock"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLockCtx(context.Background(), filepath.Join(dir, "dir.lock"), 0); !errors.Is(err, errLockUnavailable) {
		t.Fatalf("directory as the lock: %v", err)
	}
	// обычный файл в обычном каталоге - замок работает
	release, err := acquireLockCtx(context.Background(), filepath.Join(dir, "ok.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestAgentArchWindows(t *testing.T) {
	want := "windows-" + runtime.GOARCH
	if legacyToolchain {
		want += "-legacy"
	}
	if agentArch != want {
		t.Fatalf("arch %q, want %q", agentArch, want)
	}
	if !strings.HasSuffix(defaultConfigPath, `\Kaskan\agent.conf`) {
		t.Fatalf("config path %q", defaultConfigPath)
	}
	// updateReport здесь не проверяем: он читает настоящие C:\Program Files\Kaskan и C:\ProgramData\Kaskan, и на
	// машине с установленным агентом (задача самообновления есть) отчет не пустой. Прежняя проверка «на Windows
	// самообновления нет» падала на живой Windows с агентом (27.12.2026); отчет проверяет TestWinUpdateReport
}

// GO-2026-5024: имя для NtCreateFile строится без windows.NewNTUnicodeString, длина проверяется
func TestNtNameLength(t *testing.T) {
	u, err := ntName("collect.lock")
	if err != nil || u.Length != 24 || u.MaximumLength != 26 || u.String() != "collect.lock" {
		t.Fatalf("collect.lock: %+v %v", u, err)
	}
	if _, err := ntName(strings.Repeat("a", 0x7ffe)); err != nil {
		t.Fatalf("longest name refused: %v", err)
	}
	for _, s := range []string{"", strings.Repeat("a", 0x7fff), strings.Repeat("a", 0x10000), "a\x00b"} {
		if _, err := ntName(s); err == nil {
			t.Fatalf("name of %d bytes accepted", len(s))
		}
	}
}
