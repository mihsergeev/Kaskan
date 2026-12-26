package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// junction - ссылка-каталог через mklink /J (без привилегии на symlink); нет - тест пропускается
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestDeleteEntryDoesNotFollowLinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(target, "keep.txt")
	if err := os.WriteFile(keep, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	junction(t, link, target)
	// удаляется сама ссылка, цель и ее файл остаются
	if err := deleteEntry(link, false); err != nil {
		t.Fatal(err)
	}
	if exists(link) || !exists(keep) {
		t.Fatalf("link %v, target file %v", exists(link), exists(keep))
	}
	// обычный каталог без dirOK не удаляется, непустой - и с dirOK
	if err := deleteEntry(target, false); err == nil || !exists(target) {
		t.Fatal("a plain folder must be refused")
	}
	if err := deleteEntry(target, true); err == nil || !exists(keep) {
		t.Fatal("a non-empty folder must stay")
	}
	// файл только для чтения удаляется, отсутствующий - не ошибка
	ro := filepath.Join(dir, "ro.txt")
	if err := os.WriteFile(ro, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := deleteEntry(ro, false); err != nil || exists(ro) {
		t.Fatalf("read-only file: %v", err)
	}
	if err := deleteEntry(ro, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keep); err != nil {
		t.Fatal(err)
	}
	if err := deleteEntry(target, true); err != nil || exists(target) {
		t.Fatalf("empty folder: %v", err)
	}
}

func TestRetiredName(t *testing.T) {
	for name, want := range map[string]bool{
		"kaskan-agent.exe.0123456789ab.old":     true,
		"kaskan-agent.exe.old":                  false,
		"kaskan-agent.exe.0123456789AB.old":     false,
		"other.exe.0123456789ab.old":            false,
		"kaskan-agent.exe.0123456789ab.old.exe": false,
	} {
		if retiredRe.MatchString(name) != want {
			t.Error(name)
		}
	}
}

func TestAdminOnlyDir(t *testing.T) {
	sys32, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if !adminOnlyDir(sys32) {
		t.Errorf("%s must count as writable by administrators only", sys32)
	}
	// временный каталог пользователя: владелец и запись - сам пользователь
	if adminOnlyDir(t.TempDir()) {
		t.Error("a user's temporary folder must not count as admin-only")
	}
}

// secureTree - каталог данных и state во временном каталоге, с теми же дескрипторами, что ставит install
func secureTree(t *testing.T) (svc *windows.SID, data, state string) {
	t.Helper()
	if winEuid() != 0 {
		t.Skip("needs administrator rights (owner Administrators in the descriptor)")
	}
	svc, err := windows.StringToSid(serviceSID(serviceName))
	if err != nil {
		t.Fatal(err)
	}
	data = filepath.Join(t.TempDir(), "Kaskan")
	state = filepath.Join(data, "state")
	if err := newSecureDir(data, dataDirSDDL(svc.String())); err != nil {
		t.Fatal(err)
	}
	if err := newSecureDir(state, stateDirSDDL(svc.String())); err != nil {
		t.Fatal(err)
	}
	old, oldState := kaskanDataDir, agentStateDirWin
	kaskanDataDir, agentStateDirWin = data, state
	t.Cleanup(func() { kaskanDataDir, agentStateDirWin = old, oldState })
	return svc, data, state
}

func TestAssertSecureDirServiceMask(t *testing.T) {
	svc, data, state := secureTree(t)
	if err := assertSecureDir(data, svc, dataDirServiceMask); err != nil {
		t.Fatal(err)
	}
	if err := assertSecureDir(state, svc, stateDirServiceMask); err != nil {
		t.Fatal(err)
	}
	// у state служба может писать: в маске каталога данных такие права - чужие
	if err := assertSecureDir(state, svc, dataDirServiceMask); err == nil {
		t.Fatal("service write access in the data directory must be refused")
	}
	if err := assertSecureDir(data, svc, dataDirServiceMask); err != nil {
		t.Fatal(err)
	}
	if err := assertSecureDir(filepath.Dir(data), svc, dataDirServiceMask); err == nil {
		t.Fatal("an inherited user folder must be refused")
	}
}

func TestRemoveDataDir(t *testing.T) {
	svc, data, state := secureTree(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.txt")
	for _, f := range []string{filepath.Join(data, "agent.conf"), filepath.Join(state, "sbom.json"), victim} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// ссылка в state на чужой каталог: удаляется сама, файлы цели остаются
	junction(t, filepath.Join(state, "planted"), outside)
	left, err := removeDataDir(svc)
	if err != nil || len(left) != 0 || exists(data) || !exists(victim) {
		t.Fatalf("left %v, err %v, data %v, victim %v", left, err, exists(data), exists(victim))
	}

	// чужой объект в корне остается, uninstall его называет
	svc, data, _ = secureTree(t)
	foreign := filepath.Join(data, "notes.txt")
	if err := os.WriteFile(foreign, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if left, err = removeDataDir(svc); err != nil || len(left) != 1 || left[0] != foreign || !exists(foreign) {
		t.Fatalf("left %v, err %v", left, err)
	}
}

func TestRemoveDataDirForeignOwner(t *testing.T) {
	svc, _, _ := secureTree(t)
	// каталог с унаследованными правами (как если бы его создал обычный пользователь): внутрь не спускаемся
	data := filepath.Join(t.TempDir(), "Kaskan")
	if err := os.MkdirAll(filepath.Join(data, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(data, "agent.conf")
	if err := os.WriteFile(conf, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	kaskanDataDir, agentStateDirWin = data, filepath.Join(data, "state")
	left, err := removeDataDir(svc)
	if err == nil || !strings.Contains(err.Error(), "is not removed") || len(left) != 0 || !exists(conf) {
		t.Fatalf("left %v, err %v", left, err)
	}
}

func TestRemoveInstallDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Kaskan")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kaskan-agent.exe", "version.txt", "release.json", "kaskan-agent.exe.0123456789ab.old"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pending, left, err := removeInstallDir(dir)
	if err != nil || pending || len(left) != 0 || exists(dir) {
		t.Fatalf("pending %v, left %v, err %v", pending, left, err)
	}
	// чужой файл остается вместе с каталогом
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "tool.exe")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, left, err = removeInstallDir(dir); err != nil || len(left) != 1 || left[0] != other || !exists(other) {
		t.Fatalf("left %v, err %v", left, err)
	}
}

func TestRetireRunningExe(t *testing.T) {
	// работающий exe - сам тест: копия в своем каталоге, запущенная и ждущая, удаляться не дает
	dir := t.TempDir()
	exe := filepath.Join(dir, "kaskan-agent.exe")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperWait$")
	cmd.Env = append(os.Environ(), "KASKAN_TEST_WAIT=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	if err := deleteEntry(exe, false); err == nil {
		t.Skip("a running exe was deleted: nothing to retire on this file system")
	}
	if winEuid() != 0 {
		// MOVEFILE_DELAY_UNTIL_REBOOT - только администратору
		t.Skip("needs administrator rights")
	}
	pending, left, err := removeInstallDir(dir)
	if err != nil || !pending || len(left) != 0 || exists(exe) {
		t.Fatalf("pending %v, left %v, err %v", pending, left, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || !retiredRe.MatchString(entries[0].Name()) {
		t.Fatalf("%v", entries)
	}
	// путь kaskan-agent.exe свободен для следующей установки
	if err := os.WriteFile(exe, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// kaskan-agent.exe uninstall (legacy-сборка, только Windows 6.1 SP1 - 6.3) не удаляет файлы, пока идет проверка
// обновления: ждет update.lock и сразу его отпускает. Вживую на Server 2022 и Windows 11 эту команду не запустить
// (checkInstallBuild), поэтому ожидание проверяется здесь
func TestWaitUpdateCheck(t *testing.T) {
	svc, data, _ := secureTree(t)
	old := collectLockPoll
	collectLockPoll = 20 * time.Millisecond
	t.Cleanup(func() { collectLockPoll = old })
	lock := filepath.Join(data, "update.lock")
	release, err := acquireLockCtx(context.Background(), lock, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- waitUpdateCheck(svc) }()
	select {
	case err := <-done:
		release()
		t.Fatalf("returned while the update check holds the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not return after the update check released the lock")
	}
	// замок отпущен сразу: его снова можно взять (и удалить каталог данных)
	again, err := acquireLockCtx(context.Background(), lock, 0)
	if err != nil {
		t.Fatalf("lock after waitUpdateCheck: %v", err)
	}
	again()
	// чужой каталог данных (не прошел assertSecureDir) не ждем: removeDataDir его и так оставит
	kaskanDataDir = t.TempDir()
	foreign, err := acquireLockCtx(context.Background(), filepath.Join(kaskanDataDir, "update.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign()
	if err := waitUpdateCheck(svc); err != nil {
		t.Fatalf("foreign data directory: %v", err)
	}
}

// TestHelperWait - процесс для TestRetireRunningExe: ждет, пока закроют stdin
func TestHelperWait(t *testing.T) {
	if os.Getenv("KASKAN_TEST_WAIT") != "1" {
		t.Skip("helper")
	}
	_, _ = os.Stdin.Read(make([]byte, 1))
}
