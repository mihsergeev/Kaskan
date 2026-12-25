//go:build linux

package main

// Узлы нескольких панелей на одном сервере: экземпляры kaskan-probe@<имя> на общем бинарнике.
// Обновление проверяет панели всех узлов по очереди под общим замком и перезапускает только
// работавшие службы. Данные синтетические, адреса документационные.

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeConfAt(t *testing.T, dir, name, body string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
	return p
}

func probeConf(panel string, auto bool) string {
	s := `{"panel":"` + panel + `","token":"kpn_` + strings.Repeat("c", 40) + `"`
	if !auto {
		s += `,"auto_update":false`
	}
	return s + "}"
}

func TestProbeInstancesFromConfigs(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"probe-my-example-invalid.conf", "probe-panel-example-8443.conf",
		"probe.conf", "probe-Bad_Name.conf", "probe-x.conf.new", "agent.conf", "probe-.conf",
		"probe-" + strings.Repeat("a", 25) + ".conf"} {
		writeConfAt(t, dir, n, "{}", 0o600)
	}
	got := probeInstances(dir)
	want := []string{"my-example-invalid", "panel-example-8443"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("instances %v", got)
	}

	old := probeConfDir
	t.Cleanup(func() { probeConfDir = old })
	probeConfDir = dir
	var units []string
	for _, s := range binServices("/usr/local/libexec/kaskan/kaskan-agent") {
		svc := s.(systemdService)
		units = append(units, svc.unit+" "+svc.unitFile)
	}
	want = []string{
		"kaskan-agent.service /etc/systemd/system/kaskan-agent.service",
		// прежний одиночный узел: старый unit продолжает работать на новом бинарнике
		"kaskan-probe.service /etc/systemd/system/kaskan-probe.service",
		"kaskan-probe@my-example-invalid.service /etc/systemd/system/kaskan-probe@.service",
		"kaskan-probe@panel-example-8443.service /etc/systemd/system/kaskan-probe@.service",
	}
	if !reflect.DeepEqual(units, want) {
		t.Fatalf("services %v", units)
	}
}

func TestServiceGroupRestartsRunningProbeInstances(t *testing.T) {
	agent := &fakeService{present: true, active: true}
	legacy := &fakeService{present: false}
	a := &fakeService{present: true, active: true}
	b := &fakeService{present: true, active: false} // владелец остановил узел этой панели
	g := &serviceGroup{members: []serviceManager{agent, legacy, a, b}}
	if !g.Active() {
		t.Fatal("group must be active")
	}
	if err := g.Restart(); err != nil {
		t.Fatal(err)
	}
	if agent.restarts != 1 || a.restarts != 1 || b.restarts != 0 || legacy.restarts != 0 {
		t.Fatalf("restarts agent %d a %d b %d legacy %d", agent.restarts, a.restarts, b.restarts, legacy.restarts)
	}
	// упал один экземпляр - откат для всех: бинарник общий
	a.unhealthy = errors.New("crashed")
	if err := g.WaitHealthy(context.Background(), 0); err == nil {
		t.Fatal("unhealthy instance must fail the group")
	}
}

// Две панели раздают разные версии: ставится самая новая, вторая панель отката не делает.
// Один перезапуск служб, повторы панели (два узла одной панели) не проверяются дважды.
func TestUpdateConfigGlobChecksEveryPanel(t *testing.T) {
	key := testKey("release")
	u1, panel1, svc := newTestUpdater(t, "0.12.0", key)
	panel1.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	panel2 := &fakePanel{}
	srv2 := httptest.NewServer(panel2)
	t.Cleanup(srv2.Close)
	panel2.set(makeRelease(key, "0.12.5", "2026-11-24T10:00:00Z", "", fakeBinary("0.12.5"), nil))
	base2, _ := url.Parse(srv2.URL)
	u2 := *u1
	u2.base = base2

	dir := t.TempDir()
	writeConfAt(t, dir, "probe-a.conf", probeConf(u1.base.String(), true), 0o600)
	writeConfAt(t, dir, "probe-b.conf", probeConf(srv2.URL, true), 0o600)
	writeConfAt(t, dir, "probe-c.conf", probeConf(u1.base.String(), true), 0o600)
	paths, _ := filepath.Glob(filepath.Join(dir, "probe*.conf"))
	var asked []string
	mk := func(p string) (*updater, error) {
		asked = append(asked, p)
		if p == srv2.URL {
			return &u2, nil
		}
		return u1, nil
	}
	msg, err := updateCommand(context.Background(), paths, "", true, mk)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{u1.base.String(), srv2.URL}) {
		t.Fatalf("panels %v", asked)
	}
	if !strings.Contains(msg, u1.base.Host+": updated 0.12.0 -> 0.13.0") || !strings.Contains(msg, base2.Host+": up to date") {
		t.Fatalf("message: %s", msg)
	}
	if readFile(t, u1.bin()) != string(fakeBinary("0.13.0")) || svc.restarts != 1 {
		t.Fatalf("binary or restarts: %d", svc.restarts)
	}
	// старая сборка второй панели даже не скачивается
	if panel2.seen() != "GET /api/collector/manifest.txt" {
		t.Fatalf("panel 2 requests: %s", panel2.seen())
	}
}

func TestUpdateConfigGlobOwnerSwitches(t *testing.T) {
	dir := t.TempDir()
	writeConfAt(t, dir, "probe-a.conf", probeConf("https://a.example.invalid", true), 0o600)
	writeConfAt(t, dir, "probe-b.conf", probeConf("https://b.example.invalid", false), 0o600)
	paths, _ := filepath.Glob(filepath.Join(dir, "probe*.conf"))
	never := func(string) (*updater, error) {
		t.Fatal("no panel must be contacted while self-update is off on a node")
		return nil, nil
	}
	msg, err := updateCommand(context.Background(), paths, "", true, never)
	if err != nil || !strings.Contains(msg, "self-update is off") || !strings.Contains(msg, "probe-b.conf") {
		t.Fatalf("%s %v", msg, err)
	}
	// руками - можно, по всем панелям
	var asked []string
	stop := func(p string) (*updater, error) {
		asked = append(asked, p)
		return nil, errors.New("stop")
	}
	if _, err := updateCommand(context.Background(), paths, "", false, stop); err == nil || len(asked) != 2 {
		t.Fatalf("manual: %v %v", asked, err)
	}
	// конфиг одного узла испорчен (читается всеми): остальные узлы все равно проверяются
	writeConfAt(t, dir, "probe-b.conf", probeConf("https://b.example.invalid", true), 0o644)
	asked = nil
	_, err = updateCommand(context.Background(), paths, "", true, stop)
	if err == nil || !strings.Contains(err.Error(), "config:") || !reflect.DeepEqual(asked, []string{"https://a.example.invalid"}) {
		t.Fatalf("broken config: %v %v", asked, err)
	}
	// узлов нет: обновлять нечего
	if msg, err := updateCommand(context.Background(), nil, "", true, never); err != nil || !strings.Contains(msg, "nothing to update") {
		t.Fatalf("%s %v", msg, err)
	}
}

// Таймеры агента и узлов не обновляют бинарник одновременно: пока замок занят (идет другая
// проверка или установщик), панель не спрашивается и бинарник не трогается.
func TestUpdateWaitsForSharedLock(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	conf := writeConfAt(t, t.TempDir(), "agent.conf", probeConf(u.base.String(), true), 0o600)
	mk := func(string) (*updater, error) { return u, nil }
	if err := os.MkdirAll(u.stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	release, err := acquireCollectLock(filepath.Join(u.stateDir, "update.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := updateCommand(context.Background(), []string{conf}, "", true, mk); err == nil ||
		!strings.Contains(err.Error(), "another update check is running") {
		t.Fatalf("busy lock: %v", err)
	}
	if panel.seen() != "" || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatalf("touched while locked: %s", panel.seen())
	}
	release()
	if msg, err := updateCommand(context.Background(), []string{conf}, "", true, mk); err != nil || !strings.Contains(msg, "-> 0.13.0") {
		t.Fatalf("%s %v", msg, err)
	}
}

// Регрессия: замок обновления не открылся (на его месте ссылка, каталог только для чтения) - раньше
// проверка шла без замка, параллельно с установщиком или другой проверкой. Теперь это ошибка, бинарник не
// трогается. Замок сбора в той же ситуации по-прежнему пропускается с предупреждением: сбор не ломается.
func TestUpdateRefusesWithoutLock(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	conf := writeConfAt(t, t.TempDir(), "agent.conf", probeConf(u.base.String(), true), 0o600)
	mk := func(string) (*updater, error) { return u, nil }
	if err := os.MkdirAll(u.stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(u.stateDir, "update.lock")
	if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), lock); err != nil {
		t.Fatal(err)
	}
	if _, err := updateCommand(context.Background(), []string{conf}, "", true, mk); !errors.Is(err, errLockUnavailable) {
		t.Fatalf("update without its lock: %v", err)
	}
	if panel.seen() != "" || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatalf("touched without the lock: %s", panel.seen())
	}
	if _, err := acquireLockCtx(context.Background(), lock, 0); !errors.Is(err, errLockUnavailable) {
		t.Fatalf("strict lock through a symlink: %v", err)
	}
	release, err := acquireCollectLock(lock, 0)
	if err != nil {
		t.Fatalf("collect lock must not break collection: %v", err)
	}
	release()
}
