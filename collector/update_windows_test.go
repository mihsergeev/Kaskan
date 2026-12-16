package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Самообновление на Windows с подставной панелью и службой: манифест своей платформы, подпись вшитым ключом,
// подмена работающего exe переименованием, откат, если новая служба не вышла на связь. «Сборки» - текстовые
// файлы с версией, runVersion читает ее из файла (настоящий exe здесь не запускается).

var winTestNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func winKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func winFake(ver string) []byte { return []byte("kaskan-fake " + ver + "\n") }

func winSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type winRelease struct{ manifest, sig, gz []byte }

func makeWinRelease(key ed25519.PrivateKey, ver, released string, bin []byte) winRelease {
	m := fmt.Sprintf("kaskan-agent-manifest 1\nversion %s\nreleased %s\n", ver, released)
	if legacyToolchain {
		m += fmt.Sprintf("windows-amd64-legacy %s %d\n", winSHA(bin), len(bin))
	} else {
		m += fmt.Sprintf("windows-amd64 %s %d\n", winSHA(bin), len(bin))
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(bin)
	_ = zw.Close()
	return winRelease{[]byte(m), []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(m))) + "\n"), gz.Bytes()}
}

type winPanel struct {
	rel  winRelease
	seen []string
}

func (p *winPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.seen = append(p.seen, r.URL.Path)
	mname, sname := windowsManifest(legacyToolchain)
	switch r.URL.Path {
	case "/api/collector/" + mname:
		_, _ = w.Write(p.rel.manifest)
	case "/api/collector/" + sname:
		_, _ = w.Write(p.rel.sig)
	case "/api/collector/download/" + agentArch:
		_, _ = w.Write(p.rel.gz)
	default:
		http.NotFound(w, r)
	}
}

// winFakeService - служба: Restart «запускает» exe из каталога, healthy решает, вышла ли она на связь
type winFakeService struct {
	dir             string
	active          bool
	restarts, stops int
	wantBuild       string
	healthy         func(runningBin []byte, wantBuild string) error
	runningBin      []byte
	stopErr         error
}

func (s *winFakeService) Present() bool { return true }
func (s *winFakeService) Active() bool  { return s.active }
func (s *winFakeService) Stop() error {
	s.stops++
	s.active = false
	return s.stopErr
}
func (s *winFakeService) Restart() error {
	s.restarts++
	b, err := os.ReadFile(filepath.Join(s.dir, agentBinName))
	s.runningBin, s.active = b, err == nil
	return err
}
func (s *winFakeService) expectBuild(sha string, _ time.Time) { s.wantBuild = sha }
func (s *winFakeService) WaitHealthy(context.Context, time.Duration) error {
	if s.healthy == nil {
		return nil
	}
	return s.healthy(s.runningBin, s.wantBuild)
}

func newWinUpdater(t *testing.T, installed string, key ed25519.PrivateKey) (*updater, *winPanel, *winFakeService) {
	t.Helper()
	dir := t.TempDir()
	bin := winFake(installed)
	if err := os.WriteFile(filepath.Join(dir, agentBinName), bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// как install.ps1: version.txt с BOM не бывает, но release.json - да
	if err := os.WriteFile(filepath.Join(dir, versionFileName), []byte(installed+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ri := fmt.Sprintf(`{"version":"%s","released":"2026-12-01T10:00:00Z","build":"%s"}`, installed, winSHA(bin))
	if err := os.WriteFile(filepath.Join(dir, releaseStampName), append([]byte("\xef\xbb\xbf"), ri...), 0o644); err != nil {
		t.Fatal(err)
	}
	panel := &winPanel{}
	srv := httptest.NewServer(panel)
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	svc := &winFakeService{dir: dir, active: true}
	u := &updater{
		base: base, http: newHTTPClient(nil, base.Hostname()), keys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)},
		arch: agentArch, dir: dir, stateDir: filepath.Join(dir, "data"), svc: svc, health: time.Second,
		now: func() time.Time { return winTestNow }, logf: t.Logf,
		runVersion: func(_ context.Context, path string) (string, error) {
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			v, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "kaskan-fake ")
			if !ok {
				return "", fmt.Errorf("%s is not a build", path)
			}
			return v, nil
		},
	}
	if err := os.MkdirAll(u.stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return u, panel, svc
}

func TestWinUpdateSwapsRunningExe(t *testing.T) {
	key := winKey("release")
	u, panel, svc := newWinUpdater(t, "0.11.0", key)
	newBin := winFake("0.12.0")
	panel.rel = makeWinRelease(key, "0.12.0", "2026-12-13T10:00:00Z", newBin)
	svc.healthy = func(bin []byte, want string) error {
		if winSHA(bin) != want {
			return fmt.Errorf("running %s, want %s", winSHA(bin)[:12], want[:12])
		}
		return nil
	}
	// exe, отставленный прошлым откатом (живая проверка, Server 2022): убирается в начале проверки
	retired := filepath.Join(u.dir, "kaskan-agent.exe.646af2c490ed.old")
	if err := os.WriteFile(retired, winFake("0.11.92"), 0o644); err != nil {
		t.Fatal(err)
	}
	msg, err := u.run(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(retired); !os.IsNotExist(err) {
		t.Fatalf("retired exe left: %v", err)
	}
	if !strings.Contains(msg, "updated 0.11.0 -> 0.12.0") || svc.restarts != 1 || svc.wantBuild != winSHA(newBin) {
		t.Fatalf("msg %q restarts %d want %q", msg, svc.restarts, svc.wantBuild)
	}
	if got, _ := os.ReadFile(u.bin()); !bytes.Equal(got, newBin) {
		t.Fatalf("installed %q", got)
	}
	if got, _ := os.ReadFile(u.bin() + ".prev"); !bytes.Equal(got, winFake("0.11.0")) {
		t.Fatalf("prev %q", got)
	}
	if sha, rel := readReleaseStamp(u.stampPath()); sha != winSHA(newBin) || rel != "2026-12-13T10:00:00Z" {
		t.Fatalf("release.json %s %s", sha, rel)
	}
	if v, _ := os.ReadFile(filepath.Join(u.dir, versionFileName)); string(v) != "0.12.0\n" {
		t.Fatalf("version.txt %q", v)
	}
	st := readUpdateState(u.statePath())
	if st.Status != "ok" || st.Version != "0.12.0" || st.From != "0.11.0" || st.Released != "2026-12-13T10:00:00Z" {
		t.Fatalf("state %+v", st)
	}
	mname, _ := windowsManifest(legacyToolchain)
	if !strings.Contains(strings.Join(panel.seen, ","), "/api/collector/"+mname) {
		t.Fatalf("requests %v", panel.seen)
	}
	// следующая проверка: обновлять нечего, прежний .prev заменяется только при новом обновлении
	if msg, err := u.run(context.Background(), false); err != nil || !strings.HasPrefix(msg, "up to date") {
		t.Fatalf("%q %v", msg, err)
	}
	// еще одно обновление: старый .prev удаляется
	newer := winFake("0.13.0")
	panel.rel = makeWinRelease(key, "0.13.0", "2026-12-14T10:00:00Z", newer)
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(u.bin() + ".prev"); !bytes.Equal(got, newBin) {
		t.Fatalf("prev %q", got)
	}
}

func TestWinUpdateRollsBackWhenNotOnline(t *testing.T) {
	key := winKey("release")
	u, panel, svc := newWinUpdater(t, "0.11.0", key)
	panel.rel = makeWinRelease(key, "0.12.0", "2026-12-13T10:00:00Z", winFake("0.12.0"))
	svc.healthy = func(bin []byte, want string) error {
		if winSHA(bin) == want {
			return fmt.Errorf("the new build did not reach the panel in 2m0s")
		}
		return nil
	}
	_, err := u.run(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "rolled back to 0.11.0") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(u.bin()); !bytes.Equal(got, winFake("0.11.0")) {
		t.Fatalf("not restored: %q", got)
	}
	if svc.stops == 0 || svc.restarts != 2 || !bytes.Equal(svc.runningBin, winFake("0.11.0")) {
		t.Fatalf("stops %d restarts %d running %q", svc.stops, svc.restarts, svc.runningBin)
	}
	if sha, _ := readReleaseStamp(u.stampPath()); sha != winSHA(winFake("0.11.0")) {
		t.Fatalf("release.json not restored: %s", sha)
	}
	if v, _ := os.ReadFile(filepath.Join(u.dir, versionFileName)); string(v) != "0.11.0\n" {
		t.Fatalf("version.txt %q", v)
	}
	st := readUpdateState(u.statePath())
	if st.Status != "rolled_back" || !strings.HasPrefix(st.Rejected, "0.12.0+") || !strings.Contains(st.Error, "did not reach the panel") {
		t.Fatalf("state %+v", st)
	}
	// по расписанию эта сборка больше не ставится, руками - да
	if msg, err := u.run(context.Background(), false); err != nil || !strings.HasPrefix(msg, "skipped 0.12.0") {
		t.Fatalf("%q %v", msg, err)
	}
	svc.healthy = nil
	if msg, err := u.run(context.Background(), true); err != nil || !strings.Contains(msg, "-> 0.12.0") {
		t.Fatalf("%q %v", msg, err)
	}
	if st := readUpdateState(u.statePath()); st.Status != "ok" || st.Rejected != "" {
		t.Fatalf("state %+v", st)
	}
}

func TestWinUpdateRefusesForeignSignatureAndBadSHA(t *testing.T) {
	key := winKey("release")
	u, panel, svc := newWinUpdater(t, "0.11.0", key)
	panel.rel = makeWinRelease(winKey("evil"), "0.12.0", "2026-12-13T10:00:00Z", winFake("0.12.0"))
	if _, err := u.run(context.Background(), false); err == nil {
		t.Fatal("foreign key accepted")
	}
	rel := makeWinRelease(key, "0.12.0", "2026-12-13T10:00:00Z", winFake("0.12.0"))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(winFake("0.12.1"))
	_ = zw.Close()
	rel.gz = gz.Bytes()
	panel.rel = rel
	if _, err := u.run(context.Background(), false); err == nil || !strings.Contains(err.Error(), "SHA-256") &&
		!strings.Contains(err.Error(), "size") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(u.bin()); !bytes.Equal(got, winFake("0.11.0")) || svc.restarts != 0 {
		t.Fatalf("installed %q restarts %d", got, svc.restarts)
	}
	if _, err := os.Stat(u.bin() + ".new"); err == nil {
		t.Fatal(".new left behind")
	}
	if st := readUpdateState(u.statePath()); st.Status != "failed" {
		t.Fatalf("state %+v", st)
	}
}

func TestWinUpdateRepairsInterruptedSwap(t *testing.T) {
	key := winKey("release")
	u, panel, _ := newWinUpdater(t, "0.11.0", key)
	// оборвали между переносами: штатного exe нет, прежний - в .prev
	if err := os.Rename(u.bin(), u.bin()+".prev"); err != nil {
		t.Fatal(err)
	}
	panel.rel = makeWinRelease(key, "0.11.0", "2026-12-01T10:00:00Z", winFake("0.11.0"))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.HasPrefix(msg, "up to date") {
		t.Fatalf("%q %v", msg, err)
	}
	if got, _ := os.ReadFile(u.bin()); !bytes.Equal(got, winFake("0.11.0")) {
		t.Fatalf("not repaired: %q", got)
	}
}

func TestWinUpdateReport(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "agent.conf")
	if err := os.WriteFile(conf, []byte(`{"panel":"https://panel.example.invalid","token":"ksa_x","auto_update":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "update.json")
	_ = os.WriteFile(state, []byte(`{"status":"rolled_back","version":"0.12.0","from":"0.11.0","at":"2026-12-14T10:00:00Z",`+
		`"error":"0.12.0 did not start","checked":"2026-12-14T10:00:00Z"}`), 0o644)
	// без задачи (агент поставлен до самообновления) auto_update не сообщается
	if auto, info := readUpdateReport(conf, false, state); auto != nil || info == nil || info.Status != "rolled_back" {
		t.Fatalf("%v %+v", auto, info)
	}
	// конфиг читает loadAgentConfig с проверкой ACL: файл временного каталога ее может не пройти, тогда nil
	auto, _ := readUpdateReport(conf, true, state)
	if err := checkConfigACL(conf); err == nil && (auto == nil || *auto) {
		t.Fatalf("auto_update %v", auto)
	}
}
