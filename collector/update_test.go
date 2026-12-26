//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Самообновление: ставится только сборка, подписанная вшитым ключом, только
// новее установленной и только с SHA-256 из подписанного манифеста. Данные
// синтетические: «бинарники» - shell-скрипты, которые печатают свою версию.

const releaseFP = "SHA256:ftIqcYpc/HAER1wLcRbT6j16oP46fIyudF+kgJihOs8"

func testKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func fakeBinary(ver string) []byte { return []byte("#!/bin/sh\necho " + ver + "\n") }

type release struct {
	manifest, sig, gz []byte
}

func makeRelease(key ed25519.PrivateKey, ver, released, minVer string, bin []byte, shaOf []byte) release {
	if shaOf == nil {
		shaOf = bin
	}
	sum := sha256.Sum256(shaOf)
	m := fmt.Sprintf("kaskan-agent-manifest 1\nversion %s\nreleased %s\n", ver, released)
	if minVer != "" {
		m += "min_version " + minVer + "\n"
	}
	for _, a := range []string{"amd64", "arm64"} {
		m += fmt.Sprintf("linux-%s %s %d\n", a, hex.EncodeToString(sum[:]), len(shaOf))
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(bin)
	_ = zw.Close()
	return release{
		manifest: []byte(m),
		sig:      []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(m))) + "\n"),
		gz:       gz.Bytes(),
	}
}

// fakePanel отдает выпуск и записывает запросы. Взломанная панель кладет рядом
// свой открытый ключ всеми способами, какими агент мог бы его взять.
type fakePanel struct {
	mu       sync.Mutex
	rel      release
	evilKey  string
	requests []string
	auth     []string
	down     bool // панель недоступна: 503 на все
}

func (p *fakePanel) set(r release) {
	p.mu.Lock()
	p.rel = r
	p.mu.Unlock()
}

func (p *fakePanel) seen() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.requests, ",")
}

func (p *fakePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.requests = append(p.requests, r.Method+" "+r.URL.Path)
	if a := r.Header.Get("Authorization"); a != "" {
		p.auth = append(p.auth, a)
	}
	rel, evil, down := p.rel, p.evilKey, p.down
	p.mu.Unlock()
	if down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if evil != "" {
		w.Header().Set("X-Kaskan-Signing-Key", evil)
	}
	switch r.URL.Path {
	case "/api/collector/manifest.txt":
		_, _ = w.Write(rel.manifest)
	case "/api/collector/manifest.sig":
		_, _ = w.Write(rel.sig)
	case "/api/collector/download/amd64":
		_, _ = w.Write(rel.gz)
	case "/api/collector/signing.pub", "/api/collector/info":
		_, _ = fmt.Fprintf(w, "%s\n", evil)
	default:
		http.NotFound(w, r)
	}
}

type fakeService struct {
	present, active bool
	restarts        int
	unhealthy       error
	onWait          func() // во время наблюдения за службой
}

func (s *fakeService) Present() bool  { return s.present }
func (s *fakeService) Active() bool   { return s.active }
func (s *fakeService) Restart() error { s.restarts++; return nil }
func (s *fakeService) WaitHealthy(context.Context, time.Duration) error {
	if s.onWait != nil {
		s.onWait()
	}
	return s.unhealthy
}

var testNow = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

// testInstalledAt - время установки бинарника в newTestUpdater (его mtime): раньше дат выпуска в тестах
var testInstalledAt = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func newTestUpdater(t *testing.T, installed string, keys ...ed25519.PrivateKey) (*updater, *fakePanel, *fakeService) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kaskan-agent"), fakeBinary(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, "kaskan-agent"), testInstalledAt, testInstalledAt); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "version"), []byte(installed+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	panel := &fakePanel{}
	srv := httptest.NewServer(panel)
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var pubs []ed25519.PublicKey
	for _, k := range keys {
		pubs = append(pubs, k.Public().(ed25519.PublicKey))
	}
	svc := &fakeService{present: true, active: true}
	u := &updater{
		base: base, http: newHTTPClient(nil, base.Hostname()), keys: pubs, arch: "amd64", dir: dir,
		stateDir: filepath.Join(dir, "state"), svc: svc, now: func() time.Time { return testNow },
		runVersion: execVersion, logf: t.Logf,
	}
	return u, panel, svc
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (u *updater) state() updateState { return readUpdateState(u.statePath()) }

// ---------------------------------------------------------------- ключи и манифест

func TestEmbeddedReleaseKey(t *testing.T) {
	var fps []string
	for _, k := range trustedKeys {
		fps = append(fps, keyFingerprint(k))
	}
	if !strings.Contains(strings.Join(fps, " "), releaseFP) {
		t.Fatalf("release key %s is not built in: %v", releaseFP, fps)
	}
	if _, err := parseSigningKeys("# comment\nnot-a-key\n"); err == nil {
		t.Fatal("bad key accepted")
	}
}

// Подпись, сделанная deploy/sign-collector.py (backend/tests/test_collector_release.py
// получает ту же подпись тем же ключом), проверяется агентом.
const (
	fixtureManifest = "kaskan-agent-manifest 1\nversion 0.13.0\nreleased 2026-11-25T10:00:00Z\nmin_version 0.12.0\n" +
		"linux-amd64 f5a06632ec0312f0de7f0612ef86d91ce2be6c44f4c497771a482a58b2365da5 22\n" +
		"linux-arm64 f5a06632ec0312f0de7f0612ef86d91ce2be6c44f4c497771a482a58b2365da5 22\n"
	fixtureSig = "/9lDSzhFFBtDRrEteJOWORW7/VGATMs0iNh5FpSNX4ybUlBKN2kcatd6rvYfVg8tEL0RqTufCut3ha6cUaY1Cg=="
	fixturePub = "CS/6LRf5slGOZz9/Wr3qEl/7PpiJIzddn/6trR6Yre8="
)

func TestReleaseScriptSignatureVerifies(t *testing.T) {
	key := testKey("kaskan synthetic release test key")
	if base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)) != fixturePub {
		t.Fatal("fixture key differs")
	}
	keys := mustParseSigningKeys(fixturePub + "\n")
	if _, err := verifyManifest([]byte(fixtureManifest), []byte(fixtureSig+"\n"), keys); err != nil {
		t.Fatal(err)
	}
	m, err := parseManifest([]byte(fixtureManifest))
	if err != nil || m.Version != "0.13.0" || m.MinVersion != "0.12.0" || m.Artifacts["arm64"].Size != 22 {
		t.Fatalf("%+v %v", m, err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(fakeBinary("0.13.0"))) != m.Artifacts["amd64"].SHA256 {
		t.Fatal("fixture binary differs")
	}
	// тот же манифест с ключом релиза не сходится, измененный - тоже
	if _, err := verifyManifest([]byte(fixtureManifest), []byte(fixtureSig), trustedKeys); err == nil {
		t.Fatal("verified with the wrong key")
	}
	if _, err := verifyManifest([]byte(strings.Replace(fixtureManifest, "0.13.0", "0.13.1", 1)), []byte(fixtureSig), keys); err == nil {
		t.Fatal("changed manifest verified")
	}
}

func TestParseManifest(t *testing.T) {
	sha := strings.Repeat("a", 64)
	good := "kaskan-agent-manifest 1\nversion 0.13.0\nreleased 2026-11-25T10:00:00Z\nlinux-amd64 " + sha + " 10\n"
	if m, err := parseManifest([]byte(good)); err != nil || m.MinVersion != "" || m.Artifacts["amd64"].Size != 10 {
		t.Fatalf("%+v %v", m, err)
	}
	for _, bad := range []string{
		"", "kaskan-agent-manifest 2\nversion 1\nlinux-amd64 " + sha + " 1\n",
		"kaskan-agent-manifest 1\nlinux-amd64 " + sha + " 1\n",
		"kaskan-agent-manifest 1\nversion 1\n",
		"kaskan-agent-manifest 1\nversion 1 2\nlinux-amd64 " + sha + " 1\n",
		"kaskan-agent-manifest 1\nversion 1\nmin_version ;rm\nlinux-amd64 " + sha + " 1\n",
		"kaskan-agent-manifest 1\nversion 1\nlinux-amd64 " + sha + " 1\nurl https://x.invalid/\n",
		"kaskan-agent-manifest 1\nversion 1\nlinux-mips " + sha + " 1\n",
		good + strings.Repeat("\n", maxManifest),
	} {
		if _, err := parseManifest([]byte(bad)); err == nil {
			t.Errorf("accepted %.80q", bad)
		}
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{
		{"0.9.1", "0.10.0", true}, {"0.10.0", "0.9.1", false}, {"0.12.0", "0.12.0", false},
		{"0.12", "0.12.0", false}, {"0.12.0", "0.12.1", true}, {"v0.12.0", "0.13", true},
		{"dev", "0.1.0", true}, {"", "0.0.1", true}, {"1.0.0", "", false},
		{"0.12.0", "0.12.0-1", true}, {"99999999999999999999.0", "100000000000000000000.0", true},
		// пред-выпуск младше выпуска (раньше 1.0.0-rc1 был новее 1.0.0 из-за лишнего поля)
		{"1.0.0-rc1", "1.0.0", true}, {"1.0.0", "1.0.0-rc1", false}, {"0.12.0", "1.0.0-rc1", true},
		{"1.0.0-rc1", "0.12.0", false}, {"1.0.0-rc1", "1.0.0-rc2", true}, {"1.0.0-beta.2", "1.0.0-rc.1", true},
		{"1.0.0-alpha", "1.0.0-beta", true}, {"1.0.0-RC1", "1.0.0-rc1", false}, {"1.0.0-rc1", "1.0.0-1", true},
	} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// ---------------------------------------------------------------- обновление

func TestUpdateSuccess(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "0.12.0", fakeBinary("0.13.0"), nil))
	msg, err := u.run(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "0.12.0 -> 0.13.0") {
		t.Fatalf("message: %s", msg)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.13.0")) || readFile(t, u.bin()+".prev") != string(fakeBinary("0.12.0")) {
		t.Fatal("binary not replaced or previous one not kept")
	}
	if readFile(t, filepath.Join(u.dir, "version")) != "0.13.0\n" || svc.restarts != 1 {
		t.Fatalf("version file or restart: %d", svc.restarts)
	}
	if st := u.state(); st.Status != "ok" || st.Version != "0.13.0" || st.From != "0.12.0" || st.Floor != "0.12.0" {
		t.Fatalf("state: %+v", st)
	}
	if _, err := os.Stat(u.bin() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".new left behind")
	}
	// только публичные пути, только GET, без токена
	want := "GET /api/collector/manifest.txt,GET /api/collector/manifest.sig,GET /api/collector/download/amd64"
	if panel.seen() != want || len(panel.auth) != 0 {
		t.Fatalf("requests: %s auth: %v", panel.seen(), panel.auth)
	}
	// повтор: обновлять нечего, подпись и сборка не запрашиваются
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	if svc.restarts != 1 {
		t.Fatal("restarted again")
	}
}

// Взломанная панель подписывает свою сборку своим ключом и отдает этот ключ
// рядом (signing.pub, заголовок): агент его не берет и ничего не качает.
func TestUpdateRejectsForeignKey(t *testing.T) {
	good, evil := testKey("release"), testKey("attacker")
	u, panel, svc := newTestUpdater(t, "0.12.0", good)
	panel.evilKey = base64.StdEncoding.EncodeToString(evil.Public().(ed25519.PublicKey))
	panel.set(makeRelease(evil, "9.9.9", "2026-11-24T10:00:00Z", "", fakeBinary("9.9.9"), nil))
	_, err := u.run(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "does not match any signing key") {
		t.Fatalf("foreign key accepted: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatal("binary changed")
	}
	if strings.Contains(panel.seen(), "download") || strings.Contains(panel.seen(), "signing.pub") {
		t.Fatalf("requests: %s", panel.seen())
	}
	if st := u.state(); st.Status != "failed" || st.Version != "9.9.9" || !strings.Contains(st.Error, "signing key") {
		t.Fatalf("state: %+v", st)
	}
	// и вшитый ключ релиза эту подпись тоже не принимает
	u.keys = trustedKeys
	if _, err := u.run(context.Background(), true); err == nil {
		t.Fatal("accepted with the release keys")
	}
}

func TestUpdateRejectsDowngrade(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	for _, older := range []string{"0.11.9", "0.12.0", "0.9.99"} {
		panel.set(makeRelease(key, older, "2026-11-24T10:00:00Z", "", fakeBinary(older), nil))
		msg, err := u.run(context.Background(), true)
		if err != nil || !strings.Contains(msg, "up to date") {
			t.Fatalf("%s: %s %v", older, msg, err)
		}
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 || strings.Contains(panel.seen(), "download") {
		t.Fatal("older build installed")
	}

	// подписанный 0.15.0 с min_version 0.15.0 не встал (битая сборка), но порог запомнен:
	// позже панель отдает 0.13.0 (новее установленной, но ниже порога) - отказ
	broken := makeRelease(key, "0.15.0", "2026-11-24T10:00:00Z", "0.15.0", fakeBinary("0.15.0"), []byte("other"))
	panel.set(broken)
	if _, err := u.run(context.Background(), true); err == nil {
		t.Fatal("broken build accepted")
	}
	if st := u.state(); st.Floor != "0.15.0" {
		t.Fatalf("floor not kept: %+v", st)
	}
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "0.12.0", fakeBinary("0.13.0"), nil))
	_, err := u.run(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "refusing a rollback") {
		t.Fatalf("build below the floor: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatal("binary changed")
	}
}

func TestUpdateRejectsBadSHA(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	// манифест подписан честно, а бинарник панель подменила
	rel := makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil)
	evil := makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", []byte("#!/bin/sh\necho 0.13.0 # x\n"), nil)
	rel.gz = evil.gz
	panel.set(rel)
	_, err := u.run(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "does not match the signed manifest") {
		t.Fatalf("bad binary accepted: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatal("binary changed")
	}
	if _, err := os.Stat(u.bin() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".new left behind")
	}
	// сборка распаковывается потоком во временный файл: при отказе от него ничего не остается
	assertNoTempFiles(t, u.dir)
	// той же длины, но другие байты: размер сошелся, SHA-256 - нет
	same := makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", []byte("#!/bin/sh\necho 0.13.9\n"), nil)
	rel.gz = same.gz
	panel.set(rel)
	if _, err := u.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "SHA-256 does not match") {
		t.Fatalf("same-size foreign binary: %v", err)
	}
	// не gzip
	rel.gz = []byte("not a gzip stream")
	panel.set(rel)
	if _, err := u.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "not gzip") {
		t.Fatalf("not gzip: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatal("binary changed")
	}
	if _, err := os.Stat(u.bin() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".new left behind")
	}
	assertNoTempFiles(t, u.dir)
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, "*.tmp-*"))
	if err != nil || len(left) > 0 {
		t.Fatalf("temporary files left behind: %v %v", left, err)
	}
}

func TestUpdateRejectsBrokenBuildAndStaleRelease(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	// подписана, SHA-256 сходится, но сборка называет другую версию: не ставим
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.0.1"), nil))
	if _, err := u.run(context.Background(), true); err == nil || !strings.Contains(err.Error(), "does not start") {
		t.Fatalf("broken build: %v", err)
	}
	// давний выпуск и выпуск из будущего
	for _, released := range []string{"2026-01-01T00:00:00Z", "2026-12-25T00:00:00Z", "yesterday"} {
		panel.set(makeRelease(key, "0.13.0", released, "", fakeBinary("0.13.0"), nil))
		if _, err := u.run(context.Background(), true); err == nil {
			t.Fatalf("release %s accepted", released)
		}
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || svc.restarts != 0 {
		t.Fatal("binary changed")
	}
}

// Новая версия не поднялась: прежний бинарник возвращается, служба на нем, по
// таймеру эта версия больше не ставится, руками - можно.
func TestUpdateRollsBackOnFailedStart(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	svc.unhealthy = errors.New("service is activating (auto-restart)")
	_, err := u.run(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "rolled back to 0.12.0") {
		t.Fatalf("no rollback: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || readFile(t, filepath.Join(u.dir, "version")) != "0.12.0\n" {
		t.Fatal("previous binary not restored")
	}
	if svc.restarts != 2 {
		t.Fatalf("restarts: %d", svc.restarts)
	}
	st := u.state()
	if st.Status != "rolled_back" || st.Version != "0.13.0" || st.From != "0.12.0" || !strings.HasPrefix(st.Rejected, "0.13.0+") ||
		!strings.Contains(st.Error, "auto-restart") {
		t.Fatalf("state: %+v", st)
	}
	// таймер: та же версия не ставится снова и даже не качается
	before := strings.Count(panel.seen(), "download")
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "skipped 0.13.0") {
		t.Fatalf("%s %v", msg, err)
	}
	if strings.Count(panel.seen(), "download") != before || u.state().Status != "rolled_back" {
		t.Fatal("rolled back version retried by the timer")
	}
	// руками - повтор; теперь служба поднялась
	svc.unhealthy = nil
	if _, err := u.run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if st := u.state(); st.Status != "ok" || st.Rejected != "" || readFile(t, u.bin()) != string(fakeBinary("0.13.0")) {
		t.Fatalf("state: %+v", st)
	}
}

// Регрессия (ревью): новая сборка работает, но не опросила панель, потому что панель сама была недоступна
// (перезапуск, сеть) - откат без отбраковки, следующая проверка по таймеру ставит сборку снова. Панель отвечает, а
// сборка до нее не дошла - отбраковка, как раньше
func TestUpdateNotPolledRejectsOnlyWhenPanelAnswers(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	svc.unhealthy = fmt.Errorf("%w in 2m0s", errNotPolled)
	svc.onWait = func() { panel.mu.Lock(); panel.down = true; panel.mu.Unlock() }
	if _, err := u.run(context.Background(), false); err == nil || !strings.Contains(err.Error(), "tried again") {
		t.Fatalf("got %v", err)
	}
	if st := u.state(); st.Status != "rolled_back" || st.Rejected != "" || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatalf("state: %+v", st)
	}
	// панель вернулась, сборка вышла на связь: таймер ставит ее
	panel.mu.Lock()
	panel.down = false
	panel.mu.Unlock()
	svc.onWait, svc.unhealthy = nil, nil
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "-> 0.13.0") {
		t.Fatalf("%q %v", msg, err)
	}
	// панель отвечает, а новая сборка ее не опросила: сборка отбракована
	u2, panel2, svc2 := newTestUpdater(t, "0.12.0", key)
	panel2.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	svc2.unhealthy = fmt.Errorf("%w in 2m0s", errNotPolled)
	if _, err := u2.run(context.Background(), false); err == nil {
		t.Fatal("no rollback")
	}
	if st := u2.state(); st.Status != "rolled_back" || !strings.HasPrefix(st.Rejected, "0.13.0+") {
		t.Fatalf("state: %+v", st)
	}
}

// Проверку оборвали посреди установки (перезагрузка): следующий запуск решает сам.
func TestUpdateRecoversInterruptedUpdate(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.13.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	pending := updateState{Status: "pending", Version: "0.13.0", From: "0.12.0", At: "2026-11-25T11:00:00Z"}
	if err := os.WriteFile(u.bin()+".prev", fakeBinary("0.12.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := u.save(pending); err != nil {
		t.Fatal(err)
	}
	// новая версия на месте, но не поднялась: откат
	svc.unhealthy = errors.New("service restarted")
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if st := u.state(); st.Status != "rolled_back" || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatalf("state: %+v", st)
	}
	// новая версия на месте и работает: принята
	u2, panel2, _ := newTestUpdater(t, "0.13.0", key)
	panel2.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.13.0"), nil))
	if err := u2.save(pending); err != nil {
		t.Fatal(err)
	}
	if _, err := u2.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if st := u2.state(); st.Status != "ok" || st.Version != "0.13.0" {
		t.Fatalf("state: %+v", st)
	}
}

// ---------------------------------------------------------------- владелец сервера

func writeConf(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.conf")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUpdateDisabledByOwner(t *testing.T) {
	tok := "ksa_" + strings.Repeat("a", 40)
	off := writeConf(t, `{"panel":"https://kaskan.example.invalid","token":"`+tok+`","auto_update":false}`)
	never := func(string) (*updater, error) {
		t.Fatal("the panel must not be contacted when self-update is off")
		return nil, nil
	}
	msg, err := updateCommand(context.Background(), []string{off}, "", true, never)
	if err != nil || !strings.Contains(msg, "self-update is off") {
		t.Fatalf("%s %v", msg, err)
	}
	// руками владелец обновить может
	called := ""
	mk := func(panel string) (*updater, error) {
		called = panel
		return nil, errors.New("stop")
	}
	if _, err := updateCommand(context.Background(), []string{off}, "", false, mk); err == nil || called != "https://kaskan.example.invalid" {
		t.Fatalf("manual update: %q %v", called, err)
	}
}

func TestAutoUpdateCommandKeepsConfig(t *testing.T) {
	tok := "ksa_" + strings.Repeat("b", 40)
	p := writeConf(t, `{"panel":"https://kaskan.example.invalid","token":"`+tok+`"}`)
	cfg, _ := loadAgentConfig(p)
	if !cfg.autoUpdate() {
		t.Fatal("self-update must be on by default")
	}
	if err := setAutoUpdate(p, false); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	cfg, err := loadAgentConfig(p)
	if err != nil || cfg.autoUpdate() || cfg.Token != tok || cfg.Panel != "https://kaskan.example.invalid" || st.Mode().Perm() != 0o600 {
		t.Fatalf("%+v %v %v", cfg, err, st.Mode())
	}
	if err := setAutoUpdate(p, true); err != nil {
		t.Fatal(err)
	}
	if cfg, _ := loadAgentConfig(p); !cfg.autoUpdate() {
		t.Fatal("not on again")
	}
}

// Агент пересказывает панели настройку и итог последней попытки; поля
// проверяются, чтобы мусор из файла не ушел в панель.
func TestPollReportsUpdateState(t *testing.T) {
	dir := t.TempDir()
	oldState, oldTimer := updateStateDir, updateTimer
	t.Cleanup(func() { updateStateDir, updateTimer = oldState, oldTimer })
	updateStateDir, updateTimer = dir, filepath.Join(dir, "kaskan-agent-update.timer")
	tok := "ksa_" + strings.Repeat("c", 40)
	conf := writeConf(t, `{"panel":"https://kaskan.example.invalid","token":"`+tok+`","auto_update":false}`)

	// без таймера (старая установка) про самообновление не говорим
	if auto, info := updateReport(conf); auto != nil || info != nil {
		t.Fatalf("%v %+v", auto, info)
	}
	if err := os.WriteFile(updateTimer, []byte("[Timer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := updateState{Status: "rolled_back", Version: "0.13.0", From: "0.12.0; rm -rf /", At: "2026-11-25T11:00:00Z",
		Error: strings.Repeat("x", 1000), Floor: "0.13.0"}
	data, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, "update.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	auto, info := updateReport(conf)
	if auto == nil || *auto || info == nil || info.Status != "rolled_back" || info.Version != "0.13.0" ||
		info.From != "" || len(info.Error) != maxUpdateError || info.At != st.At {
		t.Fatalf("%v %+v", auto, info)
	}
	body := mustJSON(t, pollInfo{Hostname: "web-1", AutoUpdate: auto, Update: info})
	if !strings.Contains(body, `"auto_update":false`) || !strings.Contains(body, `"status":"rolled_back"`) {
		t.Fatal(body)
	}
	if err := os.WriteFile(filepath.Join(dir, "update.json"), []byte(`{"status":"<b>x</b>"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, info := updateReport(conf); info != nil {
		t.Fatalf("unknown status passed: %+v", info)
	}
}

// Номер версии меняется только при релизе, а исправления агента выходят пересборками той
// же версии (OOM на узле k0s): такая сборка ставится по хэшу из подписанного манифеста.
func TestUpdateInstallsSameVersionRebuild(t *testing.T) {
	key := testKey("release")
	rebuilt := []byte("#!/bin/sh\necho 0.12.0\n# rebuild with a fix\n")
	sum := sha256.Sum256(rebuilt)
	build := hex.EncodeToString(sum[:])[:12]

	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	// та же сборка, что установлена: обновлять нечего, ничего не качается
	panel.set(makeRelease(key, "0.12.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.12.0"), nil))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	if strings.Contains(panel.seen(), "download") {
		t.Fatal("downloaded the installed build")
	}

	// пересборка, подписанная чужим ключом (взломанная панель): не ставится
	panel.set(makeRelease(testKey("attacker"), "0.12.0", "2026-11-24T11:00:00Z", "", rebuilt, nil))
	if _, err := u.run(context.Background(), false); err == nil {
		t.Fatal("foreign rebuild accepted")
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatal("foreign rebuild installed")
	}

	// пересборка с ключом выпуска, выпущенная позже установленной: ставится, прежняя сборка - в .prev
	panel.set(makeRelease(key, "0.12.0", "2026-11-24T11:00:00Z", "", rebuilt, nil))
	msg, err := u.run(context.Background(), false)
	if err != nil || !strings.Contains(msg, "build "+build) || !strings.Contains(msg, "same version") {
		t.Fatalf("%s %v", msg, err)
	}
	if readFile(t, u.bin()) != string(rebuilt) || readFile(t, u.bin()+".prev") != string(fakeBinary("0.12.0")) {
		t.Fatal("rebuild not installed or previous build not kept")
	}
	if st := u.state(); st.Status != "ok" || st.Version != "0.12.0" || st.Build != build || svc.restarts != 1 {
		t.Fatalf("state: %+v restarts %d", st, svc.restarts)
	}
	// повтор: сборка совпадает с установленной
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	// анти-откат внутри версии: панель отдает прежнюю подписанную сборку 0.12.0 (выпущена раньше) - не ставится
	older := []byte("#!/bin/sh\necho 0.12.0\n# older build with the bug\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-20T10:00:00Z", "", older, nil))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	if readFile(t, u.bin()) != string(rebuilt) || svc.restarts != 1 {
		t.Fatal("stepped back to an older build of the same version")
	}
	// а пересборка, выпущенная позже, ставится
	newer := []byte("#!/bin/sh\necho 0.12.0\n# next fix\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-25T09:00:00Z", "", newer, nil))
	if _, err := u.run(context.Background(), false); err != nil || readFile(t, u.bin()) != string(newer) {
		t.Fatalf("newer rebuild not installed: %v", err)
	}
	if st := u.state(); st.Released != "2026-11-25T09:00:00Z" {
		t.Fatalf("state: %+v", st)
	}
}

func TestUpdateRebuildRollbackIsRejectedByBuild(t *testing.T) {
	key := testKey("release")
	broken := []byte("#!/bin/sh\necho 0.12.0\n# broken rebuild\n")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	stampInstalled(t, u, "2026-11-23T00:00:00Z")
	panel.set(makeRelease(key, "0.12.0", "2026-11-24T10:00:00Z", "", broken, nil))
	svc.unhealthy = errors.New("service is activating (auto-restart)")
	if _, err := u.run(context.Background(), false); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("no rollback: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatal("previous build not restored")
	}
	// таймер эту сборку больше не ставит
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "skipped") {
		t.Fatalf("%s %v", msg, err)
	}
	// а следующую пересборку той же версии - ставит
	svc.unhealthy = nil
	fixed := []byte("#!/bin/sh\necho 0.12.0\n# fixed rebuild\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-24T10:00:00Z", "", fixed, nil))
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	// отметка о сломанной сборке остается: ее таймер по-прежнему не ставит
	if st := u.state(); readFile(t, u.bin()) != string(fixed) || st.Status != "ok" || !strings.HasPrefix(st.Rejected, "0.12.0+") {
		t.Fatalf("fixed rebuild not installed: %+v", st)
	}
}

// Агент сообщает свою сборку: SHA-256 работающего бинарника и дату выпуска, если
// update.json говорит именно про эту сборку. Чужая сборка в update.json (откат,
// обновление на середине) дату не дает.
func TestSelfBuild(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "kaskan-agent")
	if err := os.WriteFile(bin, fakeBinary("0.12.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fakeBinary("0.12.0"))
	want := hex.EncodeToString(sum[:])
	state := filepath.Join(dir, "update.json")
	write := func(st updateState) {
		t.Helper()
		data, _ := json.Marshal(st)
		if err := os.WriteFile(state, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// установщик update.json не пишет: хэш есть, даты нет
	if sha, rel := selfBuild(bin, state); sha != want || rel != "" {
		t.Fatalf("%q %q", sha, rel)
	}
	write(updateState{Status: "ok", Version: "0.12.0", Build: want[:12], Released: "2026-11-24T10:00:00Z"})
	if sha, rel := selfBuild(bin, state); sha != want || rel != "2026-11-24T10:00:00Z" {
		t.Fatalf("%q %q", sha, rel)
	}
	// откатилась другая сборка: дата в файле не про эту
	write(updateState{Status: "rolled_back", Build: "0123456789ab", Released: "2026-11-24T10:00:00Z"})
	if _, rel := selfBuild(bin, state); rel != "" {
		t.Fatalf("date of another build: %q", rel)
	}
	// обновление на середине и мусор вместо даты
	write(updateState{Status: "pending", Build: want[:12], Released: "2026-11-24T10:00:00Z"})
	if _, rel := selfBuild(bin, state); rel != "" {
		t.Fatalf("pending: %q", rel)
	}
	write(updateState{Status: "ok", Build: want[:12], Released: "<script>"})
	if _, rel := selfBuild(bin, state); rel != "" {
		t.Fatalf("junk date: %q", rel)
	}
	// бинарник не прочитать - пусто
	if sha, rel := selfBuild(filepath.Join(dir, "missing"), state); sha != "" || rel != "" {
		t.Fatalf("%q %q", sha, rel)
	}
	if sha, _ := selfBuild(runningBinary(), ""); len(sha) != 64 {
		t.Fatalf("running binary: %q", sha)
	}
}

// Панель получает сборку, дату, архитектуру и время последней проверки таймера.
// Без сборки поля не отправляются вовсе: формат опроса как у прежних агентов.
func TestPollSendsBuild(t *testing.T) {
	var bodies []map[string]any
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		bodies = append(bodies, m)
		_, _ = w.Write([]byte(`{"collect":false}`))
	}))
	defer panel.Close()
	c, err := newPanelClient(panel.URL, "ksa_"+strings.Repeat("d", 40))
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("ab", 32)
	info := pollInfo{Hostname: "web-1", Build: sha, Released: "2026-11-27T08:00:00Z", Arch: "amd64",
		Update: &agentUpdateInfo{Checked: "2026-11-27T09:00:00Z"}}
	if _, err := c.poll(context.Background(), info); err != nil {
		t.Fatal(err)
	}
	if _, err := c.poll(context.Background(), pollInfo{Hostname: "web-1"}); err != nil {
		t.Fatal(err)
	}
	got := bodies[0]
	if got["build"] != sha || got["released"] != "2026-11-27T08:00:00Z" || got["arch"] != "amd64" ||
		got["version"] != version || got["update"].(map[string]any)["checked"] != "2026-11-27T09:00:00Z" {
		t.Fatalf("%v", got)
	}
	for _, k := range []string{"build", "released", "arch", "update", "auto_update"} {
		if _, ok := bodies[1][k]; ok {
			t.Fatalf("old format carries %q: %v", k, bodies[1])
		}
	}
}

// Время последней проверки таймера уходит в панель, даже если обновлений еще не было.
func TestUpdateReportChecked(t *testing.T) {
	dir := t.TempDir()
	oldState, oldTimer := updateStateDir, updateTimer
	t.Cleanup(func() { updateStateDir, updateTimer = oldState, oldTimer })
	updateStateDir, updateTimer = dir, filepath.Join(dir, "kaskan-agent-update.timer")
	conf := writeConf(t, `{"panel":"https://kaskan.example.invalid","token":"ksa_`+strings.Repeat("e", 40)+`"}`)
	if err := os.WriteFile(updateTimer, []byte("[Timer]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "update.json"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"checked":"2026-11-27T09:00:00Z"}`)
	auto, info := updateReport(conf)
	if auto == nil || !*auto || info == nil || info.Status != "" || info.Checked != "2026-11-27T09:00:00Z" {
		t.Fatalf("%v %+v", auto, info)
	}
	write(`{"status":"ok","version":"0.12.0","checked":"yesterday"}`)
	if _, info := updateReport(conf); info == nil || info.Checked != "" || info.Status != "ok" {
		t.Fatalf("%+v", info)
	}
	write(`{"checked":"junk"}`)
	if _, info := updateReport(conf); info != nil {
		t.Fatalf("%+v", info)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Дата выпуска установленной сборки, которую установщик записал в файл released: пересборка
// той же версии, выпущенная раньше, не ставится. До файла released update.json был пуст, и
// после установки агент брал любую подписанную пересборку - откат на сборку без исправлений.
func TestRebuildRollbackRefusedByInstallerStamp(t *testing.T) {
	key := testKey("release")
	u, panel, _ := newTestUpdater(t, "0.12.0", key)
	installedSHA := sha256Hex(fakeBinary("0.12.0"))
	stamp := "sha256 " + installedSHA + "\nreleased 2026-11-24T10:00:00Z\n"
	if err := os.WriteFile(u.stampPath(), []byte(stamp), 0o644); err != nil {
		t.Fatal(err)
	}
	older := []byte("#!/bin/sh\necho 0.12.0\n# older build with the bug\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-20T10:00:00Z", "", older, nil))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || strings.Contains(panel.seen(), "download") {
		t.Fatal("stepped back to an older rebuild after a fresh install")
	}
	// файл про другую сборку не в счет: дата установленной неизвестна, пересборка не ставится
	if err := os.WriteFile(u.stampPath(), []byte("sha256 "+strings.Repeat("a", 64)+"\nreleased 2026-11-30T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatalf("rebuild installed by the stamp of another build: %s %v", msg, err)
	}
	// дату своей сборки агент узнает из подписанного манифеста, и тогда пересборка, выпущенная позже, ставится
	panel.set(makeRelease(key, "0.12.0", "2026-11-19T10:00:00Z", "", fakeBinary("0.12.0"), nil))
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	panel.set(makeRelease(key, "0.12.0", "2026-11-20T10:00:00Z", "", older, nil))
	if _, err := u.run(context.Background(), false); err != nil || readFile(t, u.bin()) != string(older) {
		t.Fatalf("rebuild after the learned date not installed: %v", err)
	}
	if got := readFile(t, u.stampPath()); got != "sha256 "+sha256Hex(older)+"\nreleased 2026-11-20T10:00:00Z\n" {
		t.Fatalf("stamp after update: %q", got)
	}
	// откат на прежнюю сборку возвращает и ее файл released
	if got := readFile(t, u.stampPath()+".prev"); !strings.Contains(got, installedSHA) {
		t.Fatalf("released.prev: %q", got)
	}
}

// stampInstalled - файл released для установленной сборки newTestUpdater
func stampInstalled(t *testing.T, u *updater, released string) {
	t.Helper()
	stamp := "sha256 " + sha256Hex(fakeBinary("0.12.0")) + "\nreleased " + released + "\n"
	if err := os.WriteFile(u.stampPath(), []byte(stamp), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Агент без файла released и без даты в update.json (поставлен старым установщиком): дата
// установленной сборки неизвестна, и пересборку той же версии он не ставит, даже выпущенную
// после установки бинарника (mtime подделывается копированием и восстановлением из бэкапа).
// Дату он узнает из подписанного манифеста своей сборки, после этого пересборки идут как обычно.
func TestRebuildWithoutReleaseDateIsNotInstalled(t *testing.T) {
	key := testKey("release")
	u, panel, _ := newTestUpdater(t, "0.12.0", key)
	for _, rel := range []string{"2026-11-20T10:00:00Z", "2026-11-23T10:00:00Z"} {
		other := []byte("#!/bin/sh\necho 0.12.0\n# rebuild " + rel + "\n")
		panel.set(makeRelease(key, "0.12.0", rel, "", other, nil))
		if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
			t.Fatalf("%s: %s %v", rel, msg, err)
		}
		if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
			t.Fatalf("rebuild %s installed without the release date of the installed build", rel)
		}
	}
	panel.set(makeRelease(key, "0.12.0", "2026-11-22T10:00:00Z", "", fakeBinary("0.12.0"), nil))
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	newer := []byte("#!/bin/sh\necho 0.12.0\n# released later\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-23T10:00:00Z", "", newer, nil))
	if _, err := u.run(context.Background(), false); err != nil || readFile(t, u.bin()) != string(newer) {
		t.Fatalf("rebuild after the learned date not installed: %v", err)
	}
}

// Панель раздает установленную сборку, а ее дата здесь не записана: агент проверяет подпись
// и запоминает дату в файле released. Подпись чужим ключом - не запоминает.
func TestInstalledBuildReleaseDateLearned(t *testing.T) {
	key := testKey("release")
	u, panel, _ := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(testKey("attacker"), "0.12.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.12.0"), nil))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
	if _, err := os.Stat(u.stampPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("date from a foreign signature saved: %v", err)
	}
	panel.set(makeRelease(key, "0.12.0", "2026-11-24T10:00:00Z", "", fakeBinary("0.12.0"), nil))
	if _, err := u.run(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if sha, rel := readReleaseStamp(u.stampPath()); sha != sha256Hex(fakeBinary("0.12.0")) || rel != "2026-11-24T10:00:00Z" {
		t.Fatalf("stamp: %s %s", sha, rel)
	}
	// теперь старая пересборка не проходит, хотя выпущена после установки бинарника
	older := []byte("#!/bin/sh\necho 0.12.0\n# older build\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-20T10:00:00Z", "", older, nil))
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "up to date") {
		t.Fatalf("%s %v", msg, err)
	}
}

// Откат сломанной пересборки возвращает файл released прежней сборки
func TestRebuildRollbackRestoresStamp(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	stamp := "sha256 " + sha256Hex(fakeBinary("0.12.0")) + "\nreleased 2026-11-24T10:00:00Z\n"
	if err := os.WriteFile(u.stampPath(), []byte(stamp), 0o644); err != nil {
		t.Fatal(err)
	}
	broken := []byte("#!/bin/sh\necho 0.12.0\n# broken\n")
	panel.set(makeRelease(key, "0.12.0", "2026-11-25T10:00:00Z", "", broken, nil))
	svc.unhealthy = errors.New("service is activating (auto-restart)")
	if _, err := u.run(context.Background(), false); err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("no rollback: %v", err)
	}
	if readFile(t, u.bin()) != string(fakeBinary("0.12.0")) || readFile(t, u.stampPath()) != stamp {
		t.Fatalf("stamp after rollback: %q", readFile(t, u.stampPath()))
	}
	fi, err := os.Stat(u.bin())
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(testInstalledAt) {
		t.Fatalf("install time of the restored build lost: %v", fi.ModTime())
	}
}

// Регрессия (рабочая панель, 14.12.2026): таймер обновления перезапустил службу посреди отправки отчета по
// «Проверить сейчас», и панель ждала отчет. Пока агент занят (держит замок сбора), служба не
// перезапускается: апдейтер ждет, не дождавшись - переносит обновление, ничего не меняя. Дождался -
// держит замок до конца проверки новой сборки, чтобы агент не начал сбор, который рестарт оборвет.
func TestUpdateWaitsForAgentReport(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "0.12.0", fakeBinary("0.13.0"), nil))
	u.idle = func(context.Context) (func(), error) { return nil, errCollectBusy }
	msg, err := u.run(context.Background(), false)
	if err != nil || !strings.Contains(msg, "postponed 0.13.0") {
		t.Fatalf("%q %v", msg, err)
	}
	if svc.restarts != 0 || readFile(t, u.bin()) != string(fakeBinary("0.12.0")) {
		t.Fatalf("busy agent restarted or binary replaced: restarts %d", svc.restarts)
	}
	if _, err := os.Stat(u.bin() + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(".new left behind")
	}
	if st := u.state(); st.Status == "pending" || st.Status == "failed" || st.Checked == "" {
		t.Fatalf("postponed update recorded as an attempt: %+v", st)
	}
	releasedAfter := -1
	u.idle = func(context.Context) (func(), error) {
		if svc.restarts != 0 {
			t.Error("waited for the agent after the restart")
		}
		return func() { releasedAfter = svc.restarts }, nil
	}
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "0.12.0 -> 0.13.0") {
		t.Fatalf("%q %v", msg, err)
	}
	if svc.restarts != 1 || releasedAfter != 1 {
		t.Fatalf("lock not held over the restart: restarts %d, released after %d", svc.restarts, releasedAfter)
	}
}

// Остановленную службу апдейтер не ждет: перезапускать нечего (агент выключен владельцем).
func TestUpdateStoppedServiceDoesNotWait(t *testing.T) {
	key := testKey("release")
	u, panel, svc := newTestUpdater(t, "0.12.0", key)
	svc.active = false
	panel.set(makeRelease(key, "0.13.0", "2026-11-24T10:00:00Z", "0.12.0", fakeBinary("0.13.0"), nil))
	u.idle = func(context.Context) (func(), error) {
		t.Error("waited for a stopped agent")
		return nil, errCollectBusy
	}
	if msg, err := u.run(context.Background(), false); err != nil || !strings.Contains(msg, "0.12.0 -> 0.13.0") {
		t.Fatalf("%q %v", msg, err)
	}
}

// waitAgentIdle берет тот же замок, что агент держит от команды до отправленного отчета: занятый ждет
// не дольше busyWait, освободившийся берет сразу.
func TestWaitAgentIdle(t *testing.T) {
	oldPath, oldPoll, oldWait := collectLockPath, collectLockPoll, busyWait
	collectLockPath = filepath.Join(t.TempDir(), "kaskan-agent.lock")
	collectLockPoll, busyWait = 10*time.Millisecond, 200*time.Millisecond
	defer func() { collectLockPath, collectLockPoll, busyWait = oldPath, oldPoll, oldWait }()
	agent, err := acquireCollectLock(collectLockPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := waitAgentIdle(context.Background()); !errors.Is(err, errCollectBusy) {
		t.Fatalf("busy agent: %v", err)
	}
	time.AfterFunc(50*time.Millisecond, agent)
	release, err := waitAgentIdle(context.Background())
	if err != nil {
		t.Fatalf("agent finished: %v", err)
	}
	if _, err := acquireCollectLock(collectLockPath, 0); !errors.Is(err, errCollectBusy) {
		t.Fatal("the updater does not hold the lock: the agent could start a collection")
	}
	release()
}
