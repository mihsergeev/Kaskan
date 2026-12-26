//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Граница «взломанная панель -> сервер»: из ответа панели агент берет только
// collect, poll_seconds и known_images (образы, SBOM которых не строить). Все данные синтетические, адреса документационные.

func TestPollAnswerOnlyKnownFields(t *testing.T) {
	// лишние поля, которыми взломанная панель могла бы попробовать управлять агентом
	evil := `{"collect":true,"poll_seconds":60,"panel":"https://attacker.example.invalid",
		"token":"ksa_x","command":"id","exec":["sh","-c","id"],"paths":["/etc/shadow"],
		"url":"http://192.0.2.10/","config":{"panel":"https://attacker.example.invalid"},"update":"https://x.invalid/a"}`
	a, err := parsePollAnswer([]byte(evil))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Collect || a.PollSeconds != 60 || a.KnownImages != nil {
		t.Fatalf("answer: %+v", a)
	}
	// в структуре ответа нет ничего, кроме четырех полей: новое поле - осознанное решение
	full := pollAnswer{Collect: true, PollSeconds: 60, KnownImages: map[string]bool{imgA: true}, MaxImages: 20}
	if n := len(strings.Split(strings.TrimSpace(mustJSON(t, full)), ",")); n != 4 {
		t.Fatalf("pollAnswer has %d fields, want 4", n)
	}
}

var (
	imgA = "sha256:" + strings.Repeat("a", 64)
	imgB = "sha256:" + strings.Repeat("b", 64)
)

// known_images - только «не строить SBOM этих образов». Мусор в списке отбрасывается
// и не ломает опрос: агент все равно соберет отчет, просто со всеми SBOM.
func TestPollAnswerKnownImages(t *testing.T) {
	a, err := parsePollAnswer([]byte(`{"collect":true,"poll_seconds":300,"known_images":[
		"` + imgA + `", "` + imgA + `", "sha256:` + strings.Repeat("A", 64) + `", "sha256:abc",
		"sha512:` + strings.Repeat("c", 64) + `", "` + imgB + `x", " ` + imgB + `", "../../etc/shadow",
		1, null, {"id":"` + imgB + `"}, ["` + imgB + `"], "` + imgB + `"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Collect || len(a.KnownImages) != 2 || !a.KnownImages[imgA] || !a.KnownImages[imgB] {
		t.Fatalf("known: %+v", a)
	}
	// не массив - как будто поля нет; collect и poll_seconds остаются в силе
	for _, v := range []string{`"` + imgA + `"`, `{"` + imgA + `":true}`, `42`, `null`, `[]`, `true`} {
		a, err := parsePollAnswer([]byte(`{"collect":true,"poll_seconds":60,"known_images":` + v + `}`))
		if err != nil || !a.Collect || a.PollSeconds != 60 || len(a.KnownImages) != 0 {
			t.Errorf("known_images %s: %+v %v", v, a, err)
		}
	}
	// старый формат ответа (без поля) - все SBOM строятся, как раньше
	a, err = parsePollAnswer([]byte(`{"collect":true,"poll_seconds":300}`))
	if err != nil || !a.Collect || a.KnownImages != nil {
		t.Fatalf("old answer: %+v %v", a, err)
	}
	// больше maxKnownImages - лишние отброшены
	ids := make([]string, 0, 150)
	for i := 0; i < 150; i++ {
		ids = append(ids, fmt.Sprintf(`"sha256:%064x"`, i))
	}
	a, err = parsePollAnswer([]byte(`{"collect":true,"known_images":[` + strings.Join(ids, ",") + `]}`))
	if err != nil || len(a.KnownImages) != maxKnownImages {
		t.Fatalf("cap: %d %v", len(a.KnownImages), err)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPollAnswerStrict(t *testing.T) {
	bad := []string{
		``, `[]`, `"collect"`, `{"collect":"yes"}`, `{"poll_seconds":"60"}`, `{"poll_seconds":1e99}`,
		`{"collect":true}{"collect":true}`, `{"collect":true} trailing`,
		`{"collect":false,"pad":"` + strings.Repeat("x", maxPollAnswer) + `"}`,
	}
	for _, s := range bad {
		if a, err := parsePollAnswer([]byte(s)); err == nil {
			t.Errorf("accepted %.60q -> %+v", s, a)
		}
	}
}

func TestPollWaitBounds(t *testing.T) {
	prev := 30 * time.Second
	cases := map[int]time.Duration{
		0: prev, -5: prev, 1: 15 * time.Second, 15: 15 * time.Second, 300: 300 * time.Second,
		3600: time.Hour, 86400: time.Hour, 1 << 40: time.Hour,
	}
	for sec, want := range cases {
		if got := pollWait(prev, pollAnswer{PollSeconds: sec}); got != want {
			t.Errorf("poll_seconds %d: %v, want %v", sec, got, want)
		}
	}
}

// Панель не может увести агента на другой адрес: редиректы не выполняются,
// токен уходит только на адрес из /etc/kaskan/agent.conf.
func TestAgentDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		_, _ = io.WriteString(w, `{"collect":true}`)
	}))
	defer other.Close()
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer panel.Close()
	c, err := newPanelClient(panel.URL, "ksa_"+strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := c.poll(context.Background(), pollInfo{Hostname: "host"}); err == nil || a.Collect {
		t.Fatalf("redirect followed: %+v %v", a, err)
	}
	if err := c.upload(context.Background(), []byte("x")); err == nil {
		t.Fatal("upload succeeded through redirect")
	}
	if elsewhere.Load() != 0 {
		t.Fatal("agent contacted the redirect target")
	}
}

// Агент ходит только в два пути панели и только POST: других запросов
// (скачать, обновиться, сходить по адресу из ответа) у него нет.
func TestAgentRequestsOnlyKnownPaths(t *testing.T) {
	var seen []string
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/api/collector/agent/poll" {
			_, _ = io.WriteString(w, `{"collect":false,"poll_seconds":15,"url":"http://192.0.2.10/x"}`)
			return
		}
		_, _ = io.WriteString(w, `{"accepted":true}`)
	}))
	defer panel.Close()
	c, err := newPanelClient(panel.URL, "ksa_"+strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.poll(context.Background(), pollInfo{Hostname: "host"}); err != nil {
		t.Fatal(err)
	}
	if err := c.upload(context.Background(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "POST /api/collector/agent/poll,POST /api/collector/report" {
		t.Fatalf("requests: %v", seen)
	}
}

// Конфиг агента читается, но никогда не пишется: адрес панели меняется только
// переустановкой на самом сервере.
func TestAgentConfigReadOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.conf")
	conf := `{"panel":"https://kaskan.example.invalid","token":"ksa_` + strings.Repeat("a", 40) + `"}`
	if err := os.WriteFile(p, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(p); err == nil {
		t.Fatal("group/world-readable config accepted")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadAgentConfig(p)
	if err != nil || cfg.Panel != "https://kaskan.example.invalid" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
}

// Регрессия: конфиг с токеном проверялся по os.Stat пути (через ссылку), а читался отдельным открытием.
// Теперь ссылка, FIFO, чужой владелец и слишком большой файл отвергаются по тому же дескриптору, что читается.
func TestAgentConfigOpenedSafely(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "agent.conf")
	if err := os.WriteFile(good, []byte(`{"panel":"https://kaskan.example.invalid","token":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("config through a symlink: %v", err)
	}
	fifo := filepath.Join(dir, "fifo.conf")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := loadAgentConfig(fifo); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("fifo config: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loadAgentConfig hangs on a FIFO")
	}
	big := filepath.Join(dir, "big.conf")
	if err := os.WriteFile(big, bytes.Repeat([]byte(" "), maxAgentConfig+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized config: %v", err)
	}
	if os.Geteuid() != 0 {
		return // сменить владельца может только root
	}
	if err := os.Chown(good, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(good); err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Fatalf("config of another user: %v", err)
	}
}

func TestCollectLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kaskan-agent.lock")
	release, err := acquireCollectLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireCollectLock(p, 0); !errors.Is(err, errCollectBusy) {
		t.Fatalf("second collection allowed: %v", err)
	}
	release()
	release2, err := acquireCollectLock(p, 0)
	if err != nil {
		t.Fatalf("lock not released: %v", err)
	}
	release2()
	// по символической ссылке замок не открывается и не создает файл в чужом месте
	target := filepath.Join(t.TempDir(), "target")
	link := filepath.Join(t.TempDir(), "link.lock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	rel, err := acquireCollectLock(link, 0)
	if err != nil {
		t.Fatal(err)
	}
	rel()
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("lock followed a symlink")
	}
	// каталог без прав (запуск без root): сбор идет без замка, а не падает
	rel, err = acquireCollectLock(filepath.Join(t.TempDir(), "missing", "x.lock"), 0)
	if err != nil {
		t.Fatal(err)
	}
	rel()
}

// Разовый запуск ждет чужой сбор, а не теряет свой; сбор по SSH отказывает сразу.
func TestCollectLockWaits(t *testing.T) {
	old := collectLockPoll
	collectLockPoll = 10 * time.Millisecond
	defer func() { collectLockPoll = old }()
	p := filepath.Join(t.TempDir(), "kaskan-agent.lock")
	first, err := acquireCollectLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		first()
	}()
	second, err := acquireCollectLock(p, 5*time.Second)
	if err != nil {
		t.Fatalf("waiting collection did not get the lock: %v", err)
	}
	if _, err := acquireCollectLock(p, 50*time.Millisecond); !errors.Is(err, errCollectBusy) {
		t.Fatalf("lock taken twice: %v", err)
	}
	second()
	if collectLockWait("ssh") != 0 || collectLockWait("once") == 0 || collectLockWait("file") == 0 {
		t.Fatal("wait by mode")
	}
}

// Сбор по запросу панели берет тот же замок, что сбор по SSH и разовый запуск: два полных
// сбора разом не идут. Чужой сбор агент ждет, но остановка службы прерывает ожидание.
func TestAgentCollectTakesLock(t *testing.T) {
	oldPath, oldPoll, oldFn := collectLockPath, collectLockPoll, collectFn
	collectLockPath = filepath.Join(t.TempDir(), "kaskan-agent.lock")
	collectLockPoll = 10 * time.Millisecond
	defer func() { collectLockPath, collectLockPoll, collectFn = oldPath, oldPoll, oldFn }()
	var runs, uploads atomic.Int32
	collectFn = func(ctx context.Context, opt collectOptions) *Report {
		runs.Add(1)
		if _, err := acquireCollectLock(collectLockPath, 0); !errors.Is(err, errCollectBusy) {
			t.Errorf("agent collection runs without the lock: %v", err)
		}
		return &Report{Agent: AgentInfo{Mode: opt.Mode}}
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/collector/report" {
			uploads.Add(1)
		}
	}))
	defer panel.Close()
	c, err := newPanelClient(panel.URL, "ksa_"+strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	held, err := acquireCollectLock(collectLockPath, 0) // идет сбор по SSH или разовый
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	agentCollect(ctx, c, time.Minute, nil, 0)
	if runs.Load() != 0 || uploads.Load() != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("collected while another collection ran: runs %d, uploads %d, %v", runs.Load(), uploads.Load(), time.Since(start))
	}
	time.AfterFunc(100*time.Millisecond, held)
	agentCollect(context.Background(), c, time.Minute, nil, 0)
	if runs.Load() != 1 || uploads.Load() != 1 {
		t.Fatalf("collection after the other one: runs %d, uploads %d", runs.Load(), uploads.Load())
	}
}

// Регрессия (стенд, server-1): служба kaskan-probe получает конфиг через LoadCredential, systemd
// кладет копию с правами 0440, и узел падал по кругу на проверке «chmod 600».
func TestConfigPermInCredentialsDir(t *testing.T) {
	dir := t.TempDir()
	cred := filepath.Join(dir, "probe.conf")
	if err := os.WriteFile(cred, []byte(`{"panel":"https://panel.example.invalid","token":"x"}`), 0o440); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cred, 0o440); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if _, err := loadAgentConfig(cred); err != nil && strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("credential copy refused: %v", err)
	}
	if err := os.Chmod(cred, 0o444); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(cred); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("world-readable credential accepted: %v", err)
	}
	// вне каталога учетных данных - по-прежнему строго 0600
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	plain := filepath.Join(t.TempDir(), "agent.conf")
	if err := os.WriteFile(plain, []byte(`{}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(plain, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAgentConfig(plain); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("group-readable plain config accepted: %v", err)
	}
}

// max_images - сколько образов панель примет в отчете: только целое, не больше maxReportImages;
// мусор - как будто поля нет (образов как для старой панели), опрос не ломается.
func TestPollAnswerMaxImages(t *testing.T) {
	for v, want := range map[string]int{`40`: 40, `100`: 100, `5000`: maxReportImages, `-3`: 0, `"40"`: 0,
		`1.5`: 0, `null`: 0, `[40]`: 0} {
		a, err := parsePollAnswer([]byte(`{"collect":true,"poll_seconds":60,"max_images":` + v + `}`))
		if err != nil || !a.Collect || a.MaxImages != want {
			t.Errorf("max_images %s: %+v %v, want %d", v, a, err, want)
		}
	}
	if a, _ := parsePollAnswer([]byte(`{"collect":true}`)); a.MaxImages != 0 {
		t.Fatalf("old answer: %+v", a)
	}
	// предел в сборе: не меньше, чем принимает любая панель, и не больше maxReportImages
	for in, want := range map[int]int{0: maxImageSBOMs, 3: maxImageSBOMs, 40: 40, 1000: maxReportImages} {
		if got := imageLimit(in); got != want {
			t.Errorf("imageLimit(%d) = %d, want %d", in, got, want)
		}
	}
	// служба агента говорит панели, сколько образов примет
	if js := mustJSON(t, pollInfo{Hostname: "h", MaxImages: maxReportImages}); !strings.Contains(js, `"max_images":100`) {
		t.Fatalf("poll info: %s", js)
	}
}

// reportPanel - панель для проверки отправки: опрос отвечает collect, report - по handler
type reportPanel struct {
	mu      sync.Mutex
	collect bool
	polls   []map[string]any
	reports int
	report  func(w http.ResponseWriter)
}

func (p *reportPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/collector/agent/poll":
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		p.mu.Lock()
		p.polls = append(p.polls, m)
		collect := p.collect
		p.mu.Unlock()
		_, _ = fmt.Fprintf(w, `{"collect":%t,"poll_seconds":15}`, collect)
	case "/api/collector/report":
		_, _ = io.Copy(io.Discard, r.Body)
		p.mu.Lock()
		report := p.report
		p.mu.Unlock()
		if report != nil {
			report(w)
		}
		p.mu.Lock()
		p.reports++
		p.mu.Unlock()
	default:
		http.NotFound(w, r)
	}
}

func (p *reportPanel) count() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.polls), p.reports
}

func pendingTestSetup(t *testing.T) (string, *reportPanel, *panelClient) {
	t.Helper()
	oldLock, oldFile, oldFn := collectLockPath, pendingCollectFile, collectFn
	t.Cleanup(func() { collectLockPath, pendingCollectFile, collectFn = oldLock, oldFile, oldFn })
	dir := t.TempDir()
	collectLockPath = filepath.Join(dir, "kaskan-agent.lock")
	pendingCollectFile = filepath.Join(dir, pendingCollectName)
	collectFn = func(ctx context.Context, opt collectOptions) *Report {
		return &Report{Agent: AgentInfo{Mode: opt.Mode}}
	}
	p := &reportPanel{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	c, err := newPanelClient(srv.URL, "ksa_"+strings.Repeat("e", 40))
	if err != nil {
		t.Fatal(err)
	}
	return pendingCollectFile, p, c
}

// Регрессия (рабочая панель, 14.12.2026): служба остановилась посреди сбора по команде - отчет с недособранными данными не
// уходит, а метка команды остается, чтобы новый процесс собрал заново.
func TestAgentCollectStopKeepsCommand(t *testing.T) {
	mark, p, c := pendingTestSetup(t)
	ctx, stop := context.WithCancel(context.Background())
	collectFn = func(ctx context.Context, opt collectOptions) *Report {
		stop() // SIGTERM посреди сбора
		return &Report{}
	}
	agentCollect(ctx, c, time.Minute, nil, 40)
	if _, reports := p.count(); reports != 0 {
		t.Fatal("a report cut by the stop was sent")
	}
	pc, ok := readPendingCollect(mark)
	if !ok || pc.Tries != 1 || pc.MaxImages != 40 {
		t.Fatalf("command mark: %+v %v", pc, ok)
	}
}

// Остановка посреди отправки не обрывает POST сразу: отчет, который почти ушел, доходит, метка снимается.
func TestAgentCollectUploadSurvivesStop(t *testing.T) {
	mark, p, c := pendingTestSetup(t)
	ctx, stop := context.WithCancel(context.Background())
	p.report = func(http.ResponseWriter) {
		stop() // служба получила SIGTERM, пока панель принимает отчет
		time.Sleep(300 * time.Millisecond)
	}
	agentCollect(ctx, c, time.Minute, nil, 0)
	if _, reports := p.count(); reports != 1 {
		t.Fatal("no report")
	}
	if _, err := os.Stat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the mark stays after the report was sent")
	}
}

// Регрессия (ревью): проход Syft, зависший на FIFO, держал слот SBOM навсегда, и все следующие сборы уходили без
// SBOM до рестарта службы. Перед сбором служба выходит (systemd запустит ее снова), метка команды остается: новый
// процесс доделает сбор
func TestAgentCollectRestartsOnHungSBOM(t *testing.T) {
	mark, p, c := pendingTestSetup(t)
	oldExit := exitProcess
	t.Cleanup(func() { exitProcess = oldExit; sbomSlotSince.Store(0) })
	code := -1
	exitProcess = func(c int) { code = c }
	collected := false
	collectFn = func(context.Context, collectOptions) *Report { collected = true; return &Report{} }
	sbomSlotSince.Store(time.Now().Add(-sbomStuckAfter - time.Minute).UnixNano())
	if agentCollect(context.Background(), c, time.Minute, nil, 7) || code != 3 || collected {
		t.Fatalf("exit %d, collected %v", code, collected)
	}
	if _, reports := p.count(); reports != 0 {
		t.Fatal("a report without SBOM was sent")
	}
	if pc, ok := readPendingCollect(mark); !ok || pc.MaxImages != 7 {
		t.Fatalf("command mark: %+v %v", pc, ok)
	}
	// свежий проход (идет в этом же сборе) - не повод для рестарта
	sbomSlotSince.Store(time.Now().UnixNano())
	code = -1
	if !agentCollect(context.Background(), c, time.Minute, nil, 0) || code != -1 || !collected {
		t.Fatalf("exit %d, collected %v", code, collected)
	}
}

// Отказ панели - не остановка: метка снимается, повтор по правилам панели, а не сразу после рестарта.
func TestAgentCollectPanelRefusalDropsMark(t *testing.T) {
	mark, p, c := pendingTestSetup(t)
	p.report = func(w http.ResponseWriter) { w.WriteHeader(http.StatusRequestEntityTooLarge) }
	agentCollect(context.Background(), c, time.Minute, nil, 0)
	if _, err := os.Stat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the mark stays after the panel refused the report")
	}
}

// Регрессия (рабочая панель, 14.12.2026): новый процесс после рестарта доделывает команду прежнего, даже если панель
// (старая) ее не повторяет, и сообщает в опросе uptime - по нему новая панель повторяет команду сама.
func TestRunAgentResumesInterruptedCollect(t *testing.T) {
	mark, p, _ := pendingTestSetup(t)
	srvURL := ""
	{
		srv := httptest.NewServer(p)
		t.Cleanup(srv.Close)
		srvURL = srv.URL
	}
	data, _ := json.Marshal(pendingCollect{At: time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339), Tries: 1})
	if err := os.WriteFile(mark, data, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runAgent(ctx, agentConfig{Panel: srvURL, Token: "ksa_" + strings.Repeat("e", 40)},
			filepath.Join(t.TempDir(), "agent.conf"), time.Minute)
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, reports := p.count(); reports == 1 {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("the interrupted command was not resumed")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the mark stays after the resumed report")
	}
	p.mu.Lock()
	up, ok := p.polls[0]["uptime"].(float64)
	p.mu.Unlock()
	if !ok || up < 0 || up > 5 {
		t.Fatalf("uptime in the poll: %v", p.polls[0])
	}
}
