//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Помощник в кластере: тот же снимок, что у сканера (общий набор данных
// testdata/k8s-parity.json), только GET, никаких значений env, пределы размера,
// цикл регистрации и опроса. Данные синтетические, адреса документационные.

type parityFixture struct {
	Version   json.RawMessage              `json:"version"`
	Forbidden []string                     `json:"forbidden"`
	Pages     map[string][]json.RawMessage `json:"pages"`
	Expected  json.RawMessage              `json:"expected"`
}

func loadParity(t *testing.T) parityFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/k8s-parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var f parityFixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

const saToken = "synthetic.sa.token"

type fakeAPI struct {
	srv     *httptest.Server
	mu      sync.Mutex
	seen    []string
	methods map[string]bool
	authBad atomic.Int32
}

// newFakeAPI - API Kubernetes на TLS со своим сертификатом. Каталог учетки службы
// (token, ca.crt) и KUBERNETES_SERVICE_HOST/PORT указывают на него.
func newFakeAPI(t *testing.T, f parityFixture, extra http.HandlerFunc) *fakeAPI {
	t.Helper()
	api := &fakeAPI{methods: map[string]bool{}}
	paths := map[string]string{}
	for _, l := range clusterLists {
		paths[l.Path] = l.Kind
	}
	api.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.Lock()
		api.seen = append(api.seen, r.URL.Path)
		api.methods[r.Method] = true
		api.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+saToken {
			api.authBad.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if extra != nil && r.URL.Path != "/version" {
			extra(w, r)
			if w.Header().Get("X-Handled") != "" {
				return
			}
		}
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write(f.Version)
			return
		case "/api/v1/namespaces/kube-system":
			_, _ = io.WriteString(w, `{"metadata":{"name":"kube-system","uid":"22222222-2222-4222-8222-222222222222"}}`)
			return
		}
		kind, ok := paths[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		for _, fk := range f.Forbidden {
			if fk == kind {
				http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
				return
			}
		}
		if r.URL.Query().Get("limit") != "500" {
			http.Error(w, "no limit", http.StatusBadRequest)
			return
		}
		idx := 0
		if c := r.URL.Query().Get("continue"); c != "" {
			idx = int(c[1] - '0')
		}
		pages := f.Pages[kind]
		if idx >= len(pages) {
			_, _ = io.WriteString(w, `{"items":[],"metadata":{}}`)
			return
		}
		_, _ = w.Write(pages[idx])
	}))
	t.Cleanup(api.srv.Close)
	dir := t.TempDir()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.srv.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(saToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := saDir
	saDir = dir
	t.Cleanup(func() { saDir = old })
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(api.srv.URL, "https://"))
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	return api
}

func normalizeJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClusterSnapshotMatchesScanner(t *testing.T) {
	f := loadParity(t)
	api := newFakeAPI(t, f, nil)
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collectCluster(context.Background(), kc)
	if err != nil {
		t.Fatal(err)
	}
	got := normalizeJSON(t, doc)
	var want any
	if err := json.Unmarshal(f.Expected, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		gm, wm := got.(map[string]any), want.(map[string]any)
		for k := range wm {
			if !reflect.DeepEqual(gm[k], wm[k]) {
				g, _ := json.Marshal(gm[k])
				w, _ := json.Marshal(wm[k])
				t.Errorf("%s differs:\n got  %s\n want %s", k, clip(string(g), 3000), clip(string(w), 3000))
			}
		}
		if len(gm) != len(wm) {
			t.Errorf("keys: got %d, want %d", len(gm), len(wm))
		}
	}
	// только GET и только известные пути
	if len(api.methods) != 1 || !api.methods[http.MethodGet] {
		t.Fatalf("methods: %v", api.methods)
	}
	allowed := map[string]bool{"/version": true}
	for _, l := range clusterLists {
		allowed[l.Path] = true
	}
	for _, p := range api.seen {
		if !allowed[p] {
			t.Errorf("unexpected path %s", p)
		}
	}
}

// Значения переменных окружения, аннотации, адреса подов и секреты учеток не
// попадают в снимок ни в каком виде: только имена переменных с секретом.
func TestClusterSnapshotHasNoEnvValues(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, nil)
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collectCluster(context.Background(), kc)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := encodeCluster(doc)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	for _, bad := range []string{"must-not-leak", "192.0.2.50", saToken, "managedFields", "last-applied"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Errorf("snapshot contains %q", bad)
		}
	}
	if !bytes.Contains(raw, []byte(`"DB_PASSWORD"`)) {
		t.Error("secret env names are missing")
	}
}

func TestPlainSecretEnvNamesOnly(t *testing.T) {
	env := []json.RawMessage{
		json.RawMessage(`{"name":"DB_PASSWORD","value":"v1"}`),
		json.RawMessage(`{"name":"JWT_SECRET","valueFrom":{"secretKeyRef":{"name":"jwt","key":"k"}}}`),
		json.RawMessage(`{"name":"POSTGRES_PASSWORD_FILE","value":"/run/secrets/db"}`),
		json.RawMessage(`{"name":"DATABASE_URL","value":"postgres://u:p@db.example.invalid/x"}`),
		json.RawMessage(`{"name":"AUTH_TOKEN","value":"$(OTHER)"}`),
		json.RawMessage(`{"name":"KEY","value":"on"}`),
		json.RawMessage(`"junk"`),
	}
	got := plainSecretEnv(env)
	if !reflect.DeepEqual(got, []string{"DATABASE_URL", "DB_PASSWORD"}) {
		t.Fatalf("got %v", got)
	}
	many := []json.RawMessage{}
	for i := 0; i < 40; i++ {
		many = append(many, json.RawMessage(`{"name":"T`+strings.Repeat("A", i)+`_TOKEN","value":"x"}`))
	}
	if n := len(plainSecretEnv(many)); n != 20 {
		t.Fatalf("names not capped: %d", n)
	}
}

func TestCleanTextLikeScanner(t *testing.T) {
	cases := map[string]string{
		"  a\nb\r\x00c\x7f\u0085 ":   "a bc",
		"\u3000\u00a0x\u2003":        "x",
		"tab\tinside":                "tab\tinside",
		strings.Repeat("я", 300):     strings.Repeat("я", 10),
		"\xff\xfeok":                 "\ufffdok",
		"ends with newline\n":        "ends with ",
		"\u2028line\u2029separators": "line\u2029separ",
	}
	for in, want := range cases {
		if got := cleanText(in, 10); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClusterLimits(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, nil)
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	oldItems, oldBody, oldRaw := clusterMaxItems, clusterMaxBody, clusterMaxRaw
	t.Cleanup(func() { clusterMaxItems, clusterMaxBody, clusterMaxRaw = oldItems, oldBody, oldRaw })

	// не больше clusterMaxItems объектов каждого вида, даже если API отдает больше
	clusterMaxItems = 2
	doc, err := collectCluster(context.Background(), kc)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(doc["pods"].([]any)); n != 2 {
		t.Fatalf("pods: %d, want 2", n)
	}
	clusterMaxItems = oldItems

	// ответ API больше предела - сбор не удается, а не съедает память
	clusterMaxBody = 1024
	if _, err := collectCluster(context.Background(), kc); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("large page accepted: %v", err)
	}
	clusterMaxBody = oldBody

	// снимок больше, чем примет панель, не отправляется
	clusterMaxRaw = 1024
	doc, err = collectCluster(context.Background(), kc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encodeCluster(doc); err == nil {
		t.Fatal("oversized snapshot encoded")
	}
}

// Ошибка API (кроме 403) - сбор не удался целиком: неполный снимок закрыл бы находки
func TestClusterAPIErrorFailsCollection(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pods" {
			w.Header().Set("X-Handled", "1")
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	})
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collectCluster(context.Background(), kc); err == nil || !strings.Contains(err.Error(), "pods") {
		t.Fatalf("got %v", err)
	}
}

// Gateway API не установлен (404 на httproutes) - пустой список без ошибки; 403 на маршрутах
// (роль старше этой версии) - строка в errors, остальной снимок собирается
func TestClusterRouteKindsMissingOrForbidden(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/gateway.networking.k8s.io/v1/httproutes":
			w.Header().Set("X-Handled", "1")
			http.Error(w, `{"kind":"Status","code":404}`, http.StatusNotFound)
		case "/apis/networking.k8s.io/v1/ingresses":
			w.Header().Set("X-Handled", "1")
			http.Error(w, `{"kind":"Status","code":403}`, http.StatusForbidden)
		}
	})
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := collectCluster(context.Background(), kc)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(doc["http_routes"].([]any)); n != 0 {
		t.Fatalf("http_routes: %d", n)
	}
	if n := len(doc["ingresses"].([]any)); n != 0 {
		t.Fatalf("ingresses: %d", n)
	}
	if n := len(doc["pods"].([]any)); n == 0 {
		t.Fatal("pods missing")
	}
	errs := doc["errors"].([]string)
	if !reflect.DeepEqual(errs, []string{"role_bindings: forbidden", "ingresses: forbidden"}) {
		t.Fatalf("errors: %v", errs)
	}
}

// 404 на обязательном виде - сбой сбора, как и прочие ошибки API
func TestClusterMissingRequiredKindFails(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/pods" {
			w.Header().Set("X-Handled", "1")
			http.NotFound(w, r)
		}
	})
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collectCluster(context.Background(), kc); err == nil || !strings.Contains(err.Error(), "pods") {
		t.Fatalf("got %v", err)
	}
}

func TestCompactRoutesHostsOnly(t *testing.T) {
	ing, err := compactItem("ingresses", json.RawMessage(`{"metadata":{"namespace":"shop-prod","name":"web",
		"annotations":{"x":"must-not-leak"}},"spec":{"rules":[{"host":"b.example.invalid","http":{"paths":[{"path":"/p"}]}},
		{"host":"a.example.invalid"},{"host":null},{}],"tls":[{"hosts":["a.example.invalid","t.example.invalid"],
		"secretName":"must-not-leak-tls"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ing)
	want := `{"hosts":["a.example.invalid","b.example.invalid","t.example.invalid"],"name":"web","namespace":"shop-prod"}`
	if string(b) != want {
		t.Fatalf("ingress: %s", b)
	}
	names := []string{}
	for i := 0; i < 300; i++ {
		names = append(names, fmt.Sprintf(`"h%03d.example.invalid"`, i))
	}
	route, err := compactItem("http_routes", json.RawMessage(`{"metadata":{},"spec":{"hostnames":[`+
		strings.Join(names, ",")+`]}}`))
	if err != nil {
		t.Fatal(err)
	}
	hosts := route.(map[string]any)["hosts"].([]string)
	if len(hosts) != routeMaxHosts || hosts[0] != "h000.example.invalid" {
		t.Fatalf("hosts: %d %v", len(hosts), hosts[:2])
	}
	empty, err := compactItem("http_routes", json.RawMessage(`{"metadata":{"name":"r"},"spec":null}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(empty); string(b) != `{"hosts":[],"name":"r","namespace":""}` {
		t.Fatalf("empty: %s", b)
	}
}

// Сертификат API проверяется по CA учетки службы: чужой сервер не примут
func TestClusterChecksAPICertificate(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, nil)
	// другой сервер со своим самоподписанным сертификатом на тот же адрес
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "impostor"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"gitVersion":"v0"}`)
	}))
	other.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	other.StartTLS()
	defer other.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(other.URL, "https://"))
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collectCluster(context.Background(), kc); err == nil {
		t.Fatal("foreign API certificate accepted")
	}
}

func TestParseEnrollAnswer(t *testing.T) {
	tok, poll, err := parseEnrollAnswer([]byte("mode=cluster\nconnection=7\nagent_token=ksa_" + strings.Repeat("b", 40) +
		"\npoll_seconds=60\npanel=https://attacker.example.invalid\n"))
	if err != nil || poll != 60 || !strings.HasPrefix(tok, "ksa_b") {
		t.Fatalf("%q %d %v", tok, poll, err)
	}
	for _, bad := range []string{"", "agent_token=kse_" + strings.Repeat("a", 40), "agent_token=ksa_short",
		"agent_token=ksa_" + strings.Repeat("a", 40) + " x", strings.Repeat("x", maxEnrollAnswer+1)} {
		if _, _, err := parseEnrollAnswer([]byte(bad)); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}

type fakeClusterPanel struct {
	mu        sync.Mutex
	enrolls   []map[string]string
	polls     []map[string]any
	reports   [][]byte
	tokens    int
	revokeNow bool
	paths     []string
}

func (p *fakeClusterPanel) handler(t *testing.T, enrollToken string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paths = append(p.paths, r.Method+" "+r.URL.Path)
		body, _ := io.ReadAll(r.Body)
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		current := "ksa_" + strings.Repeat(string(rune('a'+p.tokens)), 40)
		switch r.URL.Path {
		case "/api/collector/enroll":
			if auth != enrollToken {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			var b map[string]string
			_ = json.Unmarshal(body, &b)
			p.enrolls = append(p.enrolls, b)
			p.tokens++
			current = "ksa_" + strings.Repeat(string(rune('a'+p.tokens)), 40)
			_, _ = io.WriteString(w, "mode=cluster\nconnection=1\nagent_token="+current+"\npoll_seconds=1\n")
		case "/api/collector/agent/poll":
			if auth != current || p.revokeNow {
				p.revokeNow = false
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			var b map[string]any
			_ = json.Unmarshal(body, &b)
			p.polls = append(p.polls, b)
			// первый опрос после регистрации - собрать
			collect := len(p.reports) == 0
			_, _ = io.WriteString(w, `{"collect":`+map[bool]string{true: "true", false: "false"}[collect]+`,"poll_seconds":1}`)
		case "/api/collector/report":
			if auth != current {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			p.reports = append(p.reports, body)
			_, _ = io.WriteString(w, `{"accepted":true}`)
		default:
			http.NotFound(w, r)
		}
	}
}

// Цикл: регистрация токеном установки с UID кластера, опрос, сбор по команде,
// отчет; 401 на опросе - регистрация заново. Помощник ходит только в три пути панели.
func TestClusterAgentLoop(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, nil)
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	enrollToken := "kse_" + strings.Repeat("e", 40)
	p := &fakeClusterPanel{}
	panel := httptest.NewServer(p.handler(t, enrollToken))
	defer panel.Close()
	fastClusterLoop(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runCluster(ctx, clusterConfig{Panel: panel.URL, Token: enrollToken}, kc, time.Minute)
	}()
	waitFor := func(cond func() bool) {
		t.Helper()
		for ctx.Err() == nil {
			p.mu.Lock()
			ok := cond()
			p.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("timeout")
	}
	waitFor(func() bool { return len(p.reports) == 1 })
	// панель отзывает токен: помощник регистрируется заново
	p.mu.Lock()
	p.revokeNow = true
	p.mu.Unlock()
	waitFor(func() bool { return len(p.enrolls) >= 2 && len(p.polls) >= 3 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	if e := p.enrolls[0]; e["mode"] != "cluster" || e["cluster_uid"] != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("enroll body: %v", e)
	}
	zr, err := gzip.NewReader(bytes.NewReader(p.reports[0]))
	if err != nil {
		t.Fatal(err)
	}
	var doc, want any
	if err := json.NewDecoder(zr).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(f.Expected, &want)
	if !reflect.DeepEqual(doc, want) {
		t.Fatal("reported snapshot differs from the expected one")
	}
	for _, path := range p.paths {
		switch path {
		case "POST /api/collector/enroll", "POST /api/collector/agent/poll", "POST /api/collector/report":
		default:
			t.Errorf("unexpected request %s", path)
		}
	}
}

// fastClusterLoop - паузы цикла в тысячу раз короче
func fastClusterLoop(t *testing.T) {
	old := clusterSleep
	clusterSleep = func(ctx context.Context, d time.Duration) bool { return sleepCtx(ctx, d/1000) }
	t.Cleanup(func() { clusterSleep = old })
}

// Сбор не удался - причина уходит панели со следующим опросом
func TestClusterReportsCollectError(t *testing.T) {
	f := loadParity(t)
	newFakeAPI(t, f, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/nodes" {
			w.Header().Set("X-Handled", "1")
			http.Error(w, "boom", http.StatusBadGateway)
		}
	})
	kc, err := newInClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	enrollToken := "kse_" + strings.Repeat("e", 40)
	p := &fakeClusterPanel{}
	panel := httptest.NewServer(p.handler(t, enrollToken))
	defer panel.Close()
	fastClusterLoop(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { _ = runCluster(ctx, clusterConfig{Panel: panel.URL, Token: enrollToken}, kc, time.Minute) }()
	for ctx.Err() == nil {
		p.mu.Lock()
		n := len(p.polls)
		var last map[string]any
		if n > 0 {
			last = p.polls[n-1]
		}
		p.mu.Unlock()
		if n >= 2 {
			if e, _ := last["error"].(string); !strings.Contains(e, "nodes") {
				t.Fatalf("poll error: %v", last)
			}
			cancel()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func TestLoadClusterConfig(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "panel"), []byte("https://panel.example.invalid\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "token"), []byte("kse_"+strings.Repeat("t", 40)+"\n"), 0o600)
	cfg, err := loadClusterConfig(dir)
	if err != nil || cfg.Panel != "https://panel.example.invalid" || !strings.HasPrefix(cfg.Token, "kse_") || cfg.CA != nil {
		t.Fatalf("%+v %v", cfg, err)
	}
	if _, err := newPanelClientCA(cfg.Panel, cfg.Token, []byte("not a pem")); err == nil {
		t.Fatal("bad CA accepted")
	}
	if _, err := newPanelClientCA("http://panel.example.invalid", cfg.Token, nil); err == nil {
		t.Fatal("plain http to a remote panel accepted")
	}
}

func TestDetectKubernetes(t *testing.T) {
	old := rootDir
	defer func() { rootDir = old }()
	for _, tc := range []struct{ path, want string }{
		{"var/lib/k0s/pki", "k0s"}, {"var/lib/rancher/rke2/server", "rke2"}, {"var/lib/rancher/k3s/agent", "k3s"},
		{"var/snap/microk8s/current", "microk8s"}, {"etc/kubernetes", ""},
	} {
		rootDir = t.TempDir()
		_ = os.MkdirAll(filepath.Join(rootDir, "proc"), 0o755)
		if err := os.MkdirAll(filepath.Join(rootDir, tc.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := detectKubernetes(); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.path, got, tc.want)
		}
	}
	rootDir = t.TempDir()
	_ = os.MkdirAll(filepath.Join(rootDir, "etc/kubernetes"), 0o755)
	_ = os.WriteFile(filepath.Join(rootDir, "etc/kubernetes/admin.conf"), nil, 0o600)
	if got := detectKubernetes(); got != "kubeadm" {
		t.Errorf("admin.conf: %q", got)
	}
	rootDir = t.TempDir()
	_ = os.MkdirAll(filepath.Join(rootDir, "proc/4242"), 0o755)
	_ = os.WriteFile(filepath.Join(rootDir, "proc/4242/comm"), []byte("kubelet\n"), 0o644)
	if got := detectKubernetes(); got != "kubelet" {
		t.Errorf("kubelet process: %q", got)
	}
}
