//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// для тестов на локальных портах: loopback разрешен только здесь
func allowAll(netip.Addr) bool { return true }

func testProber() prober {
	d := &net.Dialer{}
	return prober{dial: d.DialContext, allow: allowAll, now: time.Now}
}

func task(targets ...probeTarget) probeTask {
	return probeTask{ID: "ab12", Timeout: time.Second, Concurrency: 4, Rate: 200, Budget: 10 * time.Second,
		Targets: targets}
}

func TestPublicTarget(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2a00:1450:4001::1", "::ffff:8.8.4.4"} {
		if !publicTarget(netip.MustParseAddr(s)) {
			t.Errorf("%s must be allowed", s)
		}
	}
	for _, s := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254", "0.1.2.3",
		"224.0.0.1", "255.255.255.255", "192.0.2.10", "198.51.100.7", "203.0.113.5", "198.18.0.1", "240.0.0.1",
		"::1", "::", "fe80::1", "fd00::5", "ff02::1", "2001:db8::1", "64:ff9b::a00:1", "2002:a00:1::1",
		"::ffff:10.0.0.1", "::ffff:127.0.0.1", "::808:808", "::ffff:0:808:808",
	} {
		if publicTarget(netip.MustParseAddr(s)) {
			t.Errorf("%s must be refused", s)
		}
	}
}

func TestParseProbeAnswerRefusesPrivateTargets(t *testing.T) {
	body := `{"poll_seconds":120,"task":{"id":"0a1b","timeout_ms":5000,"concurrency":500,"rate":0,
		"budget_seconds":99999,"targets":[
		{"asset_id":1,"ip":"8.8.8.8","ports":[443,22,443,0,70000,"x"]},
		{"asset_id":2,"ip":"10.0.0.5","ports":[22]},
		{"asset_id":3,"ip":"127.0.0.1","ports":[22]},
		{"asset_id":4,"ip":"169.254.169.254","ports":[80]},
		{"asset_id":5,"ip":"not-an-ip","ports":[80]},
		{"asset_id":6,"ip":"fe80::1%eth0","ports":[80]},
		{"asset_id":0,"ip":"1.1.1.1","ports":[80]},
		{"asset_id":7,"ip":"2a00:1450:4001::1","ports":[80]}]},"extra":{"command":"rm -rf /"}}`
	ans, err := parseProbeAnswer([]byte(body), publicTarget)
	if err != nil {
		t.Fatal(err)
	}
	if ans.PollSeconds != 120 || ans.Task == nil {
		t.Fatalf("answer: %+v", ans)
	}
	tk := ans.Task
	// «x» в портах ломает весь список портов цели 1: она тоже отвергнута
	if tk.Refused != 7 || len(tk.Targets) != 1 || tk.Targets[0].AssetID != 7 {
		t.Fatalf("targets %+v refused %d", tk.Targets, tk.Refused)
	}
	// пределы узла: панель не может выкрутить параллельность и бюджет
	if tk.Concurrency != 64 || tk.Rate != 50 || tk.Budget != 15*time.Minute || tk.Timeout != 5*time.Second {
		t.Fatalf("limits: %+v", tk)
	}
	ans, err = parseProbeAnswer([]byte(`{"task":{"id":"00","targets":[{"asset_id":1,"ip":"8.8.8.8","ports":[443,22,443,0,70000]}]}}`), publicTarget)
	if err != nil || len(ans.Task.Targets) != 1 || fmt.Sprint(ans.Task.Targets[0].Ports) != "[22 443]" {
		t.Fatalf("ports: %+v %v", ans.Task, err)
	}
	for _, bad := range []string{`{"task":{"id":"../x"}}`, `{} {}`, `[1]`, `{"task":{"id":"aa","targets":{}}}`} {
		if _, err := parseProbeAnswer([]byte(bad), publicTarget); err == nil {
			t.Errorf("%s must fail", bad)
		}
	}
	if _, err := parseProbeAnswer(make([]byte, maxProbeAnswer+1), publicTarget); err == nil {
		t.Error("oversized answer must fail")
	}
}

func TestParseProbeAnswerLimitsChecks(t *testing.T) {
	ports := make([]int, 0, 2000)
	for p := 1; p <= 2000; p++ {
		ports = append(ports, p)
	}
	type tw struct {
		AssetID int    `json:"asset_id"`
		IP      string `json:"ip"`
		Ports   []int  `json:"ports"`
	}
	var targets []tw
	for i := range 600 {
		targets = append(targets, tw{AssetID: i + 1, IP: fmt.Sprintf("8.8.%d.%d", i/250, i%250+1), Ports: ports})
	}
	data, _ := json.Marshal(map[string]any{"task": map[string]any{"id": "ff", "targets": targets[:10]}})
	ans, err := parseProbeAnswer(data, publicTarget)
	if err != nil {
		t.Fatal(err)
	}
	if n := ans.Task.checks(); n != maxProbeChecks || len(ans.Task.Targets[0].Ports) != maxProbePorts {
		t.Fatalf("checks %d, first target %d ports", n, len(ans.Task.Targets[0].Ports))
	}
	small := make([]tw, 600)
	for i := range small {
		small[i] = tw{AssetID: i + 1, IP: "8.8.8.8", Ports: []int{443}}
	}
	data, _ = json.Marshal(map[string]any{"task": map[string]any{"id": "ff", "targets": small}})
	ans, err = parseProbeAnswer(data, publicTarget)
	if err != nil || len(ans.Task.Targets) != maxProbeTargets || ans.Task.Refused != 600-maxProbeTargets {
		t.Fatalf("targets %d refused %d %v", len(ans.Task.Targets), ans.Task.Refused, err)
	}
}

func TestProbeOpenAndClosedLocalPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	open := uint16(ln.Addr().(*net.TCPAddr).Port)
	// свободный порт: слушали и закрыли - connect получит RST
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := uint16(ln2.Addr().(*net.TCPAddr).Port)
	ln2.Close()
	lo := netip.MustParseAddr("127.0.0.1")
	res := testProber().run(context.Background(), task(probeTarget{AssetID: 5, Addr: lo, Ports: []uint16{open, closed}}))
	got := map[uint16]string{}
	for _, r := range res {
		if r.AssetID != 5 || r.IP != "127.0.0.1" {
			t.Fatalf("result %+v", r)
		}
		got[uint16(r.Port)] = r.State
	}
	if got[open] != "open" || got[closed] != "closed" || len(res) != 2 {
		t.Fatalf("results %+v", res)
	}
	if accepted.Load() == 0 {
		t.Fatal("listener saw no connection")
	}
}

func TestProbeRefusesPrivateTargetsAtDial(t *testing.T) {
	// даже если цель как-то попала в задание, узел с обычными правилами к ней не идет
	var dials atomic.Int32
	p := prober{allow: publicTarget, now: time.Now, dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("must not dial")
	}}
	res := p.run(context.Background(), task(probeTarget{AssetID: 1, Addr: netip.MustParseAddr("10.0.0.5"), Ports: []uint16{22}},
		probeTarget{AssetID: 2, Addr: netip.MustParseAddr("127.0.0.1"), Ports: []uint16{22}}))
	if len(res) != 0 || dials.Load() != 0 {
		t.Fatalf("dials %d results %+v", dials.Load(), res)
	}
}

// Регрессия (ревью): собственный публичный адрес узла проверялся через lo, мимо внешнего фаервола, и панель видела
// службы узла, закрытые снаружи. Свои адреса узел пропускает, как частные
func TestProbeSkipsOwnAddresses(t *testing.T) {
	if !ownAddress(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("127.0.0.1 is an address of this machine")
	}
	own := netip.MustParseAddr("8.8.8.8")
	var dials atomic.Int32
	p := prober{allow: publicTarget, now: time.Now, self: func(a netip.Addr) bool { return a == own },
		dial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, syscall.ECONNREFUSED
		}}
	res := p.run(context.Background(), task(probeTarget{AssetID: 1, Addr: own, Ports: []uint16{22}},
		probeTarget{AssetID: 2, Addr: netip.MustParseAddr("1.1.1.1"), Ports: []uint16{22}}))
	if len(res) != 1 || res[0].AssetID != 2 || dials.Load() != 1 {
		t.Fatalf("dials %d results %+v", dials.Load(), res)
	}
}

func TestProbeFilteredAndLimits(t *testing.T) {
	var (
		mu       sync.Mutex
		cur, top int
		starts   []time.Time
	)
	slow := func(ctx context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		cur++
		top = max(top, cur)
		starts = append(starts, time.Now())
		mu.Unlock()
		defer func() { mu.Lock(); cur--; mu.Unlock() }()
		<-ctx.Done() // нет ответа: фильтруется
		return nil, ctx.Err()
	}
	p := prober{dial: slow, allow: allowAll, now: time.Now}
	ports := []uint16{1, 2, 3, 4, 5, 6, 7, 8}
	tk := probeTask{ID: "aa", Timeout: 200 * time.Millisecond, Concurrency: 2, Rate: 20, Budget: 10 * time.Second,
		Targets: []probeTarget{{AssetID: 1, Addr: netip.MustParseAddr("192.0.2.1"), Ports: ports}}}
	res := p.run(context.Background(), tk)
	if len(res) != len(ports) {
		t.Fatalf("results %d", len(res))
	}
	for _, r := range res {
		if r.State != "filtered" || r.Ms < 150 {
			t.Fatalf("result %+v", r)
		}
	}
	if top > 2 {
		t.Fatalf("concurrency %d > 2", top)
	}
	// темп 20 в секунду: восемь соединений не раньше чем за ~350 мс
	if span := starts[len(starts)-1].Sub(starts[0]); span < 300*time.Millisecond {
		t.Fatalf("rate not limited: %s", span)
	}

	// общий бюджет: что не успело - не попадает в итог
	tk.Budget, tk.Rate, tk.Concurrency = 500*time.Millisecond, 200, 1
	tk.Targets[0].Ports = make([]uint16, 100)
	for i := range tk.Targets[0].Ports {
		tk.Targets[0].Ports[i] = uint16(i + 1)
	}
	began := time.Now()
	res = p.run(context.Background(), tk)
	if took := time.Since(began); took > 2*time.Second || len(res) == 0 || len(res) >= 10 {
		t.Fatalf("budget: %d results in %s", len(res), took)
	}
	if note := probeNote(tk, len(res)); !strings.Contains(note, "of 100 ports") {
		t.Fatalf("note %q", note)
	}
}

func TestClassifyDial(t *testing.T) {
	cases := []struct {
		err  error
		to   bool
		want string
	}{
		{nil, false, "open"},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, false, "closed"},
		{context.DeadlineExceeded, true, "filtered"},
		{&net.OpError{Op: "dial", Err: syscall.EHOSTUNREACH}, false, "filtered"},
		{&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}, false, "error"},
		{errors.New("other"), false, "error"},
	}
	for _, c := range cases {
		if got := classifyDial(c.err, c.to); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}

func TestProbePollAndReport(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var report probeReport
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer kpn_synthetic-node-token-000000" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/probe/poll":
			polls.Add(1)
			var info pollInfo
			_ = json.NewDecoder(r.Body).Decode(&info)
			if info.Version == "" {
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `{"poll_seconds":60,"task":{"id":"c0ffee","timeout_ms":1000,"concurrency":2,"rate":50,
				"budget_seconds":30,"targets":[{"asset_id":9,"ip":"127.0.0.1","ports":[%d]}]}}`, port)
		case "/api/probe/report":
			_ = json.NewDecoder(r.Body).Decode(&report)
			w.Write([]byte(`{"accepted":1}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c, err := newPanelClient("http://"+srv.Listener.Addr().String(), "kpn_synthetic-node-token-000000")
	if err != nil {
		t.Fatal(err)
	}
	ans, err := c.probePoll(context.Background(), pollInfo{Hostname: "probe-1"})
	if err != nil {
		t.Fatal(err)
	}
	// настоящий узел отказался бы от 127.0.0.1
	if ans.Task == nil || len(ans.Task.Targets) != 0 || ans.Task.Refused != 1 {
		t.Fatalf("task %+v", ans.Task)
	}
	// разбор с разрешением loopback - как в тесте на локальном порту
	data, _ := c.do(context.Background(), "/api/probe/poll", "application/json", []byte(`{"version":"t"}`))
	ans, err = parseProbeAnswer(data, allowAll)
	if err != nil || ans.Task == nil || len(ans.Task.Targets) != 1 {
		t.Fatalf("answer %+v %v", ans, err)
	}
	res := testProber().run(context.Background(), *ans.Task)
	if err := c.probeReport(context.Background(), probeReport{Task: ans.Task.ID, Results: res}); err != nil {
		t.Fatal(err)
	}
	if report.Task != "c0ffee" || len(report.Results) != 1 || report.Results[0].State != "open" ||
		report.Results[0].AssetID != 9 || report.Results[0].Port != port {
		t.Fatalf("report %+v", report)
	}
}

func TestServiceGroupRestartsOnlyRunning(t *testing.T) {
	agent := &fakeService{present: true, active: false} // владелец остановил агента
	probe := &fakeService{present: true, active: true}
	g := &serviceGroup{members: []serviceManager{agent, probe}}
	if !g.Present() || !g.Active() {
		t.Fatal("group must be present and active")
	}
	if err := g.Restart(); err != nil {
		t.Fatal(err)
	}
	if agent.restarts != 0 || probe.restarts != 1 {
		t.Fatalf("restarts agent %d probe %d", agent.restarts, probe.restarts)
	}
	probe.unhealthy = errors.New("crashed")
	if err := g.WaitHealthy(context.Background(), time.Millisecond); err == nil {
		t.Fatal("unhealthy probe must fail the group")
	}
	// откат без вопроса Active (прерванная проверка): перезапуск всех установленных
	g2 := &serviceGroup{members: []serviceManager{agent, &fakeService{present: false}}}
	if err := g2.Restart(); err != nil || agent.restarts != 1 {
		t.Fatalf("rollback restart: %d %v", agent.restarts, err)
	}
}
