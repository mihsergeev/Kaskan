//go:build linux

package main

// Режим probe - узел проверки. Ставится на машину с другим адресом, чем у панели (другой
// провайдер), и проверяет, какие TCP-порты серверов видны оттуда: скан панели часто идет
// с адреса из белого списка сервера и видит больше, чем остальной интернет.
//
// Узел ничего не слушает и команд не принимает. Он сам спрашивает панель (POST
// /api/probe/poll), получает задание «эти порты этих адресов», делает TCP connect с
// таймаутом и сразу закрывает соединение (ничего не отправляет), а итог сдает панели (POST
// /api/probe/report): open - соединение установлено, closed - RST, filtered - таймаут или
// ICMP «недоступен», error - сбой на самом узле (нет маршрута и т. п.).
//
// Цели выдает только панель, а узел дополнительно отказывается от частных и служебных
// адресов (publicTarget) и держит свои пределы на число проверок, параллельность, темп и
// общее время задания, а также на число проверок в час по всем заданиям (probeHourlyChecks):
// даже панель, которой подменили ответ, не сделает из узла сканер внутренней сети или
// инструмент флуда.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"sync"
	"syscall"
	"time"
)

const (
	defaultProbeConfigPath = "/etc/kaskan/probe.conf"
	maxProbeAnswer         = 1 << 20
	maxProbeTargets        = 512
	maxProbePorts          = 1024 // на одну цель
	maxProbeChecks         = 4096 // на задание
	maxProbeError          = 300
	// probeHourlyChecks - проверок за скользящий час по всем заданиям. Панель дает до 2048 на
	// задание при 50 в секунду (backend probe.py) и не чаще interval_hours на сервер, так что
	// штатно столько набирается лишь на сотнях серверов. Без предела поддельная панель гнала бы
	// задания подряд на 200 в секунду (~720 тысяч соединений в час)
	probeHourlyChecks = 65536
)

// пределы узла: панель может только выбрать значение внутри них
var (
	probeTimeoutRange     = [2]time.Duration{200 * time.Millisecond, 10 * time.Second}
	probeConcurrencyRange = [2]int{1, 64}
	probeRateRange        = [2]int{1, 200}
	probeBudgetRange      = [2]time.Duration{10 * time.Second, 15 * time.Minute}
	probeTaskIDRe         = regexp.MustCompile(`^[0-9a-f]{1,32}$`)
)

// Путь таймера самообновления узла (install.sh probe). Тесты подставляют свой.
var probeUpdateTimer = "/etc/systemd/system/kaskan-probe-update.timer"

type probeTarget struct {
	AssetID int64
	Addr    netip.Addr
	Ports   []uint16
}

type probeTask struct {
	ID          string
	Timeout     time.Duration
	Concurrency int
	Rate        int
	Budget      time.Duration
	Targets     []probeTarget
	// Refused - сколько целей узел отверг (не публичный адрес, мусор)
	Refused int
	// OverLimit - сколько проверок узел не делал: часовой предел (probeHourlyChecks) исчерпан
	OverLimit int
}

// firstChecks - задание из первых n проверок (порты по порядку целей), остальное - в OverLimit
func (t probeTask) firstChecks(n int) probeTask {
	total := t.checks()
	if n >= total {
		return t
	}
	out := t
	out.Targets = nil
	left := max(n, 0)
	for _, x := range t.Targets {
		if left == 0 {
			break
		}
		k := min(left, len(x.Ports))
		out.Targets = append(out.Targets, probeTarget{AssetID: x.AssetID, Addr: x.Addr, Ports: x.Ports[:k:k]})
		left -= k
	}
	out.OverLimit += total - max(n, 0)
	return out
}

// checkBudget - предел проверок за скользящее окно по всем заданиям узла
type checkBudget struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	used   []budgetUse
}

type budgetUse struct {
	at time.Time
	n  int
}

// take - сколько из want проверок можно сделать сейчас; столько и списывается. nil - без предела
func (b *checkBudget) take(now time.Time, want int) int {
	if b == nil {
		return want
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	spent, keep := 0, b.used[:0]
	for _, u := range b.used {
		if now.Sub(u.at) < b.window {
			keep = append(keep, u)
			spent += u.n
		}
	}
	b.used = keep
	n := min(want, max(b.limit-spent, 0))
	if n > 0 {
		b.used = append(b.used, budgetUse{now, n})
	}
	return n
}

func (t probeTask) checks() int {
	n := 0
	for _, x := range t.Targets {
		n += len(x.Ports)
	}
	return n
}

type probeAnswer struct {
	PollSeconds int
	Task        *probeTask
}

type probeWire struct {
	PollSeconds int `json:"poll_seconds"`
	Task        *struct {
		ID            string          `json:"id"`
		TimeoutMs     int             `json:"timeout_ms"`
		Concurrency   int             `json:"concurrency"`
		Rate          int             `json:"rate"`
		BudgetSeconds int             `json:"budget_seconds"`
		Targets       json.RawMessage `json:"targets"`
	} `json:"task"`
}

type targetWire struct {
	AssetID int64           `json:"asset_id"`
	IP      string          `json:"ip"`
	Ports   json.RawMessage `json:"ports"`
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	return min(max(v, lo), hi)
}

func clampDur(v time.Duration, r [2]time.Duration, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return min(max(v, r[0]), r[1])
}

// publicTarget - адрес, который узлу можно проверять: только публичный юникаст. Частные
// сети, CGNAT, loopback, link-local (метаданные облака), multicast, документационные,
// зарезервированные и адреса-обертки IPv4 (6to4, NAT64) - нет.
func publicTarget(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var nonPublicPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
		"5f00::/16", "fc00::/7", "::/96", "::ffff:0:0:0/96",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// parseProbeAnswer разбирает ответ на опрос: один JSON-объект не больше maxProbeAnswer.
// Цели с неверным или не публичным адресом (allow) отбрасываются и считаются в Refused,
// порты вне 1-65535 - тоже; всего не больше maxProbeChecks проверок.
func parseProbeAnswer(data []byte, allow func(netip.Addr) bool) (probeAnswer, error) {
	if len(data) > maxProbeAnswer {
		return probeAnswer{}, errors.New("probe answer too large")
	}
	var w probeWire
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&w); err != nil {
		return probeAnswer{}, fmt.Errorf("bad probe answer: %w", err)
	}
	if dec.More() {
		return probeAnswer{}, errors.New("bad probe answer: trailing data")
	}
	ans := probeAnswer{PollSeconds: w.PollSeconds}
	if w.Task == nil {
		return ans, nil
	}
	if !probeTaskIDRe.MatchString(w.Task.ID) {
		return probeAnswer{}, errors.New("bad probe answer: task id")
	}
	t := &probeTask{
		ID:          w.Task.ID,
		Timeout:     clampDur(time.Duration(w.Task.TimeoutMs)*time.Millisecond, probeTimeoutRange, 3*time.Second),
		Concurrency: clampInt(w.Task.Concurrency, probeConcurrencyRange[0], probeConcurrencyRange[1], 16),
		Rate:        clampInt(w.Task.Rate, probeRateRange[0], probeRateRange[1], 50),
		Budget:      clampDur(time.Duration(w.Task.BudgetSeconds)*time.Second, probeBudgetRange, 5*time.Minute),
	}
	var items []json.RawMessage
	if len(w.Task.Targets) > 0 && json.Unmarshal(w.Task.Targets, &items) != nil {
		return probeAnswer{}, errors.New("bad probe answer: targets")
	}
	total := 0
	for i, raw := range items {
		if i >= maxProbeTargets {
			t.Refused += len(items) - i
			break
		}
		var tw targetWire
		if json.Unmarshal(raw, &tw) != nil || tw.AssetID <= 0 {
			t.Refused++
			continue
		}
		addr, err := netip.ParseAddr(tw.IP)
		if err != nil || !allow(addr) {
			t.Refused++
			continue
		}
		var ports []int
		if json.Unmarshal(tw.Ports, &ports) != nil {
			t.Refused++
			continue
		}
		seen := map[uint16]bool{}
		var clean []uint16
		for _, p := range ports {
			if p < 1 || p > 65535 || seen[uint16(p)] || len(clean) >= maxProbePorts || total >= maxProbeChecks {
				continue
			}
			seen[uint16(p)] = true
			clean = append(clean, uint16(p))
			total++
		}
		if len(clean) == 0 {
			continue
		}
		sort.Slice(clean, func(a, b int) bool { return clean[a] < clean[b] })
		t.Targets = append(t.Targets, probeTarget{AssetID: tw.AssetID, Addr: addr.Unmap(), Ports: clean})
	}
	ans.Task = t
	return ans, nil
}

// probeResult - итог одной проверки, как его получает панель
type probeResult struct {
	AssetID int64  `json:"asset_id"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Ms      int    `json:"ms"`
}

type probeReport struct {
	Task    string        `json:"task"`
	Results []probeResult `json:"results"`
	Error   string        `json:"error,omitempty"`
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// prober делает TCP connect к целям задания. dial и allow подставляют тесты.
type prober struct {
	dial  dialFunc
	allow func(netip.Addr) bool
	now   func() time.Time
	// budget - часовой предел проверок узла; nil - без предела (тесты)
	budget *checkBudget
	// self - адрес принадлежит самому узлу (nil - не проверять, тесты)
	self func(netip.Addr) bool
}

func newProber() prober {
	d := &net.Dialer{KeepAlive: -1}
	return prober{dial: d.DialContext, allow: publicTarget, now: time.Now,
		budget: &checkBudget{limit: probeHourlyChecks, window: time.Hour}, self: ownAddress}
}

// ownAddress - адрес назначен самому узлу: ядро выбрало бы его же адресом отправителя. Соединение с собственным
// публичным адресом идет через lo, мимо внешнего фаервола, и показало бы панели службы узла, закрытые снаружи
// (то, от чего узел и защищен: он не сканер своих и соседних сетей). connect у UDP ничего не отправляет, только
// выбирает маршрут; netlink для списка адресов службе узла закрыт (RestrictAddressFamilies)
func ownAddress(a netip.Addr) bool {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		return false
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	return ok && la.AddrPort().Addr().Unmap() == a.Unmap()
}

// classifyDial - что значит ошибка соединения: closed (RST), filtered (таймаут, ICMP
// «недоступен» или запрет), error (сбой на узле: нет маршрута, нет адресов и т. п.)
func classifyDial(err error, timedOut bool) string {
	if err == nil {
		return "open"
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "closed"
	case timedOut, errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "filtered"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		// ICMP host/admin prohibited приходит как EHOSTUNREACH; EACCES/EPERM - запрет на пути
		return "filtered"
	}
	return "error"
}

// run - одно задание: не больше Concurrency соединений одновременно, не чаще Rate в
// секунду, все задание не дольше Budget. Что не успело - не попадает в итог.
func (p prober) run(ctx context.Context, t probeTask) []probeResult {
	bctx, cancel := context.WithTimeout(ctx, t.Budget)
	defer cancel()
	type job struct {
		target probeTarget
		port   uint16
	}
	jobs := make(chan job)
	var (
		mu  sync.Mutex
		out []probeResult
		wg  sync.WaitGroup
	)
	for range max(t.Concurrency, 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if !p.allow(j.target.Addr) || (p.self != nil && p.self(j.target.Addr)) {
					continue
				}
				dctx, dcancel := context.WithTimeout(bctx, t.Timeout)
				start := p.now()
				conn, err := p.dial(dctx, "tcp", netip.AddrPortFrom(j.target.Addr, j.port).String())
				timedOut := dctx.Err() == context.DeadlineExceeded
				dcancel()
				if conn != nil {
					_ = conn.Close()
				}
				if err != nil && bctx.Err() != nil {
					continue // бюджет задания кончился посреди соединения: итога нет
				}
				r := probeResult{AssetID: j.target.AssetID, IP: j.target.Addr.String(), Port: int(j.port),
					State: classifyDial(err, timedOut), Ms: int(p.now().Sub(start) / time.Millisecond)}
				mu.Lock()
				out = append(out, r)
				mu.Unlock()
			}
		}()
	}
	tick := time.NewTicker(time.Second / time.Duration(max(t.Rate, 1)))
	defer tick.Stop()
feed:
	for _, tg := range t.Targets {
		for _, port := range tg.Ports {
			select {
			case <-bctx.Done():
				break feed
			case <-tick.C:
			}
			select {
			case <-bctx.Done():
				break feed
			case jobs <- job{tg, port}:
			}
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(a, b int) bool {
		if out[a].AssetID != out[b].AssetID {
			return out[a].AssetID < out[b].AssetID
		}
		if out[a].IP != out[b].IP {
			return out[a].IP < out[b].IP
		}
		return out[a].Port < out[b].Port
	})
	return out
}

func (c *panelClient) probePoll(ctx context.Context, info pollInfo) (probeAnswer, error) {
	info.Version = version
	body, _ := json.Marshal(info)
	data, err := c.do(ctx, "/api/probe/poll", "application/json", body)
	if err != nil {
		return probeAnswer{}, err
	}
	return parseProbeAnswer(data, publicTarget)
}

func (c *panelClient) probeReport(ctx context.Context, r probeReport) error {
	body, _ := json.Marshal(r)
	_, err := c.do(ctx, "/api/probe/report", "application/json", body)
	return err
}

// probeNote - что сказать панели о задании, кроме результатов
func probeNote(t probeTask, done int) string {
	var parts []string
	if t.Refused > 0 {
		parts = append(parts, fmt.Sprintf("refused %d targets: not a public address or malformed", t.Refused))
	}
	if n := t.checks(); done < n {
		parts = append(parts, fmt.Sprintf("checked %d of %d ports within %s", done, n, t.Budget))
	}
	if t.OverLimit > 0 {
		parts = append(parts, fmt.Sprintf("skipped %d ports: the node's limit of %d checks per hour is used up",
			t.OverLimit, probeHourlyChecks))
	}
	msg := ""
	for i, p := range parts {
		if i > 0 {
			msg += "; "
		}
		msg += p
	}
	return clip(msg, maxProbeError)
}

func cmdProbe(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultProbeConfigPath, "probe config (panel url and node token)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		usage()
		return 2
	}
	cfg, err := loadAgentConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 2
	}
	if err := runProbe(ctx, cfg, *cfgPath, newProber()); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		return 1
	}
	return 0
}

// runProbe - служба узла: опрос раз в poll_seconds, задание - проверка и отчет.
func runProbe(ctx context.Context, cfg agentConfig, cfgPath string, p prober) error {
	client, err := newPanelClient(cfg.Panel, cfg.Token)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	build, released := selfBuild(runningBinary(), filepath.Join(updateStateDir, "update.json"))
	log.Printf("kaskan-agent probe %s (build %s) -> %s", version, shortBuild(build), client.base.String())
	wait := 60 * time.Second
	for {
		pctx, cancel := context.WithTimeout(ctx, time.Minute)
		info := pollInfo{Hostname: host, Build: build, Released: released, Arch: runtime.GOARCH}
		info.AutoUpdate, info.Update = updateReportFor(cfgPath, probeUpdateTimer)
		ans, err := client.probePoll(pctx, info)
		cancel()
		switch {
		case err != nil:
			log.Printf("poll: %v", err)
		case ans.Task != nil:
			t := *ans.Task
			t = t.firstChecks(p.budget.take(p.now(), t.checks()))
			res := p.run(ctx, t)
			if res == nil {
				res = []probeResult{}
			}
			rctx, rcancel := context.WithTimeout(ctx, 2*time.Minute)
			rerr := client.probeReport(rctx, probeReport{Task: t.ID, Results: res, Error: probeNote(t, len(res))})
			rcancel()
			if rerr != nil {
				log.Printf("report: %v", rerr)
			} else {
				log.Printf("task %s: %d of %d ports checked", t.ID, len(res), t.checks()+t.OverLimit)
			}
		}
		if err == nil {
			wait = pollWait(wait, pollAnswer{PollSeconds: ans.PollSeconds})
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}
