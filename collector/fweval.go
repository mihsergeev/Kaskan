//go:build linux

package main

import (
	"errors"
	"net/netip"
	"sort"
	"strings"
)

// Доступность порта по правилам фаервола глазами агента.
//
// Правила nftables (nft -j) и iptables (iptables-save) переводятся в общее
// представление: таблицы, цепочки, правила с условиями и вердиктом. Для каждого
// слушающего порта и семейства (IPv4, IPv6) пакет нового соединения из сети
// проходит цепочки так же, как в ядре: prerouting (filter, mangle, raw),
// DNAT в nat prerouting, дальше input или (после DNAT на чужой адрес) forward.
// Источник пакета - не один адрес, а множество: правило с -s делит его на
// принятую, отброшенную и идущую дальше части. В конце остается множество
// адресов, которым порт открыт.
//
// Условия, которые не зависят от источника, дают да/нет. Если ответ зависит от
// того, что выбирает отправитель (порт источника, флаги TCP, длина, какой из
// адресов сервера), проверяются обе ветки и берется объединение: отправитель
// выберет удобную. Если ответ зависит от того, чего агент не знает (содержимое
// ipset, расширение xt, очередь в userspace), проверяются обе ветки, и при разном
// итоге порт получает «не ясно».

type tri int8

const (
	triNo  tri = iota
	triYes     // условие выполнено
	triAny     // выбирает отправитель: проверяются обе ветки, итог - объединение
	triUnk     // агент не знает: обе ветки, при разном итоге - «не ясно»
)

func (t tri) not() tri {
	switch t {
	case triYes:
		return triNo
	case triNo:
		return triYes
	}
	return t
}

func triBool(b bool) tri {
	if b {
		return triYes
	}
	return triNo
}

type verdict int8

const (
	vNone     verdict = iota // правило без решения (счетчик, журнал, комментарий)
	vAccept                  // принять (в этой базовой цепочке)
	vDrop                    // отбросить или отклонить
	vReturn                  // вернуться в вызывающую цепочку
	vJump                    // перейти в цепочку и вернуться
	vGoto                    // перейти без возврата
	vDNAT                    // DNAT на адрес (и порт)
	vRedirect                // DNAT на свой адрес с другим портом
	vUnknown                 // решение не определить (очередь, TPROXY, xt-цель)
)

// cond - условие правила. Условие на источник (src) задает подсети, остальные -
// функция от пакета.
type cond struct {
	isSrc bool
	src   []netip.Prefix
	neg   bool
	test  func(p *pkt) tri
	what  string // что именно не ясно (для triUnk)
	set   bool   // условие на именованный список адресов (ipset, множество nft)
}

type markOp struct {
	mask, val uint32 // mark = (mark &^ mask) ^ val
	unknown   bool
}

type fwRule struct {
	conds   []cond
	marks   []markOp
	verdict verdict
	target  string
	dnat    netip.Addr
	port    int
	what    string // что не ясно в vUnknown
}

type fwChain struct {
	name  string
	rules []fwRule
	base  bool
	drop  bool // политика базовой цепочки drop
	count int  // правил в исходном выводе (vmap nft разворачивается в несколько fwRule)
}

type fwBase struct {
	hook  string // prerouting | input | forward | ingress
	kind  string // filter | nat
	prio  int
	fam   int // 4, 6 или 0 (оба)
	dev   string
	chain *fwChain
	tab   *fwTable
}

type fwTable struct {
	name   string
	family string // ip | ip6 | inet | netdev
	source string // nft | iptables | iptables-legacy
	docker bool   // DNAT в этой таблице - от Docker
	chains map[string]*fwChain
}

// pkt - пакет нового соединения из сети к порту сервера.
type pkt struct {
	fam     int
	proto   string
	dport   int
	dst     []netip.Addr // адреса назначения (кандидаты), nil - неизвестны
	local   bool         // назначение - сам сервер (input)
	iif     []string     // интерфейсы входа (кандидаты), nil - неизвестны
	oif     string       // интерфейс выхода в forward, "" - неизвестен
	forward bool
	dnat    bool // соединение прошло DNAT/REDIRECT
	odst    []netip.Addr
	odport  int
	mark    uint32
	markUnk bool
}

func (p *pkt) clone() *pkt {
	c := *p
	return &c
}

// --- проверки, общие для iptables и nft

func addrsIn(cands []netip.Addr, ps []netip.Prefix) tri {
	if cands == nil {
		return triUnk
	}
	n := 0
	for _, a := range cands {
		for _, p := range ps {
			if p.Contains(a) {
				n++
				break
			}
		}
	}
	switch {
	case n == 0:
		return triNo
	case n == len(cands):
		return triYes
	}
	return triAny // к какому из адресов сервера идти, выбирает отправитель
}

// Интерфейсы, через которые пакет из интернета не приходит: петля, мосты и
// виртуальные пары контейнеров, оверлеи кластеров.
var internalIfacePrefixes = []string{"lo", "docker", "br-", "veth", "cni", "flannel", "cali", "kube-", "vxlan",
	"weave", "cilium", "lxc", "lxdbr", "virbr", "podman", "tunl", "genev", "nodelocaldns", "dummy"}

// Mesh и VPN: доступ через них - не «открыт всем».
var meshIfacePrefixes = []string{"tailscale", "wg", "awg", "amn", "zt", "nebula", "tun", "tap", "ipsec", "vti",
	"xfrm", "netbird", "nb-", "ygg"}

func ifaceIsInternal(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range internalIfacePrefixes {
		if p != "lo" && strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func ifaceIsMesh(name string) bool {
	for _, p := range meshIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ifaceMatch - имя под шаблон (iptables: «eth+», nft: «eth*»).
func ifaceMatch(name, pattern string) bool {
	if strings.HasSuffix(pattern, "+") || strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, pattern[:len(pattern)-1])
	}
	return name == pattern
}

func ifacesIn(cands []string, patterns []string) tri {
	if cands == nil {
		// интерфейс входа неизвестен; петля, контейнеры и mesh - точно не он
		for _, pat := range patterns {
			base := strings.TrimRight(pat, "+*")
			if !ifaceIsInternal(base) && !ifaceIsMesh(base) {
				return triUnk
			}
		}
		return triNo
	}
	n := 0
	for _, c := range cands {
		for _, pat := range patterns {
			if ifaceMatch(c, pat) {
				n++
				break
			}
		}
	}
	switch {
	case n == 0:
		return triNo
	case n == len(cands):
		return triYes
	}
	return triAny
}

func oifIn(p *pkt, patterns []string) tri {
	if !p.forward {
		return triNo
	}
	if p.oif == "" {
		return triUnk
	}
	for _, pat := range patterns {
		if ifaceMatch(p.oif, pat) {
			return triYes
		}
	}
	return triNo
}

// ctStates - выполнено ли условие на состояние conntrack для нового соединения.
func ctStates(p *pkt, states []string) tri {
	for _, s := range states {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "new":
			return triYes
		case "dnat":
			if p.dnat {
				return triYes
			}
		}
	}
	return triNo
}

func markTest(p *pkt, val, mask uint32) tri {
	if p.markUnk {
		return triUnk
	}
	return triBool(p.mark&mask == val)
}

// --- вычисление

var errNeedChoice = errors.New("need a choice")

type evalError struct{ what string }

func (e evalError) Error() string { return e.what }

type choice struct {
	kind tri
	what string
}

// run - одно прохождение пакета при заданных ответах на неопределенные условия.
type run struct {
	prefix []bool
	pos    int
	need   *choice
	steps  *int
	fam    int
	tables []*fwTable
}

const maxChainDepth = 40

func (r *run) choose(t tri, what string) bool {
	if r.pos < len(r.prefix) {
		v := r.prefix[r.pos]
		r.pos++
		return v
	}
	r.need = &choice{t, what}
	panic(errNeedChoice)
}

func (r *run) decide(t tri, what string) bool {
	switch t {
	case triYes:
		return true
	case triNo:
		return false
	}
	return r.choose(t, what)
}

func (r *run) srcSet(c cond) addrSet {
	s := setOf(r.fam, c.src...)
	if c.neg {
		s = s.complement(r.fam)
	}
	return s
}

// match - выполнены ли условия правила. Сначала проверяются определенные условия:
// если хоть одно не выполнено, развилка по неопределенным не нужна.
func (r *run) match(rule *fwRule, p *pkt, src func(cond) tri) bool {
	var pending []int
	results := make([]tri, len(rule.conds))
	for i, cd := range rule.conds {
		var t tri
		if cd.isSrc {
			t = src(cd)
		} else {
			t = cd.test(p)
			if cd.neg {
				t = t.not()
			}
		}
		switch t {
		case triNo:
			return false
		case triAny, triUnk:
			pending = append(pending, i)
		}
		results[i] = t
	}
	for _, i := range pending {
		what := rule.conds[i].what
		if rule.conds[i].isSrc {
			what = "nat by source"
		}
		if !r.decide(results[i], what) {
			return false
		}
	}
	return true
}

func findChain(t *fwTable, name string) *fwChain {
	if t == nil {
		return nil
	}
	return t.chains[name]
}

// chain проходит цепочку для источников s. Возвращает принятых и вернувшихся
// (для пользовательской цепочки - дошедших до конца).
func (r *run) chain(tab *fwTable, c *fwChain, s addrSet, p *pkt, depth int) (acc, ret addrSet) {
	if depth > maxChainDepth {
		panic(evalError{"chain depth"})
	}
	for i := range c.rules {
		if s.empty() {
			break
		}
		*r.steps--
		if *r.steps < 0 {
			panic(evalError{"too many rules"})
		}
		rule := &c.rules[i]
		m := s
		if !r.match(rule, p, func(cd cond) tri {
			m = m.intersect(r.srcSet(cd))
			return triBool(!m.empty())
		}) {
			continue
		}
		for _, mo := range rule.marks {
			if mo.unknown {
				p.markUnk = true
			} else {
				p.mark = (p.mark &^ mo.mask) ^ mo.val
			}
		}
		switch rule.verdict {
		case vAccept:
			acc = acc.union(m)
			s = s.minus(m, r.fam)
		case vDrop:
			s = s.minus(m, r.fam)
		case vReturn:
			ret = ret.union(m)
			s = s.minus(m, r.fam)
		case vJump, vGoto:
			sub := findChain(tab, rule.target)
			if sub == nil {
				// цепочки нет: в iptables-save такого не бывает, считаем как неизвестное
				panic(evalError{"chain " + clip(rule.target, 40)})
			}
			a, rt := r.chain(tab, sub, m, p, depth+1)
			acc = acc.union(a)
			s = s.minus(m, r.fam)
			if rule.verdict == vJump {
				s = s.union(rt)
			} else {
				ret = ret.union(rt)
			}
		case vUnknown:
			panic(evalError{rule.what})
		case vDNAT, vRedirect:
			// DNAT вне nat-цепочки не бывает; в фильтре считаем как accept
			acc = acc.union(m)
			s = s.minus(m, r.fam)
		}
	}
	if c.base {
		// конец базовой цепочки и return в ней - решает политика
		if !c.drop {
			acc = acc.union(s).union(ret)
		}
		return acc, nil
	}
	return acc, ret.union(s)
}

// natResult - что сделал nat prerouting с пакетом.
type natResult struct {
	kind   verdict // vNone, vDNAT, vRedirect
	addr   netip.Addr
	port   int
	docker bool
}

// natChain - nat prerouting: первое правило DNAT/REDIRECT. Источник здесь не
// делится: условие на источник, которое верно не для всех, - «не ясно».
func (r *run) natChain(tab *fwTable, c *fwChain, universe addrSet, p *pkt, depth int) (natResult, bool) {
	if depth > maxChainDepth {
		panic(evalError{"chain depth"})
	}
	for i := range c.rules {
		*r.steps--
		if *r.steps < 0 {
			panic(evalError{"too many rules"})
		}
		rule := &c.rules[i]
		if !r.match(rule, p, func(cd cond) tri {
			in := universe.intersect(r.srcSet(cd))
			switch {
			case in.empty():
				return triNo
			case in.equal(universe):
				return triYes
			}
			return triUnk
		}) {
			continue
		}
		for _, mo := range rule.marks {
			if mo.unknown {
				p.markUnk = true
			} else {
				p.mark = (p.mark &^ mo.mask) ^ mo.val
			}
		}
		switch rule.verdict {
		case vAccept:
			return natResult{}, true
		case vReturn:
			return natResult{}, false
		case vDNAT:
			return natResult{kind: vDNAT, addr: rule.dnat, port: rule.port, docker: tab.docker || c.name == "DOCKER"}, true
		case vRedirect:
			return natResult{kind: vRedirect, port: rule.port}, true
		case vJump, vGoto:
			sub := findChain(tab, rule.target)
			if sub == nil {
				panic(evalError{"chain " + clip(rule.target, 40)})
			}
			res, stop := r.natChain(tab, sub, universe, p, depth+1)
			if stop || rule.verdict == vGoto {
				return res, stop
			}
		case vUnknown:
			panic(evalError{rule.what})
		case vDrop:
			return natResult{kind: vDrop}, true
		}
	}
	return natResult{}, false
}

// hostView - что агент знает о сервере для анализа.
type hostView struct {
	public   []string // интерфейсы, через которые приходит интернет
	mesh     []string
	addrs    map[int][]netip.Addr // адреса публичных интерфейсов по семейству
	local    []netip.Addr         // все адреса сервера
	exclude  []netip.Prefix       // сети, откуда пакет из интернета не придет (мосты, свои адреса)
	ifaceNet map[string][]netip.Prefix
	known    bool // интерфейсы прочитаны
}

func (h *hostView) isLocal(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, x := range h.local {
		if x == a {
			return true
		}
	}
	return false
}

// oifFor - интерфейс, в подсети которого адрес (мост контейнеров).
func (h *hostView) oifFor(a netip.Addr) string {
	best, bits := "", -1
	for name, nets := range h.ifaceNet {
		for _, n := range nets {
			if n.Contains(a) && n.Bits() > bits {
				best, bits = name, n.Bits()
			}
		}
	}
	return best
}

// famResult - итог по одному семейству.
type famResult struct {
	acc       addrSet
	inputAcc  addrSet // для пути forward: что пропустил бы input (обход ufw)
	via       string  // "", docker, nat
	unknown   bool
	reason    string
	forwarded bool
}

func (a famResult) equal(b famResult) bool {
	return a.unknown == b.unknown && a.via == b.via && a.acc.equal(b.acc) && a.inputAcc.equal(b.inputAcc)
}

func unionResult(a, b famResult) famResult {
	if a.unknown {
		return a
	}
	if b.unknown {
		return b
	}
	out := famResult{acc: a.acc.union(b.acc), inputAcc: a.inputAcc.union(b.inputAcc), via: a.via,
		forwarded: a.forwarded || b.forwarded}
	if out.via == "" || (b.via != "" && !b.acc.empty() && a.acc.empty()) {
		out.via = b.via
	}
	return out
}

// stages - базовые цепочки семейства по этапам, в порядке приоритета.
type stages struct {
	pre, nat, input, forward []*fwBase
}

func buildStages(bases []*fwBase, fam int, h *hostView) stages {
	var st stages
	for _, b := range bases {
		if b.fam != 0 && b.fam != fam {
			continue
		}
		switch {
		case b.hook == "ingress":
			if b.dev != "" && h.known && !containsStr(h.public, b.dev) {
				continue
			}
			st.pre = append(st.pre, b)
		case b.hook == "prerouting" && b.kind == "filter":
			st.pre = append(st.pre, b)
		case b.hook == "prerouting" && b.kind == "nat":
			st.nat = append(st.nat, b)
		case b.hook == "input" && b.kind == "filter":
			st.input = append(st.input, b)
		case b.hook == "forward" && b.kind == "filter":
			st.forward = append(st.forward, b)
		}
	}
	for _, l := range [][]*fwBase{st.pre, st.nat, st.input, st.forward} {
		sort.SliceStable(l, func(i, j int) bool {
			if l[i].hook != l[j].hook {
				return l[i].hook == "ingress"
			}
			return l[i].prio < l[j].prio
		})
	}
	return st
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// evalOnce - один проход пакета при ответах prefix.
func (r *run) evalOnce(st stages, universe addrSet, base *pkt, h *hostView) famResult {
	p := base.clone()
	s := universe
	for _, b := range st.pre {
		s, _ = r.chain(b.tab, b.chain, s, p, 0)
	}
	var nat natResult
	for _, b := range st.nat {
		res, stop := r.natChain(b.tab, b.chain, universe, p, 0)
		if res.kind != vNone || stop {
			nat = res
			if res.kind != vNone {
				break
			}
		}
	}
	input := func(q *pkt, from addrSet) addrSet {
		for _, b := range st.input {
			from, _ = r.chain(b.tab, b.chain, from, q, 0)
		}
		return from
	}
	switch nat.kind {
	case vDNAT:
		if !h.isLocal(nat.addr) {
			q := p.clone()
			q.forward, q.local, q.dnat = true, false, true
			q.odst, q.odport = p.dst, p.dport
			q.dst = []netip.Addr{nat.addr}
			if nat.port > 0 {
				q.dport = nat.port
			}
			q.oif = h.oifFor(nat.addr)
			fs := s
			for _, b := range st.forward {
				fs, _ = r.chain(b.tab, b.chain, fs, q, 0)
			}
			via := "nat"
			if nat.docker {
				via = "docker"
			}
			// что сделал бы input без DNAT: обходит ли проброс фаервол сервера
			return famResult{acc: fs, inputAcc: input(p.clone(), s), via: via, forwarded: true}
		}
		p.dnat = true
		p.odport = p.dport
		if nat.port > 0 {
			p.dport = nat.port
		}
	case vRedirect:
		p.dnat = true
		p.odport = p.dport
		if nat.port > 0 {
			p.dport = nat.port
		}
	case vDrop:
		return famResult{}
	}
	return famResult{acc: input(p, s)}
}

// explore перебирает ответы на неопределенные условия.
func explore(st stages, universe addrSet, base *pkt, h *hostView, fam int, steps *int, budget *int,
	prefix []bool) famResult {
	*budget--
	if *budget < 0 {
		return famResult{unknown: true, reason: "too many branches"}
	}
	r := &run{prefix: prefix, steps: steps, fam: fam}
	res, need, failed := func() (res famResult, need *choice, failed string) {
		defer func() {
			if x := recover(); x != nil {
				if x == errNeedChoice {
					need = r.need
					return
				}
				if e, ok := x.(evalError); ok {
					failed = e.what
					return
				}
				panic(x)
			}
		}()
		return r.evalOnce(st, universe, base, h), nil, ""
	}()
	if failed != "" {
		return famResult{unknown: true, reason: failed}
	}
	if need == nil {
		return res
	}
	a := explore(st, universe, base, h, fam, steps, budget, append(append([]bool{}, prefix...), true))
	b := explore(st, universe, base, h, fam, steps, budget, append(append([]bool{}, prefix...), false))
	if need.kind == triAny {
		return unionResult(a, b)
	}
	if a.unknown {
		return a
	}
	if b.unknown {
		return b
	}
	if a.equal(b) {
		return a
	}
	return famResult{unknown: true, reason: need.what}
}
