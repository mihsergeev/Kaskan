//go:build linux

package main

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// Разбор `nft -j list ruleset` в общее представление (fweval.go). Таблицы iptables-nft
// (ip/ip6 filter, nat и т. п.) берутся из iptables-save: там правила читаются без
// xt-расширений. Комментарии правил не сохраняются.

type nftParsed struct {
	tables map[string]*fwTable // "family name"
	bases  []*fwBase
}

type nftObj = map[string]json.RawMessage

type nftParser struct {
	sets map[string][]json.RawMessage // "family table name" -> элементы
	maps map[string][]json.RawMessage
}

func nftFam(f string) int {
	switch f {
	case "ip":
		return 4
	case "ip6":
		return 6
	}
	return 0
}

// parseNftRules разбирает правила; skip - таблицы, которые читаются из iptables-save.
func parseNftRules(data []byte, skip func(family, table string) bool) (*nftParsed, error) {
	var doc struct {
		Nftables []nftObj `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	res := &nftParsed{tables: map[string]*fwTable{}}
	np := &nftParser{sets: map[string][]json.RawMessage{}, maps: map[string][]json.RawMessage{}}
	dormant := map[string]bool{}
	type head struct {
		Family string            `json:"family"`
		Table  string            `json:"table"`
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		Hook   string            `json:"hook"`
		Prio   json.RawMessage   `json:"prio"`
		Policy string            `json:"policy"`
		Dev    json.RawMessage   `json:"dev"`
		Flags  json.RawMessage   `json:"flags"`
		Elem   []json.RawMessage `json:"elem"`
		Chain  string            `json:"chain"`
		Expr   []json.RawMessage `json:"expr"`
	}
	ok := func(fam string) bool { return fam == "ip" || fam == "ip6" || fam == "inet" || fam == "netdev" }
	for _, item := range doc.Nftables {
		for kind, raw := range item {
			var h head
			if kind != "table" && kind != "set" && kind != "map" && kind != "chain" {
				continue
			}
			if json.Unmarshal(raw, &h) != nil || !ok(h.Family) {
				continue
			}
			switch kind {
			case "table":
				if strings.Contains(string(h.Flags), "dormant") {
					dormant[h.Family+" "+h.Name] = true
				}
			case "set":
				np.sets[h.Family+" "+h.Table+" "+h.Name] = h.Elem
			case "map":
				np.maps[h.Family+" "+h.Table+" "+h.Name] = h.Elem
			case "chain":
				key := h.Family + " " + h.Table
				if dormant[key] || (skip != nil && skip(h.Family, h.Table)) {
					continue
				}
				t := res.tables[key]
				if t == nil {
					t = &fwTable{name: h.Table, family: h.Family, source: "nft", docker: strings.Contains(h.Table, "docker"),
						chains: map[string]*fwChain{}}
					res.tables[key] = t
				}
				c := &fwChain{name: h.Name}
				if h.Hook != "" {
					c.base, c.drop = true, h.Policy == "drop"
					prio, _ := strconv.Atoi(strings.Trim(string(h.Prio), `"`))
					dev := ""
					_ = json.Unmarshal(h.Dev, &dev)
					res.bases = append(res.bases, &fwBase{hook: h.Hook, kind: h.Type, prio: prio, fam: nftFam(h.Family),
						dev: dev, chain: c, tab: t})
				}
				t.chains[h.Name] = c
			}
		}
	}
	for _, item := range doc.Nftables {
		raw, isRule := item["rule"]
		if !isRule {
			continue
		}
		var h head
		if json.Unmarshal(raw, &h) != nil {
			continue
		}
		t := res.tables[h.Family+" "+h.Table]
		if t == nil {
			continue
		}
		c := t.chains[h.Chain]
		if c == nil {
			continue
		}
		c.rules = append(c.rules, np.rule(h.Family, h.Table, h.Expr)...)
		c.count++
	}
	return res, nil
}

func one(raw json.RawMessage) (string, json.RawMessage) {
	var o nftObj
	if json.Unmarshal(raw, &o) != nil {
		return "", nil
	}
	for k, v := range o {
		return k, v
	}
	return "", nil
}

// elems - элементы правой части: значение, анонимное или именованное множество.
func (np *nftParser) elems(fam, table string, right json.RawMessage) ([]json.RawMessage, bool) {
	var s string
	if json.Unmarshal(right, &s) == nil && strings.HasPrefix(s, "@") {
		e, ok := np.sets[fam+" "+table+" "+s[1:]]
		return unwrapElems(e), ok
	}
	if k, v := one(right); k == "set" {
		var list []json.RawMessage
		if json.Unmarshal(v, &list) != nil {
			return nil, false
		}
		return unwrapElems(list), true
	}
	var list []json.RawMessage
	if len(right) > 0 && right[0] == '[' && json.Unmarshal(right, &list) == nil {
		return unwrapElems(list), true
	}
	return []json.RawMessage{right}, true
}

func unwrapElems(in []json.RawMessage) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(in))
	for _, e := range in {
		if k, v := one(e); k == "elem" {
			var w struct {
				Val json.RawMessage `json:"val"`
			}
			if json.Unmarshal(v, &w) == nil && len(w.Val) > 0 {
				out = append(out, w.Val)
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

func elemPrefixes(list []json.RawMessage) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	for _, e := range list {
		var s string
		if json.Unmarshal(e, &s) == nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, false
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		k, v := one(e)
		switch k {
		case "prefix":
			var p struct {
				Addr string `json:"addr"`
				Len  int    `json:"len"`
			}
			if json.Unmarshal(v, &p) != nil {
				return nil, false
			}
			pp, err := netip.ParsePrefix(p.Addr + "/" + strconv.Itoa(p.Len))
			if err != nil {
				return nil, false
			}
			out = append(out, pp)
		case "range":
			var r []string
			if json.Unmarshal(v, &r) != nil || len(r) != 2 {
				return nil, false
			}
			a, err1 := netip.ParseAddr(r[0])
			b, err2 := netip.ParseAddr(r[1])
			if err1 != nil || err2 != nil {
				return nil, false
			}
			out = append(out, rangePrefixes(a, b)...)
		default:
			return nil, false
		}
	}
	return out, true
}

var serviceNames = map[string]int{"ssh": 22, "http": 80, "https": 443, "domain": 53, "smtp": 25, "ftp": 21,
	"telnet": 23, "submission": 587, "imap": 143, "imaps": 993, "pop3": 110, "pop3s": 995, "ntp": 123,
	"snmp": 161, "ldap": 389, "mysql": 3306, "postgresql": 5432, "http-alt": 8080, "smtps": 465, "bootps": 67,
	"bootpc": 68, "microsoft-ds": 445, "netbios-ssn": 139, "rsync": 873, "ms-wbt-server": 3389}

type numRange struct{ lo, hi int }

func elemNums(list []json.RawMessage) ([]numRange, bool) {
	var out []numRange
	num := func(e json.RawMessage) (int, bool) {
		var n int
		if json.Unmarshal(e, &n) == nil {
			return n, true
		}
		var s string
		if json.Unmarshal(e, &s) == nil {
			if v, err := strconv.Atoi(s); err == nil {
				return v, true
			}
			v, ok := serviceNames[s]
			return v, ok
		}
		return 0, false
	}
	for _, e := range list {
		if k, v := one(e); k == "range" {
			var r []json.RawMessage
			if json.Unmarshal(v, &r) != nil || len(r) != 2 {
				return nil, false
			}
			a, ok1 := num(r[0])
			b, ok2 := num(r[1])
			if !ok1 || !ok2 {
				return nil, false
			}
			out = append(out, numRange{a, b})
			continue
		}
		n, ok := num(e)
		if !ok {
			return nil, false
		}
		out = append(out, numRange{n, n})
	}
	return out, true
}

func elemStrings(list []json.RawMessage) []string {
	var out []string
	for _, e := range list {
		var s string
		if json.Unmarshal(e, &s) == nil {
			out = append(out, s)
			continue
		}
		var n int
		if json.Unmarshal(e, &n) == nil {
			out = append(out, strconv.Itoa(n))
		}
	}
	return out
}

func numOp(op string, v int, rs []numRange) bool {
	for _, r := range rs {
		switch op {
		case "<":
			if v < r.lo {
				return true
			}
		case ">":
			if v > r.hi {
				return true
			}
		case "<=":
			if v <= r.hi {
				return true
			}
		case ">=":
			if v >= r.lo {
				return true
			}
		default:
			if v >= r.lo && v <= r.hi {
				return true
			}
		}
	}
	return false
}

func l4name(s string) string {
	switch s {
	case "6":
		return "tcp"
	case "17":
		return "udp"
	}
	return strings.ToLower(s)
}

func unkCond(what string) []cond { return []cond{{test: constTest(triUnk), what: clip(what, 60)}} }

func anyCond() []cond { return []cond{{test: constTest(triAny)}} }

func famGate(f int) cond { return cond{test: func(p *pkt) tri { return triBool(p.fam == f) }} }

func protoGate(protos ...string) cond {
	return cond{test: func(p *pkt) tri {
		for _, x := range protos {
			if x == p.proto {
				return triYes
			}
		}
		return triNo
	}}
}

// match - условия выражения match. Отрицание (!=) ставится на последнее условие.
func (np *nftParser) match(fam, table string, left json.RawMessage, op string, right json.RawMessage) []cond {
	neg := op == "!="
	finish := func(gates []cond, c cond) []cond {
		c.neg = neg
		return append(gates, c)
	}
	list, ok := np.elems(fam, table, right)
	if !ok {
		return unkCond("set " + string(right))
	}
	lk, lv := one(left)
	switch lk {
	case "payload":
		var pl struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		}
		if json.Unmarshal(lv, &pl) != nil || pl.Protocol == "" {
			return anyCond() // сырое смещение в пакете
		}
		switch pl.Protocol {
		case "ip", "ip6":
			gate := famGate(4)
			if pl.Protocol == "ip6" {
				gate = famGate(6)
			}
			switch pl.Field {
			case "saddr":
				ps, ok := elemPrefixes(list)
				if !ok {
					return unkCond("saddr")
				}
				var named string
				isSet := json.Unmarshal(right, &named) == nil && strings.HasPrefix(named, "@")
				return finish([]cond{gate}, cond{isSrc: true, src: ps, set: isSet})
			case "daddr":
				ps, ok := elemPrefixes(list)
				if !ok {
					return unkCond("daddr")
				}
				return finish([]cond{gate}, cond{test: func(p *pkt) tri { return addrsIn(p.dst, ps) }, what: "daddr"})
			case "protocol", "nexthdr":
				names := elemStrings(list)
				return finish([]cond{gate}, cond{test: func(p *pkt) tri {
					for _, n := range names {
						if l4name(n) == p.proto {
							return triYes
						}
					}
					return triNo
				}})
			}
			return []cond{gate, {test: constTest(triAny)}}
		case "tcp", "udp", "sctp", "dccp", "udplite", "th":
			gate := protoGate(pl.Protocol)
			if pl.Protocol == "th" {
				gate = protoGate("tcp", "udp", "sctp", "dccp", "udplite")
			}
			if pl.Field == "dport" {
				rs, ok := elemNums(list)
				if !ok {
					return unkCond("dport")
				}
				return finish([]cond{gate}, cond{test: func(p *pkt) tri { return triBool(numOp(op, p.dport, rs)) }})
			}
			return []cond{gate, {test: constTest(triAny)}}
		case "icmp", "icmpv6", "igmp", "esp", "ah", "comp", "gre":
			return []cond{{test: constTest(triNo)}}
		}
		return unkCond("payload " + pl.Protocol)
	case "meta":
		var m struct {
			Key string `json:"key"`
		}
		_ = json.Unmarshal(lv, &m)
		switch m.Key {
		case "iifname", "iif":
			pats := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri { return ifacesIn(p.iif, pats) },
				what: "iifname " + strings.Join(pats, ",")})
		case "oifname", "oif":
			pats := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri { return oifIn(p, pats) }, what: "oifname"})
		case "l4proto":
			names := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri {
				for _, n := range names {
					if l4name(n) == p.proto {
						return triYes
					}
				}
				return triNo
			}})
		case "nfproto", "protocol":
			names := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri {
				for _, n := range names {
					if (p.fam == 4 && (n == "ipv4" || n == "ip")) || (p.fam == 6 && (n == "ipv6" || n == "ip6")) {
						return triYes
					}
				}
				return triNo
			}})
		case "mark":
			rs, ok := elemNums(list)
			if !ok || len(rs) != 1 || rs[0].lo != rs[0].hi {
				return unkCond("meta mark")
			}
			v := uint32(rs[0].lo)
			return finish(nil, cond{test: func(p *pkt) tri { return markTest(p, v, 0xffffffff) }, what: "meta mark"})
		case "pkttype":
			names := elemStrings(list)
			return finish(nil, cond{test: constTest(triBool(containsStr(names, "host") || containsStr(names, "unicast")))})
		case "length", "random", "priority", "cpu":
			return anyCond()
		}
		return unkCond("meta " + m.Key)
	case "ct":
		var c struct {
			Key string `json:"key"`
			Dir string `json:"dir"`
		}
		_ = json.Unmarshal(lv, &c)
		switch c.Key {
		case "state":
			states := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri { return ctStates(p, states) }})
		case "status":
			names := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri { return triBool(p.dnat && containsStr(names, "dnat")) }})
		case "direction":
			return finish(nil, cond{test: constTest(triBool(containsStr(elemStrings(list), "original")))})
		case "mark":
			rs, ok := elemNums(list)
			if !ok {
				return unkCond("ct mark")
			}
			return finish(nil, cond{test: constTest(triBool(numOp("==", 0, rs)))})
		case "l3proto", "protocol":
			names := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri {
				for _, n := range names {
					if l4name(n) == p.proto || (p.fam == 4 && n == "ipv4") || (p.fam == 6 && n == "ipv6") {
						return triYes
					}
				}
				return triNo
			}})
		case "proto-dst":
			rs, ok := elemNums(list)
			if !ok {
				return unkCond("ct proto-dst")
			}
			return finish(nil, cond{test: func(p *pkt) tri {
				port := p.dport
				if p.dnat && c.Dir != "reply" {
					port = p.odport
				}
				return triBool(numOp(op, port, rs))
			}})
		case "daddr", "ip daddr", "ip6 daddr":
			ps, ok := elemPrefixes(list)
			if !ok || c.Dir == "reply" {
				return unkCond("ct daddr")
			}
			return finish(nil, cond{test: func(p *pkt) tri {
				if p.dnat {
					return addrsIn(p.odst, ps)
				}
				return addrsIn(p.dst, ps)
			}, what: "ct daddr"})
		case "saddr", "ip saddr", "ip6 saddr":
			ps, ok := elemPrefixes(list)
			if !ok || c.Dir == "reply" {
				return unkCond("ct saddr")
			}
			return finish(nil, cond{isSrc: true, src: ps})
		case "zone":
			rs, ok := elemNums(list)
			return finish(nil, cond{test: constTest(triBool(ok && numOp("==", 0, rs)))})
		case "proto-src":
			return anyCond()
		}
		return unkCond("ct " + c.Key)
	case "fib":
		var f struct {
			Result string   `json:"result"`
			Flags  []string `json:"flags"`
		}
		_ = json.Unmarshal(lv, &f)
		if f.Result == "type" && containsStr(f.Flags, "daddr") {
			names := elemStrings(list)
			return finish(nil, cond{test: func(p *pkt) tri {
				return triBool((containsStr(names, "local") && p.local) || containsStr(names, "unicast"))
			}})
		}
		if (f.Result == "oif" || f.Result == "oifname") && containsStr(f.Flags, "saddr") {
			// обратный путь к источнику из интернета есть (маршрут по умолчанию)
			var b bool
			if json.Unmarshal(right, &b) == nil {
				return finish(nil, cond{test: constTest(triBool(b))})
			}
		}
		return unkCond("fib")
	case "&":
		var args []json.RawMessage
		if json.Unmarshal(lv, &args) != nil || len(args) != 2 {
			return unkCond("bitwise")
		}
		ik, iv := one(args[0])
		var mask uint32
		var m64 int64
		if json.Unmarshal(args[1], &m64) == nil {
			mask = uint32(m64)
		}
		rs, ok := elemNums(list)
		if ik == "meta" && strings.Contains(string(iv), `"mark"`) && ok && len(rs) == 1 {
			v := uint32(rs[0].lo)
			return finish(nil, cond{test: func(p *pkt) tri { return markTest(p, v, mask) }, what: "meta mark"})
		}
		if ik == "ct" && strings.Contains(string(iv), `"mark"`) && ok && len(rs) == 1 {
			return finish(nil, cond{test: constTest(triBool(uint32(rs[0].lo) == 0))})
		}
		if ik == "payload" {
			var pl struct {
				Protocol string `json:"protocol"`
			}
			_ = json.Unmarshal(iv, &pl)
			switch pl.Protocol {
			case "tcp", "udp":
				return []cond{protoGate(pl.Protocol), {test: constTest(triAny)}}
			case "ip":
				return []cond{famGate(4), {test: constTest(triAny)}}
			case "ip6":
				return []cond{famGate(6), {test: constTest(triAny)}}
			}
			return anyCond()
		}
		return unkCond("bitwise " + ik)
	case "exthdr", "tcp option", "ip option", "numgen", "jhash", "symhash", "sctp chunk":
		return anyCond()
	case "ipsec":
		return []cond{{test: constTest(triNo)}}
	}
	return unkCond(lk)
}

// verdictOf - вердикт объекта {"accept": null}, {"jump": {"target": "x"}}.
func verdictOf(raw json.RawMessage) (verdict, string, bool) {
	k, v := one(raw)
	switch k {
	case "accept":
		return vAccept, "", true
	case "drop", "reject":
		return vDrop, "", true
	case "return":
		return vReturn, "", true
	case "continue":
		return vNone, "", true
	case "jump", "goto":
		var t struct {
			Target string `json:"target"`
		}
		_ = json.Unmarshal(v, &t)
		if k == "jump" {
			return vJump, t.Target, true
		}
		return vGoto, t.Target, true
	case "queue":
		return vUnknown, "queue", true
	}
	return vNone, "", false
}

// rule переводит выражения правила; vmap разворачивается в правила по элементам.
func (np *nftParser) rule(fam, table string, exprs []json.RawMessage) []fwRule {
	var r fwRule
	for _, e := range exprs {
		k, v := one(e)
		switch k {
		case "match":
			var m struct {
				Op    string          `json:"op"`
				Left  json.RawMessage `json:"left"`
				Right json.RawMessage `json:"right"`
			}
			if json.Unmarshal(v, &m) != nil {
				return []fwRule{{verdict: vUnknown, what: "match"}}
			}
			r.conds = append(r.conds, np.match(fam, table, m.Left, m.Op, m.Right)...)
		case "counter", "log", "meter", "set", "notrack", "ct helper", "dup", "flow", "secmark", "snat",
			"masquerade", "ct timeout", "ct expectation", "synproxy", "last", "comment":
		case "limit":
			var l struct {
				Inv bool `json:"inv"`
			}
			_ = json.Unmarshal(v, &l)
			if l.Inv { // limit rate over: первое соединение не превышает
				r.conds = append(r.conds, cond{test: constTest(triNo)})
			}
		case "quota", "ct count":
			var q struct {
				Inv bool `json:"inv"`
			}
			_ = json.Unmarshal(v, &q)
			if q.Inv {
				r.conds = append(r.conds, cond{test: constTest(triNo)})
			}
		case "mangle":
			var mg struct {
				Key   json.RawMessage `json:"key"`
				Value json.RawMessage `json:"value"`
			}
			_ = json.Unmarshal(v, &mg)
			if mk, mv := one(mg.Key); mk == "meta" && strings.Contains(string(mv), `"mark"`) {
				var n int64
				if json.Unmarshal(mg.Value, &n) == nil {
					r.marks = append(r.marks, markOp{mask: 0xffffffff, val: uint32(n)})
				} else {
					r.marks = append(r.marks, markOp{unknown: true})
				}
			}
		case "xt":
			var x struct {
				Type string `json:"type"`
				Name string `json:"name"`
			}
			_ = json.Unmarshal(v, &x)
			switch {
			case x.Type == "match" && (x.Name == "comment" || x.Name == "limit" || x.Name == "nfacct"):
			case x.Type == "match":
				r.conds = append(r.conds, unkCond("xt "+x.Name)...)
			case x.Name == "MARK" || x.Name == "CONNMARK":
				r.marks = append(r.marks, markOp{unknown: true})
			case x.Name == "LOG" || x.Name == "NFLOG" || x.Name == "comment":
			case x.Name == "REJECT":
				r.verdict = vDrop
				return []fwRule{r}
			default:
				r.verdict, r.what = vUnknown, "xt "+clip(x.Name, 20)
				return []fwRule{r}
			}
		case "dnat":
			var d struct {
				Addr json.RawMessage `json:"addr"`
				Port json.RawMessage `json:"port"`
			}
			_ = json.Unmarshal(v, &d)
			var addr string
			if json.Unmarshal(d.Addr, &addr) != nil {
				r.verdict, r.what = vUnknown, "dnat map"
				return []fwRule{r}
			}
			a, err := netip.ParseAddr(addr)
			if err != nil {
				r.verdict, r.what = vUnknown, "dnat"
				return []fwRule{r}
			}
			r.verdict, r.dnat = vDNAT, a.Unmap()
			if len(d.Port) > 0 && json.Unmarshal(d.Port, &r.port) != nil {
				r.verdict, r.what = vUnknown, "dnat port"
			}
			return []fwRule{r}
		case "redirect":
			var d struct {
				Port int `json:"port"`
			}
			_ = json.Unmarshal(v, &d)
			r.verdict, r.port = vRedirect, d.Port
			return []fwRule{r}
		case "tproxy", "fwd", "queue":
			r.verdict, r.what = vUnknown, k
			return []fwRule{r}
		case "vmap":
			var vm struct {
				Key  json.RawMessage `json:"key"`
				Data json.RawMessage `json:"data"`
			}
			_ = json.Unmarshal(v, &vm)
			var pairs []json.RawMessage
			var name string
			if json.Unmarshal(vm.Data, &name) == nil && strings.HasPrefix(name, "@") {
				m, ok := np.maps[fam+" "+table+" "+name[1:]]
				if !ok {
					r.verdict, r.what = vUnknown, "vmap"
					return []fwRule{r}
				}
				pairs = unwrapElems(m)
			} else if dk, dv := one(vm.Data); dk == "set" {
				_ = json.Unmarshal(dv, &pairs)
			}
			var out []fwRule
			for _, pr := range pairs {
				var kv []json.RawMessage
				if json.Unmarshal(pr, &kv) != nil || len(kv) != 2 {
					continue
				}
				vd, target, ok := verdictOf(kv[1])
				if !ok {
					continue
				}
				sub := fwRule{conds: append(append([]cond{}, r.conds...),
					np.match(fam, table, vm.Key, "==", kv[0])...), marks: r.marks, verdict: vd, target: target}
				out = append(out, sub)
			}
			return out
		default:
			if vd, target, ok := verdictOf(e); ok {
				r.verdict, r.target = vd, target
				if vd == vUnknown {
					r.what = k
				}
				return []fwRule{r}
			}
			// неизвестное выражение: если это условие, исход не ясен
			r.conds = append(r.conds, unkCond(k)...)
		}
	}
	return []fwRule{r}
}
