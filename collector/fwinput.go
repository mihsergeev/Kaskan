//go:build linux

package main

import (
	"sort"
	"strconv"
	"strings"
)

// Фильтрует ли фаервол входящие соединения: все базовые цепочки с hook input
// (каждая таблица nftables, iptables-nft, iptables-legacy), IPv4 и IPv6 отдельно.
// Новое соединение на произвольный порт проходит каждую такую цепочку: accept
// заканчивает только ее, drop в любой - окончательный. Поэтому сервер фильтрует
// входящие, если хотя бы одна цепочка семейства отбрасывает такое соединение:
// политикой drop или безусловным drop/reject, до которого не встретилось
// безусловного accept. Условные правила (порт, источник, ipset, интерфейс) -
// это и есть исключения из фильтра, их разбирает итог по портам (firewall.go).

const (
	maxInputChains = 16
	maxInputErrors = 8
	inputSteps     = 20000
)

// FirewallInput - итог по входящим. V4/V6: filtered - хотя бы одна цепочка
// отбрасывает новое соединение; open - все пропускают; unknown - часть правил не
// прочитать, а прочитанные не фильтруют; none - у сервера нет адресов семейства.
type FirewallInput struct {
	V4     string          `json:"v4"`
	V6     string          `json:"v6"`
	Chains []FirewallChain `json:"chains"`
	Errors []string        `json:"errors,omitempty"`
}

// FirewallChain - базовая цепочка hook input.
type FirewallChain struct {
	Source string `json:"source"` // nftables | iptables-nft | iptables-legacy
	Family string `json:"family"` // ip | ip6 | inet
	Table  string `json:"table"`
	Chain  string `json:"chain"`
	Policy string `json:"policy"` // accept | drop
	Rules  int    `json:"rules"`  // правил в самой цепочке
	// правил с ipset или именованным множеством nft (не блокировки) в цепочке и вызываемых
	Sets int `json:"sets,omitempty"`
	// чем кончается новое соединение: drop_policy | drop_rule | accept | unknown;
	// "" - цепочка не для этого семейства
	V4 string `json:"v4,omitempty"`
	V6 string `json:"v6,omitempty"`
}

// unconditional - правило срабатывает для любого нового TCP-соединения на
// произвольный порт с любого адреса.
func unconditional(r *fwRule, p *pkt) bool {
	for _, cd := range r.conds {
		if cd.isSrc || cd.test == nil {
			return false
		}
		t := cd.test(p)
		if cd.neg {
			t = t.not()
		}
		if t != triYes {
			return false
		}
	}
	return true
}

// walkInput идет по цепочке только безусловными правилами. vNone - дошли до конца,
// vReturn - return или конец цепочки после goto (решает политика вызвавшей базовой),
// vUnknown - цепочки нет или правил слишком много.
func walkInput(tab *fwTable, c *fwChain, p *pkt, depth int, steps *int) verdict {
	if depth > maxChainDepth {
		return vUnknown
	}
	for i := range c.rules {
		*steps--
		if *steps < 0 {
			return vUnknown
		}
		r := &c.rules[i]
		if !unconditional(r, p) {
			continue
		}
		switch r.verdict {
		case vAccept, vDNAT, vRedirect:
			return vAccept
		case vDrop, vReturn:
			return r.verdict
		case vUnknown:
			// очередь, TPROXY, расширение xt, которое nft показывает как {"xt": null}
			// (условие или цель - не видно): обычно это частное правило, не «принять
			// все»; решение остается за остальными правилами и политикой
			continue
		case vJump, vGoto:
			sub := findChain(tab, r.target)
			if sub == nil {
				return vUnknown
			}
			if v := walkInput(tab, sub, p, depth+1, steps); v != vNone && v != vReturn {
				return v
			}
			if r.verdict == vGoto {
				return vReturn
			}
		}
	}
	return vNone
}

// inputVerdict - чем кончается новое соединение семейства fam в базовой цепочке.
func inputVerdict(b *fwBase, fam int) string {
	steps := inputSteps
	switch walkInput(b.tab, b.chain, &pkt{fam: fam, proto: "tcp", local: true}, 0, &steps) {
	case vAccept:
		return "accept"
	case vDrop:
		return "drop_rule"
	case vUnknown:
		return "unknown"
	}
	if b.chain.drop {
		return "drop_policy"
	}
	return "accept"
}

// setRules - правила с белыми списками (ipset, множество nft) в цепочке и вызываемых из нее.
func setRules(tab *fwTable, c *fwChain, seen map[*fwChain]bool) int {
	if c == nil || seen[c] || len(seen) > 256 {
		return 0
	}
	seen[c] = true
	n := 0
	for i := range c.rules {
		r := &c.rules[i]
		if r.verdict != vDrop {
			for _, cd := range r.conds {
				if cd.set && !cd.neg {
					n++
					break
				}
			}
		}
		if r.verdict == vJump || r.verdict == vGoto {
			n += setRules(tab, findChain(tab, r.target), seen)
		}
	}
	return n
}

func legacyKey(fam int) string { return strconv.Itoa(fam) + "legacy" }

func inputSource(b *fwBase) string {
	switch b.tab.source {
	case "iptables":
		return "iptables-nft"
	case "iptables-legacy":
		return "iptables-legacy"
	}
	// таблица iptables-nft, если iptables-nft-save не прочитался
	if (b.tab.family == "ip" || b.tab.family == "ip6") && b.chain.name == "INPUT" && iptBases[b.tab.name] != nil {
		return "iptables-nft"
	}
	return "nftables"
}

// inputSummary собирает итог по входящим из разобранных правил.
func inputSummary(rules *fwRules, raw *fwRaw, h *hostView) *FirewallInput {
	in := &FirewallInput{Chains: []FirewallChain{}}
	var bases []*fwBase
	seen := map[*fwBase]bool{}
	for _, fam := range []int{4, 6} {
		for _, b := range rules.bases[fam] {
			if b.hook != "input" || b.kind != "filter" || b.chain == nil || b.tab == nil || seen[b] {
				continue
			}
			// пустые цепочки mangle/security с политикой accept в iptables - шум
			if b.tab.source != "nft" && b.tab.name != "filter" && !b.chain.drop && b.chain.count == 0 {
				continue
			}
			seen[b] = true
			bases = append(bases, b)
		}
	}
	sort.SliceStable(bases, func(i, j int) bool { return bases[i].prio < bases[j].prio })
	state := map[int]string{}
	for _, b := range bases {
		fc := FirewallChain{Source: inputSource(b), Family: clip(b.tab.family, 8), Table: clip(b.tab.name, 64),
			Chain: clip(b.chain.name, 64), Policy: "accept", Rules: b.chain.count,
			Sets: setRules(b.tab, b.chain, map[*fwChain]bool{})}
		if b.chain.drop {
			fc.Policy = "drop"
		}
		for _, fam := range []int{4, 6} {
			if b.fam != 0 && b.fam != fam {
				continue
			}
			v := inputVerdict(b, fam)
			if fam == 4 {
				fc.V4 = v
			} else {
				fc.V6 = v
			}
			switch {
			case strings.HasPrefix(v, "drop"):
				state[fam] = "filtered"
			case v == "unknown" && state[fam] == "":
				state[fam] = "unknown"
			}
		}
		if len(in.Chains) < maxInputChains {
			in.Chains = append(in.Chains, fc)
		}
	}
	for _, fam := range []int{4, 6} {
		st := state[fam]
		if st == "" {
			st = "open"
			if _, bad := rules.unknown[fam]; bad {
				st = "unknown"
			}
		}
		if st != "filtered" && h != nil && h.known && len(h.public) > 0 && len(h.addrs[fam]) == 0 {
			st = "none"
		}
		if fam == 4 {
			in.V4 = st
		} else {
			in.V6 = st
		}
	}
	// что не прочитано: точные ошибки, без них - причина из buildRules
	addErr := func(s string) {
		if len(in.Errors) < maxInputErrors && !containsStr(in.Errors, s) {
			in.Errors = append(in.Errors, clip(s, 200))
		}
	}
	if raw != nil {
		if raw.nftErr != "" {
			addErr("nft: " + raw.nftErr)
		}
		keys := make([]string, 0, len(raw.iptErr))
		for k := range raw.iptErr {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		names := map[string]string{"4": "iptables-nft", "6": "ip6tables-nft", "4legacy": "iptables-legacy",
			"6legacy": "ip6tables-legacy"}
		for _, k := range keys {
			addErr(names[k] + ": " + raw.iptErr[k])
		}
	}
	// причины из buildRules, которые не повторяют ошибки выше
	for _, fam := range []int{4, 6} {
		why, bad := rules.unknown[fam]
		if !bad || raw != nil && (raw.nftErr != "" && strings.HasPrefix(why, "nft: ") ||
			raw.iptErr[legacyKey(fam)] != "" && strings.Contains(why, "iptables-legacy") ||
			raw.iptErr[strconv.Itoa(fam)] != "" && why == clip(raw.iptErr[strconv.Itoa(fam)], 100)) {
			continue
		}
		addErr(map[int]string{4: "IPv4", 6: "IPv6"}[fam] + ": " + why)
	}
	return in
}

// applyInput дополняет старые поля сводки итогом по входящим: панель до этой
// версии решает по active и input_policy.
func applyInput(fw *Firewall) {
	in := fw.Input
	if in == nil {
		return
	}
	if in.V4 == "filtered" || (in.V4 == "none" && in.V6 == "filtered") {
		fw.Active = true
		if fw.InputPolicy != "drop" && fw.InputPolicy != "reject" {
			for _, c := range in.Chains {
				if c.V4 == "drop_policy" || (in.V4 == "none" && c.V6 == "drop_policy") {
					fw.InputPolicy = "drop"
					break
				}
			}
		}
	}
}
