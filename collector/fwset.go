//go:build linux

package main

import (
	"math"
	"net/netip"
	"sort"
)

// Множество адресов одного семейства: отсортированные непересекающиеся диапазоны.
// Им фаервол-анализ (firewall.go) отслеживает, с каких адресов источника пакет
// еще идет по цепочке, а с каких уже принят или отброшен.

type addrRange struct{ lo, hi netip.Addr }

type addrSet []addrRange

func famAll(fam int) addrSet {
	if fam == 4 {
		return addrSet{{netip.AddrFrom4([4]byte{}), netip.AddrFrom4([4]byte{255, 255, 255, 255})}}
	}
	var hi [16]byte
	for i := range hi {
		hi[i] = 0xff
	}
	return addrSet{{netip.AddrFrom16([16]byte{}), netip.AddrFrom16(hi)}}
}

func addrFam(a netip.Addr) int {
	if a.Unmap().Is4() {
		return 4
	}
	return 6
}

// lastAddr - последний адрес подсети.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// setOf - множество из подсетей нужного семейства (чужие пропускаются).
func setOf(fam int, ps ...netip.Prefix) addrSet {
	var s addrSet
	for _, p := range ps {
		p = netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), p.Addr().Unmap().BitLen()))
		if !p.IsValid() || addrFam(p.Addr()) != fam {
			continue
		}
		s = append(s, addrRange{p.Masked().Addr(), lastAddr(p)})
	}
	return s.norm()
}

func rangeSet(fam int, lo, hi netip.Addr) addrSet {
	lo, hi = lo.Unmap(), hi.Unmap()
	if addrFam(lo) != fam || addrFam(hi) != fam || hi.Less(lo) {
		return nil
	}
	return addrSet{{lo, hi}}
}

func (s addrSet) norm() addrSet {
	if len(s) < 2 {
		return s
	}
	sort.Slice(s, func(i, j int) bool { return s[i].lo.Less(s[j].lo) })
	out := addrSet{s[0]}
	for _, r := range s[1:] {
		last := &out[len(out)-1]
		next := last.hi.Next()
		if !next.IsValid() || !next.Less(r.lo) { // пересекаются или соседние
			if last.hi.Less(r.hi) {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s addrSet) empty() bool { return len(s) == 0 }

func (s addrSet) union(o addrSet) addrSet {
	if len(o) == 0 {
		return s
	}
	if len(s) == 0 {
		return o
	}
	out := make(addrSet, 0, len(s)+len(o))
	out = append(out, s...)
	out = append(out, o...)
	return out.norm()
}

func maxAddr(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return b
	}
	return a
}

func minAddr(a, b netip.Addr) netip.Addr {
	if a.Less(b) {
		return a
	}
	return b
}

func (s addrSet) intersect(o addrSet) addrSet {
	var out addrSet
	i, j := 0, 0
	for i < len(s) && j < len(o) {
		lo, hi := maxAddr(s[i].lo, o[j].lo), minAddr(s[i].hi, o[j].hi)
		if !hi.Less(lo) {
			out = append(out, addrRange{lo, hi})
		}
		if s[i].hi.Less(o[j].hi) {
			i++
		} else {
			j++
		}
	}
	return out
}

func (s addrSet) complement(fam int) addrSet {
	all := famAll(fam)[0]
	var out addrSet
	cur := all.lo
	for _, r := range s {
		if cur.Less(r.lo) {
			out = append(out, addrRange{cur, r.lo.Prev()})
		}
		cur = r.hi.Next()
		if !cur.IsValid() {
			return out
		}
	}
	out = append(out, addrRange{cur, all.hi})
	return out
}

func (s addrSet) minus(o addrSet, fam int) addrSet {
	if len(o) == 0 || len(s) == 0 {
		return s
	}
	return s.intersect(o.complement(fam))
}

func (s addrSet) equal(o addrSet) bool {
	if len(s) != len(o) {
		return false
	}
	for i := range s {
		if s[i] != o[i] {
			return false
		}
	}
	return true
}

func (s addrSet) contains(a netip.Addr) bool {
	a = a.Unmap()
	for _, r := range s {
		if !a.Less(r.lo) && !r.hi.Less(a) {
			return true
		}
	}
	return false
}

func addrFloat(a netip.Addr) float64 {
	b := a.As16()
	f := 0.0
	for _, x := range b {
		f = f*256 + float64(x)
	}
	return f
}

// size - число адресов (приближенно для IPv6).
func (s addrSet) size() float64 {
	t := 0.0
	for _, r := range s {
		t += addrFloat(r.hi) - addrFloat(r.lo) + 1
	}
	return t
}

// prefixes - подсети, покрывающие множество; не больше limit (остаток - число сверх).
// Одиночный адрес пишется без маски.
func (s addrSet) prefixes(limit int) ([]string, int) {
	var out []string
	more := 0
	for _, r := range s {
		lo := r.lo
		for {
			bits := lo.BitLen()
			p := netip.PrefixFrom(lo, bits)
			for l := 0; l <= bits; l++ {
				c := netip.PrefixFrom(lo, l)
				if c.Masked().Addr() == lo && !r.hi.Less(lastAddr(c)) {
					p = c
					break
				}
			}
			if len(out) < limit {
				if p.IsSingleIP() {
					out = append(out, lo.String())
				} else {
					out = append(out, p.String())
				}
			} else {
				more++
				if more > math.MaxInt16 {
					return out, more
				}
			}
			end := lastAddr(p)
			if end == r.hi {
				break
			}
			lo = end.Next()
		}
	}
	return out, more
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Адреса, с которых пакет из сети прийти не может: петля, link-local, мультикаст,
// зарезервированные. Для IPv6 - все вне 2000::/3 и fc00::/7.
var (
	notSource4 = mustPrefixes("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")
	source6    = mustPrefixes("2000::/3", "fc00::/7")
	// частные и служебные сети: адрес оттуда - не «любой из интернета»
	private4 = mustPrefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "192.0.0.0/24",
		"198.18.0.0/15")
	private6 = mustPrefixes("fc00::/7")
)

// sourceUniverse - все возможные адреса источника для семейства без исключенных.
func sourceUniverse(fam int, exclude []netip.Prefix) addrSet {
	var u addrSet
	if fam == 4 {
		u = famAll(4).minus(setOf(4, notSource4...), 4)
	} else {
		u = setOf(6, source6...)
	}
	return u.minus(setOf(fam, exclude...), fam)
}

func publicPart(fam int, s addrSet) addrSet {
	if fam == 4 {
		return s.minus(setOf(4, private4...), 4)
	}
	return s.minus(setOf(6, private6...), 6)
}
