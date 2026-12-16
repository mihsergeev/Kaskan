//go:build linux

package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Фикстуры в testdata/firewall синтетические; k0s.* - обезличенный срез реального
// сервера (k0s, kube-router, ufw с белым списком, свой периметр в nftables):
// адреса заменены на документационные, комментарии правил убраны.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "firewall", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pfx(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// host: eth0 (192.0.2.10, 2001:db8::10) с маршрутом по умолчанию, docker0, мост
// Compose, tailscale0.
func testHost(t *testing.T) *hostView {
	return newHostView([]ifaceInfo{
		{name: "lo", up: true, addrs: []netip.Prefix{pfx(t, "127.0.0.1/8"), pfx(t, "::1/128")}},
		{name: "eth0", up: true, addrs: []netip.Prefix{pfx(t, "192.0.2.10/24"), pfx(t, "2001:db8::10/64"),
			pfx(t, "fe80::1/64")}},
		{name: "docker0", up: true, addrs: []netip.Prefix{pfx(t, "172.17.0.1/16")}},
		{name: "br-0a1b2c3d4e5f", up: true, addrs: []netip.Prefix{pfx(t, "172.18.0.1/16")}},
		{name: "tailscale0", up: true, addrs: []netip.Prefix{pfx(t, "100.101.102.103/32")}},
	}, []string{"eth0"})
}

func analyze(t *testing.T, raw *fwRaw, h *hostView, cands ...portCand) map[string]PortAccess {
	t.Helper()
	if raw.ipt == nil {
		raw.ipt = map[string][]byte{}
	}
	if raw.iptErr == nil {
		raw.iptErr = map[string]string{}
	}
	if raw.legacy == nil {
		raw.legacy = map[int]bool{}
	}
	out := map[string]PortAccess{}
	for _, pa := range analyzePorts(buildRules(raw), h, cands) {
		out[pa.Proto+"/"+itoa(pa.Port)+"@"+pa.Address] = pa
	}
	return out
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func tcp(port int, addr string) portCand { return portCand{"tcp", port, addr} }

func want(t *testing.T, got map[string]PortAccess, key, access string) PortAccess {
	t.Helper()
	pa, ok := got[key]
	if !ok {
		t.Fatalf("%s: no result in %v", key, got)
	}
	if pa.Access != access {
		t.Fatalf("%s: access %q (v4 %q v6 %q reason %q via %q allow %v), want %q", key, pa.Access, pa.V4, pa.V6,
			pa.Reason, pa.Via, pa.Allow, access)
	}
	return pa
}

func TestFirewallUFW(t *testing.T) {
	raw := &fwRaw{nft: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}}]}`),
		ipt: map[string][]byte{"4": fixture(t, "ufw.iptables"), "6": fixture(t, "ufw.ip6tables")}}
	got := analyze(t, raw, testHost(t), tcp(22, "::"), tcp(80, "0.0.0.0"), tcp(443, "::"), tcp(6443, "::"),
		tcp(9100, "::"), tcp(5432, "0.0.0.0"), portCand{"udp", 68, "0.0.0.0"}, portCand{"udp", 41641, "0.0.0.0"},
		tcp(445, "0.0.0.0"))
	// limit в ufw: первое подключение не ограничено
	pa := want(t, got, "tcp/22@::", "open")
	if pa.V4 != "open" || pa.V6 != "open" {
		t.Fatalf("22 by family: %+v", pa)
	}
	if len(pa.Ifaces) != 0 {
		t.Fatalf("22 is open to all, interfaces are not listed: %+v", pa)
	}
	want(t, got, "tcp/80@0.0.0.0", "open")
	pa = want(t, got, "tcp/443@::", "open")
	if pa.V6 != "filtered" {
		t.Fatalf("443 over IPv6 is closed by ufw6: %+v", pa)
	}
	pa = want(t, got, "tcp/6443@::", "allowlist")
	if strings.Join(pa.Allow, " ") != "198.51.100.7 203.0.113.0/28" || pa.V6 != "filtered" {
		t.Fatalf("6443 allowlist: %+v", pa)
	}
	// IPv4 закрыт, IPv6 открыт: итог по худшему
	pa = want(t, got, "tcp/9100@::", "open")
	if pa.V4 != "filtered" || pa.V6 != "open" {
		t.Fatalf("9100 by family: %+v", pa)
	}
	// accept на tailscale0 - не «открыт всем»
	pa = want(t, got, "tcp/5432@0.0.0.0", "filtered")
	if strings.Join(pa.Ifaces, ",") != "tailscale0" {
		t.Fatalf("5432 via tailscale0: %+v", pa)
	}
	// DHCP: правило с портом источника 67 - его выбирает отправитель
	want(t, got, "udp/68@0.0.0.0", "open")
	want(t, got, "udp/41641@0.0.0.0", "filtered")
	want(t, got, "tcp/445@0.0.0.0", "filtered")
}

func TestFirewallDocker(t *testing.T) {
	raw := &fwRaw{nft: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}}]}`),
		ipt: map[string][]byte{"4": fixture(t, "docker.iptables")}}
	got := analyze(t, raw, testHost(t), tcp(22, "0.0.0.0"), tcp(8080, "0.0.0.0"), tcp(5433, "0.0.0.0"),
		tcp(9000, "0.0.0.0"))
	want(t, got, "tcp/22@0.0.0.0", "open")
	pa := want(t, got, "tcp/8080@0.0.0.0", "docker_bypass")
	if pa.Via != "docker" {
		t.Fatalf("8080 via: %+v", pa)
	}
	// DOCKER-USER пускает к 5433 только 198.51.100.0/24
	pa = want(t, got, "tcp/5433@0.0.0.0", "allowlist")
	if pa.Via != "docker" || strings.Join(pa.Allow, ",") != "198.51.100.0/24" {
		t.Fatalf("5433 docker-user allowlist: %+v", pa)
	}
	want(t, got, "tcp/9000@0.0.0.0", "filtered")
}

func TestFirewallPolicies(t *testing.T) {
	open := &fwRaw{nft: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}}]}`),
		ipt: map[string][]byte{"4": fixture(t, "policy-accept.iptables")}}
	got := analyze(t, open, testHost(t), tcp(8080, "0.0.0.0"), tcp(25, "192.0.2.10"))
	// политика ACCEPT и блокировка одного адреса - открыт всем
	want(t, got, "tcp/8080@0.0.0.0", "open")
	want(t, got, "tcp/25@192.0.2.10", "open")

	drop := &fwRaw{nft: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}}]}`),
		ipt: map[string][]byte{"4": fixture(t, "policy.iptables")}}
	got = analyze(t, drop, testHost(t), tcp(22, "0.0.0.0"), tcp(3000, "0.0.0.0"), tcp(3001, "0.0.0.0"),
		portCand{"udp", 5000, "0.0.0.0"}, tcp(8080, "0.0.0.0"))
	// fail2ban и crowdsec (ipset в drop) - блокировки, порт открыт
	want(t, got, "tcp/22@0.0.0.0", "open")
	pa := want(t, got, "tcp/3000@0.0.0.0", "unknown")
	if !strings.Contains(pa.Reason, "ipset office") {
		t.Fatalf("3000 reason: %+v", pa)
	}
	pa = want(t, got, "tcp/3001@0.0.0.0", "unknown")
	if !strings.Contains(pa.Reason, "owner") {
		t.Fatalf("3001 reason: %+v", pa)
	}
	want(t, got, "udp/5000@0.0.0.0", "unknown")
	want(t, got, "tcp/8080@0.0.0.0", "filtered")

	// return в базовой цепочке отдает пакет политике
	ret := &fwRaw{nft: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}}]}`),
		ipt: map[string][]byte{"4": []byte("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 80 -j RETURN\n" +
			"-A INPUT -p tcp -j DROP\nCOMMIT\n")}}
	got = analyze(t, ret, testHost(t), tcp(80, "0.0.0.0"), tcp(81, "0.0.0.0"))
	want(t, got, "tcp/80@0.0.0.0", "open")
	want(t, got, "tcp/81@0.0.0.0", "filtered")

	// правил нет совсем (nft ruleset пуст) - открыт
	empty := &fwRaw{nft: []byte(`{"nftables":[{"metainfo":{"json_schema_version":1}}]}`)}
	got = analyze(t, empty, testHost(t), tcp(6379, "::"))
	pa = want(t, got, "tcp/6379@::", "open")
	if pa.V4 != "open" || pa.V6 != "open" {
		t.Fatalf("no rules: %+v", pa)
	}
}

func TestFirewallNftInet(t *testing.T) {
	raw := &fwRaw{nft: fixture(t, "nft-inet.json")}
	got := analyze(t, raw, testHost(t), tcp(22, "::"), tcp(443, "0.0.0.0"), portCand{"udp", 51820, "::"},
		tcp(5432, "::"), tcp(9005, "0.0.0.0"), tcp(9005, "2001:db8::10"), tcp(8443, "0.0.0.0"), tcp(8080, "::"))
	pa := want(t, got, "tcp/22@::", "open")
	if pa.V6 != "open" || strings.Join(pa.Ifaces, ",") != "" {
		t.Fatalf("22: %+v", pa)
	}
	want(t, got, "tcp/443@0.0.0.0", "open")
	want(t, got, "udp/51820@::", "open")
	pa = want(t, got, "tcp/5432@::", "allowlist")
	if strings.Join(pa.Allow, " ") != "198.51.100.0/24 203.0.113.5 2001:db8:10::/48" {
		t.Fatalf("5432 allowlist from the named set: %+v", pa)
	}
	pa = want(t, got, "tcp/9005@0.0.0.0", "allowlist")
	if strings.Join(pa.Allow, " ") != "198.51.100.0/24" {
		t.Fatalf("9005: %+v", pa)
	}
	// по IPv6 правило 9000-9010 только для ipv4: закрыт
	want(t, got, "tcp/9005@2001:db8::10", "filtered")
	// «limit rate over ... drop» не трогает первое соединение
	want(t, got, "tcp/8443@0.0.0.0", "open")
	want(t, got, "tcp/8080@::", "filtered")
}

func TestFirewallNftDocker(t *testing.T) {
	raw := &fwRaw{nft: fixture(t, "nft-docker.json")}
	got := analyze(t, raw, testHost(t), tcp(8080, "0.0.0.0"), tcp(22, "0.0.0.0"), tcp(9000, "0.0.0.0"))
	pa := want(t, got, "tcp/8080@0.0.0.0", "docker_bypass")
	if pa.Via != "docker" || pa.V4 != "docker_bypass" {
		t.Fatalf("8080: %+v", pa)
	}
	want(t, got, "tcp/22@0.0.0.0", "open")
	want(t, got, "tcp/9000@0.0.0.0", "filtered")
}

func TestFirewallUnknown(t *testing.T) {
	raw := &fwRaw{nft: fixture(t, "nft-unknown.json")}
	got := analyze(t, raw, testHost(t), tcp(7000, "0.0.0.0"), tcp(7001, "0.0.0.0"), tcp(7002, "0.0.0.0"),
		tcp(7003, "0.0.0.0"), tcp(22, "0.0.0.0"))
	for _, port := range []int{7000, 7001, 7002, 7003} {
		pa := want(t, got, "tcp/"+itoa(port)+"@0.0.0.0", "unknown")
		if pa.Reason == "" {
			t.Fatalf("%d: no reason", port)
		}
	}
	want(t, got, "tcp/22@0.0.0.0", "open")

	// вывод не разобрать, правила не прочитать
	got = analyze(t, &fwRaw{nft: []byte("{broken")}, testHost(t), tcp(22, "0.0.0.0"))
	want(t, got, "tcp/22@0.0.0.0", "unknown")
	got = analyze(t, &fwRaw{nftErr: "nft: permission denied"}, testHost(t), tcp(22, "0.0.0.0"))
	want(t, got, "tcp/22@0.0.0.0", "unknown")
	// legacy загружен, но не прочитан
	legacy := &fwRaw{nft: []byte(`{"nftables":[]}`), legacy: map[int]bool{4: true}}
	got = analyze(t, legacy, testHost(t), tcp(22, "0.0.0.0"), tcp(23, "::"))
	pa := want(t, got, "tcp/22@0.0.0.0", "unknown")
	if !strings.Contains(pa.Reason, "legacy") {
		t.Fatalf("legacy: %+v", pa)
	}
	// по IPv6 открыт всем - это итог, даже если IPv4 не ясен
	pa = want(t, got, "tcp/23@::", "open")
	if pa.V4 != "unknown" || pa.V6 != "open" {
		t.Fatalf("legacy v4 only: %+v", pa)
	}
	// nft нет, iptables-nft есть: итог по iptables с пометкой
	rules := buildRules(&fwRaw{nftMissing: true, ipt: map[string][]byte{"4": fixture(t, "ufw.iptables")},
		iptErr: map[string]string{}, legacy: map[int]bool{}})
	if rules.note != "nft_missing" || rules.unknown[4] != "" {
		t.Fatalf("nft missing: %+v", rules)
	}
}

// k0s: kube-router, kube-proxy (health check NodePort 30960 в INPUT), ufw с белым
// списком, а в prerouting свой периметр: управление только из management_v4 на 2221 и
// 6443, остальное TCP/UDP на внешнем интерфейсе отбрасывается.
func TestFirewallK0s(t *testing.T) {
	h := k0sHost(t)
	raw := &fwRaw{nft: fixture(t, "k0s.nft.json"),
		ipt: map[string][]byte{"4": fixture(t, "k0s.iptables"), "6": fixture(t, "k0s.ip6tables")}}
	got := analyze(t, raw, h, tcp(2221, "0.0.0.0"), tcp(2221, "::"), tcp(6443, "::"), tcp(8132, "::"),
		tcp(9120, "::"), tcp(10250, "::"), tcp(30960, "0.0.0.0"), tcp(20244, "::"), tcp(179, "203.0.113.10"))
	// белый список - пересечение management_v4 периметра и правил ufw (без своего адреса и петли)
	mgmt := setOf(4, mustPrefixes("10.20.0.0/16", "100.64.10.2/32", "100.64.10.3/32", "100.64.10.12/32",
		"198.51.100.1/32", "198.51.100.2/32", "198.51.100.3/32", "198.51.100.4/32", "198.51.100.5/32",
		"198.51.100.6/32", "198.51.100.7/32", "198.51.100.8/32", "198.51.100.9/32", "198.51.100.10/32")...)
	for _, key := range []string{"tcp/2221@0.0.0.0", "tcp/2221@::", "tcp/6443@::"} {
		pa := want(t, got, key, "allowlist")
		var ps []netip.Prefix
		for _, a := range pa.Allow {
			if !strings.Contains(a, "/") {
				a += "/32"
			}
			ps = append(ps, pfx(t, a))
		}
		if !setOf(4, ps...).equal(mgmt) || pa.AllowMore != 0 {
			t.Fatalf("%s allowlist: %v", key, pa.Allow)
		}
		if key != "tcp/2221@0.0.0.0" && pa.V6 != "filtered" {
			t.Fatalf("%s IPv6 dropped by the perimeter: %+v", key, pa)
		}
	}
	// kube-proxy открывает 30960 в INPUT, но периметр в prerouting его закрывает
	for _, key := range []string{"tcp/30960@0.0.0.0", "tcp/8132@::", "tcp/9120@::", "tcp/10250@::",
		"tcp/20244@::", "tcp/179@203.0.113.10"} {
		want(t, got, key, "filtered")
	}
}

func k0sHost(t *testing.T) *hostView {
	return newHostView([]ifaceInfo{
		{name: "lo", up: true, addrs: []netip.Prefix{pfx(t, "127.0.0.1/8"), pfx(t, "::1/128")}},
		{name: "enp1s0", up: true, addrs: []netip.Prefix{pfx(t, "203.0.113.10/32"), pfx(t, "203.0.113.11/32"),
			pfx(t, "2001:db8:20::2/64")}},
		{name: "kube-bridge", up: true, addrs: []netip.Prefix{pfx(t, "10.244.0.1/22")}},
	}, []string{"enp1s0"})
}

func TestDefaultRouteIfaces(t *testing.T) {
	r4 := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0102000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0002000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	r6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ens5\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
	if got := defaultRouteIfaces([]byte(r4), []byte(r6)); strings.Join(got, ",") != "ens5,eth0" {
		t.Fatalf("default ifaces: %v", got)
	}
}

func TestAddrSet(t *testing.T) {
	s := setOf(4, mustPrefixes("192.0.2.0/25", "192.0.2.128/25", "198.51.100.7/32")...)
	got, more := s.prefixes(10)
	if strings.Join(got, " ") != "192.0.2.0/24 198.51.100.7" || more != 0 {
		t.Fatalf("prefixes: %v %d", got, more)
	}
	all := famAll(4)
	rest := all.minus(s, 4)
	if !rest.union(s).equal(all) || !rest.intersect(s).empty() {
		t.Fatalf("set algebra: %v", rest)
	}
	v6 := setOf(6, mustPrefixes("2001:db8::/32")...)
	if v6.complement(6).union(v6).size() != famAll(6).size() {
		t.Fatal("ipv6 complement")
	}
}

func TestPortCandidates(t *testing.T) {
	h := testHost(t)
	r := &Report{Listening: []Listener{
		{Proto: "tcp", Address: "0.0.0.0", Port: 22}, {Proto: "tcp", Address: "127.0.0.1", Port: 5432},
		{Proto: "tcp", Address: "172.17.0.1", Port: 9000}, {Proto: "udp", Address: "::", Port: 51820},
		{Proto: "tcp", Address: "192.0.2.10", Port: 25},
	}}
	r.Docker.Containers = []Container{{Ports: []ContainerPort{{HostIP: "0.0.0.0", HostPort: 8080, Proto: "tcp"},
		{HostIP: "127.0.0.1", HostPort: 8081, Proto: "tcp"}}}}
	var keys []string
	for _, c := range portCandidates(r, h) {
		keys = append(keys, c.proto+"/"+itoa(c.port)+"@"+c.addr)
	}
	if strings.Join(keys, " ") != "tcp/22@0.0.0.0 tcp/25@192.0.2.10 tcp/8080@0.0.0.0 udp/51820@::" {
		t.Fatalf("candidates: %v", keys)
	}
}

// В отчет не попадают комментарии правил и имена ipset кроме причины «не ясно».
func TestFirewallReportHasNoComments(t *testing.T) {
	raw := &fwRaw{nft: fixture(t, "k0s.nft.json"),
		ipt: map[string][]byte{"4": fixture(t, "k0s.iptables"), "6": fixture(t, "k0s.ip6tables")}}
	got := analyze(t, raw, k0sHost(t), tcp(2221, "0.0.0.0"), tcp(30960, "0.0.0.0"))
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "comment") || strings.Contains(string(b), "KUBE") {
		t.Fatalf("leaked rule text: %s", b)
	}
}
