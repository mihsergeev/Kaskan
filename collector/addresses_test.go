package main

import (
	"net"
	"strings"
	"testing"
)

func TestFilterAddresses(t *testing.T) {
	var ips []net.IP
	for _, s := range []string{"127.0.0.1", "::1", "0.0.0.0", "fe80::1", "169.254.1.2", "224.0.0.1",
		"172.16.10.5", "192.0.2.10", "2001:db8::5", "172.16.10.5"} {
		ips = append(ips, net.ParseIP(s))
	}
	ips = append(ips, nil)
	if got := strings.Join(filterAddresses(ips), ","); got != "172.16.10.5,192.0.2.10,2001:db8::5" {
		t.Fatalf("filterAddresses = %q", got)
	}
	var many []net.IP
	for i := 0; i < 50; i++ {
		many = append(many, net.IPv4(10, 0, 0, byte(i+1)))
	}
	if n := len(filterAddresses(many)); n != maxAddresses {
		t.Fatalf("limit: %d", n)
	}
}
