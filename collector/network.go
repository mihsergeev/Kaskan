//go:build linux

package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

const maxListeners = 2000

type sockEntry struct {
	proto string
	addr  string
	port  int
	inode string
	uid   int
}

// decodeProcAddr переводит адрес из /proc/net/tcp* ("0100007F:0016") в IP и порт.
// Адрес записан словами по 32 бита в порядке байтов хоста (little-endian).
func decodeProcAddr(s string) (string, int, error) {
	hexIP, hexPort, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(hexIP)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, fmt.Errorf("bad ip %q", hexIP)
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	if v4 := ip.To4(); v4 != nil && len(raw) == 16 {
		return v4.String(), int(port), nil // ::ffff:a.b.c.d
	}
	return ip.String(), int(port), nil
}

// parseProcNet возвращает слушающие сокеты: TCP в состоянии LISTEN (0A) и
// UDP без удаленного адреса.
func parseProcNet(data []byte, proto string) []sockEntry {
	var out []sockEntry
	sc := bufio.NewScanner(bytes.NewReader(data))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		state := f[3]
		if strings.HasPrefix(proto, "tcp") && state != "0A" {
			continue
		}
		if strings.HasPrefix(proto, "udp") {
			if _, rport, err := decodeProcAddr(f[2]); err != nil || rport != 0 {
				continue
			}
		}
		addr, port, err := decodeProcAddr(f[1])
		if err != nil {
			continue
		}
		uid, _ := strconv.Atoi(f[7])
		out = append(out, sockEntry{proto: strings.TrimSuffix(proto, "6"), addr: addr, port: port, inode: f[9], uid: uid})
	}
	return out
}

// socketOwners сопоставляет inode сокета с процессом по /proc/*/fd.
func socketOwners(want map[string]bool) map[string]int {
	owners := map[string]int{}
	procs, err := os.ReadDir(hostPath("proc"))
	if err != nil {
		return owners
	}
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fdDir := hostPath("proc/" + p.Name() + "/fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(fdDir + "/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			if want[inode] {
				if _, seen := owners[inode]; !seen {
					owners[inode] = pid
				}
			}
		}
		if len(owners) == len(want) {
			break
		}
	}
	return owners
}

func processName(pid int) string {
	comm := readTrim(fmt.Sprintf("proc/%d/comm", pid))
	return clip(comm, 64)
}

func collectListening(r *Report, users map[int]string) {
	var socks []sockEntry
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := readSmall("proc/net/"+proto, 32<<20)
		if err != nil {
			continue
		}
		socks = append(socks, parseProcNet(data, proto)...)
	}
	want := map[string]bool{}
	for _, s := range socks {
		if s.inode != "0" {
			want[s.inode] = true
		}
	}
	owners := socketOwners(want)
	seen := map[string]bool{}
	for _, s := range socks {
		key := fmt.Sprintf("%s|%s|%d", s.proto, s.addr, s.port)
		if seen[key] {
			continue
		}
		seen[key] = true
		l := Listener{Proto: s.proto, Address: s.addr, Port: s.port, User: users[s.uid]}
		if pid, ok := owners[s.inode]; ok {
			l.PID = pid
			l.Process = processName(pid)
		}
		r.Listening = append(r.Listening, l)
		if len(r.Listening) >= maxListeners {
			break
		}
	}
	sort.Slice(r.Listening, func(i, j int) bool {
		a, b := r.Listening[i], r.Listening[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
}
