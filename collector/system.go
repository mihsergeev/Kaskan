//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const maxToolOutput = 32 << 20

// Где ищем системные утилиты. PATH окружения не используем: коллектор
// запускается через sudo и не должен находить «свой» sshd в чужом каталоге.
var toolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

var errNoTool = errors.New("not installed")

func findTool(name string) (string, error) {
	for _, d := range toolDirs {
		p := d + "/" + name
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errNoTool
}

type capped struct {
	buf   bytes.Buffer
	limit int
	over  bool // вывод был длиннее limit: хвост отброшен
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if len(p) > room {
		c.over = true
		if room > 0 {
			c.buf.Write(p[:room])
		}
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

// errToolOutputTruncated - утилита вывела больше maxToolOutput: вывод неполный. Раньше хвост отбрасывался молча, и
// обрезанный iptables-save (узел Kubernetes с kube-proxy) давал неверную доступность портов вместо «неизвестно»
var errToolOutputTruncated = errors.New("output is larger than the limit and was cut")

// runTool запускает только читающую системную утилиту с пределом времени и
// вывода, минимальным окружением и без stdin.
func runTool(ctx context.Context, seconds int, name string, args ...string) ([]byte, error) {
	path, err := findTool(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C"}
	cmd.Dir = "/"
	out := &capped{limit: maxToolOutput}
	errOut := &capped{limit: 4096}
	cmd.Stdout, cmd.Stderr = out, errOut
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.buf.String())
		if msg != "" {
			return out.buf.Bytes(), fmt.Errorf("%s: %v: %s", name, err, clip(msg, 200))
		}
		return out.buf.Bytes(), fmt.Errorf("%s: %v", name, err)
	}
	if out.over {
		return out.buf.Bytes(), fmt.Errorf("%s: %w (%d MiB)", name, errToolOutputTruncated, maxToolOutput>>20)
	}
	return out.buf.Bytes(), nil
}

// Параметры sshd, которые важны для оценки. Полный дамп не передаем.
var sshdKeys = map[string]bool{
	"port": true, "listenaddress": true, "permitrootlogin": true, "passwordauthentication": true,
	"kbdinteractiveauthentication": true, "challengeresponseauthentication": true, "permitemptypasswords": true,
	"pubkeyauthentication": true, "authenticationmethods": true, "usepam": true, "x11forwarding": true,
	"allowtcpforwarding": true, "allowagentforwarding": true, "allowstreamlocalforwarding": true,
	"permittunnel": true, "gatewayports": true, "permituserenvironment": true, "maxauthtries": true,
	"maxsessions": true, "logingracetime": true, "clientaliveinterval": true, "clientalivecountmax": true,
	"strictmodes": true, "loglevel": true, "allowusers": true, "allowgroups": true, "denyusers": true,
	"denygroups": true, "ciphers": true, "macs": true, "kexalgorithms": true, "hostkeyalgorithms": true,
	"pubkeyacceptedalgorithms": true, "casignaturealgorithms": true, "authorizedkeysfile": true,
	"authorizedkeyscommand": true, "trustedusercakeys": true, "hostbasedauthentication": true,
	"ignorerhosts": true, "persourcepenalties": true, "compression": true, "subsystem": true,
	"printlastlog": true, "banner": true, "disableforwarding": true, "rekeylimit": true,
}

func parseSshdT(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
		k = strings.ToLower(k)
		if !sshdKeys[k] {
			continue
		}
		v = clip(strings.TrimSpace(v), 1000)
		if k == "authorizedkeyscommand" {
			v = commandNoArgs(v)
		}
		if prev, ok := out[k]; ok && (k == "listenaddress" || k == "port" || k == "subsystem") {
			v = prev + " " + v
		}
		out[k] = v
	}
	return out
}

// commandNoArgs - команда без аргументов: «/usr/bin/x args» -> «/usr/bin/x <args>». В аргументах
// AuthorizedKeysCommand бывают токены (curl -H "Authorization: Bearer ...", адрес с ?token=), панели нужен только
// сам факт команды и программа. %-подстановки sshd (%u, %f) - тоже аргументы
func commandNoArgs(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) <= 1 {
		return cmd
	}
	return f[0] + " " + sudoArgsMark
}

func collectSSH(ctx context.Context, r *Report) {
	s := &r.SSH
	if _, err := findTool("sshd"); err != nil {
		return
	}
	s.Present = true
	s.Version = sshVersion(ctx)
	out, err := runTool(ctx, 20, "sshd", "-T")
	if err != nil {
		s.Error = clip(err.Error(), 300)
		return
	}
	s.Config = parseSshdT(out)
}

// sshVersion - версия OpenSSH из `ssh -V` (печатает в stderr).
func sshVersion(ctx context.Context) string {
	path, err := findTool("ssh")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-V")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	b, _ := cmd.CombinedOutput()
	v, _, _ := strings.Cut(strings.TrimSpace(string(b)), ",")
	return clip(v, 100)
}

// --- фаервол

type nftDoc struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

type nftChain struct {
	Family string `json:"family"`
	Table  string `json:"table"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Hook   string `json:"hook"`
	Policy string `json:"policy"`
}

// parseNftJSON считает правила и находит политику цепочки input.
func parseNftJSON(data []byte) (rules int, inputPolicy string, err error) {
	var doc nftDoc
	if err = json.Unmarshal(data, &doc); err != nil {
		return 0, "", err
	}
	for _, item := range doc.Nftables {
		if raw, ok := item["chain"]; ok {
			var c nftChain
			if json.Unmarshal(raw, &c) == nil && c.Hook == "input" && c.Type == "filter" &&
				(c.Family == "inet" || c.Family == "ip") {
				if inputPolicy == "" || c.Policy == "drop" {
					inputPolicy = c.Policy
				}
			}
		}
		if _, ok := item["rule"]; ok {
			rules++
		}
	}
	return rules, inputPolicy, nil
}

// parseIptablesSave считает правила и политику INPUT в таблице filter.
func parseIptablesSave(data []byte) (rules int, inputPolicy string) {
	table := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxToolOutput+1) // строка правил не обрывает разбор молча
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "*"):
			table = line[1:]
		case strings.HasPrefix(line, ":INPUT ") && table == "filter":
			f := strings.Fields(line)
			if len(f) > 1 {
				inputPolicy = strings.ToLower(f[1])
			}
		case strings.HasPrefix(line, "-A "):
			rules++
		}
	}
	return rules, inputPolicy
}

func collectFirewall(ctx context.Context, r *Report) {
	fw := &r.Firewall
	if data, err := readSmall("etc/ufw/ufw.conf", 64*1024); err == nil {
		fw.UFW = "inactive"
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "ENABLED=yes" {
				fw.UFW = "active"
			}
		}
	}
	if _, err := findTool("firewalld"); err == nil {
		if out, _ := runTool(ctx, 10, "systemctl", "is-active", "firewalld"); len(out) > 0 {
			fw.Firewalld = clip(strings.TrimSpace(string(out)), 32)
		}
	}
	var out []byte
	var err error
	if nfTablesLoaded() {
		out, err = runTool(ctx, 30, "nft", "-j", "list", "ruleset")
	} else if _, err = findTool("nft"); err == nil {
		// nf_tables не загружен: правил nftables нет. Сам вызов nft (и iptables-nft-save) подгрузил бы
		// модуль ядра - агент систему не меняет, поэтому вывод «пустой набор правил» без вызова
		out = []byte(`{"nftables": []}`)
	}
	if err == nil {
		if rules, policy, err := parseNftJSON(out); err == nil {
			fw.Backend, fw.Rules, fw.InputPolicy = "nftables", rules, policy
		} else {
			r.addErr("nft", err)
		}
	} else if !errors.Is(err, errNoTool) {
		r.addErr("nft", err)
	}
	// правила целиком: из них после сбора портов и Docker считается доступность портов
	raw := readFirewallRaw(ctx, out, err)
	r.fw = raw
	// без nft сводку дают iptables-nft; таблицы iptables-legacy читаются, только если
	// уже загружены: сам вызов iptables-save на чистой системе может подгрузить модули
	keys := []string{"4legacy"}
	if raw.nftMissing {
		keys = []string{"4", "4legacy"}
	}
	for _, key := range keys {
		if data := raw.ipt[key]; data != nil {
			rules, policy := parseIptablesSave(data)
			fw.Rules += rules
			if fw.Backend == "" {
				fw.Backend = "iptables"
			}
			if fw.InputPolicy == "" || policy == "drop" {
				fw.InputPolicy = policy
			}
		}
	}
	fw.Active = fw.UFW == "active" || fw.Firewalld == "active" || fw.InputPolicy == "drop" || fw.InputPolicy == "reject"
}

// nfTablesLoaded - модуль nf_tables уже в ядре: загружен (/proc/modules, /sys/module) или встроен
// (modules.builtin). Без /proc/modules (ядро без модулей) - считается загруженным: подгружать нечего.
func nfTablesLoaded() bool {
	mods, err := readSmall("proc/modules", 4<<20)
	if err != nil {
		return true
	}
	for _, line := range strings.Split(string(mods), "\n") {
		if strings.HasPrefix(line, "nf_tables ") {
			return true
		}
	}
	if exists("sys/module/nf_tables") {
		return true
	}
	var uts unix.Utsname
	if unix.Uname(&uts) == nil {
		rel := utsString(uts.Release)
		for _, dir := range []string{"lib/modules/", "usr/lib/modules/"} {
			if data, err := readSmall(dir+rel+"/modules.builtin", 4<<20); err == nil {
				return bytes.Contains(data, []byte("/nf_tables.ko\n"))
			}
		}
	}
	return false
}

// --- службы

func collectServices(ctx context.Context, r *Report) {
	out, err := runTool(ctx, 20, "systemctl", "list-units", "--type=service", "--state=running",
		"--no-legend", "--plain", "--no-pager")
	if err != nil {
		if !errors.Is(err, errNoTool) {
			r.addErr("systemctl", err)
		}
		return
	}
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) > 0 && strings.HasSuffix(f[0], ".service") {
			names = append(names, clip(f[0], 128))
		}
	}
	r.Services = uniqueSorted(names, 1000)
}
