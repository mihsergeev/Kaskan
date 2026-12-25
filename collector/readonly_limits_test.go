//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/anchore/syft/syft/file"
	"golang.org/x/sys/unix"
)

// Регрессия: обычный пользователь сервера ставил на место authorized_keys ссылку на /proc/kmsg
// (или другой файл proc/sysfs, FIFO) и вешал сбор от root навсегда. Теперь такие файлы не читаются
// вовсе, обычные читаются не больше st_size и предела, а чужой владелец (не root и не сам
// пользователь) отвергается, как у sshd при StrictModes.
func TestReadUserFileRefusesSpecialFiles(t *testing.T) {
	old := rootDir
	rootDir = t.TempDir()
	defer func() { rootDir = old }()
	mk := func(rel string) string {
		p := filepath.Join(rootDir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()

	// ссылка на файл procfs: отказ до чтения
	for _, target := range []string{"/proc/self/status", "/proc/kmsg"} {
		p := mk("home/u/.ssh/authorized_keys")
		_ = os.Remove(p)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(target); err != nil {
			continue // /proc/kmsg есть не во всех контейнерах
		}
		done := make(chan error, 1)
		go func() {
			_, err := readUserFile(ctx, "home/u/.ssh/authorized_keys", 4<<20, "")
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, errSpecialFS) {
				t.Fatalf("%s behind a symlink: %v", target, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("reading %s behind a symlink hangs", target)
		}
	}

	// FIFO: не открывается (open ждал бы писателя)
	fifo := mk("home/f/.ssh/authorized_keys")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	if _, err := readUserFile(ctx, "home/f/.ssh/authorized_keys", 4<<20, ""); !errors.Is(err, errNotRegular) {
		t.Fatalf("fifo: %v", err)
	}

	// большой файл: не больше предела
	big := mk("home/b/.ssh/authorized_keys")
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), 5<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readUserFile(ctx, "home/b/.ssh/authorized_keys", 1<<20, ""); err != nil || len(data) != 1<<20 {
		t.Fatalf("big file: %d bytes, %v", len(data), err)
	}
	// обычный файл - целиком
	if err := os.WriteFile(big, []byte("ssh-ed25519 AAAA test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readUserFile(ctx, "home/b/.ssh/authorized_keys", 1<<20, ""); err != nil || string(data) != "ssh-ed25519 AAAA test\n" {
		t.Fatalf("regular file: %q %v", data, err)
	}

	// владелец: root, сам агент или пользователь; чужой - отказ
	if os.Geteuid() != 0 {
		t.Log("not root: owner check skipped")
		return
	}
	if err := os.Chown(big, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	if _, err := readUserFile(ctx, "home/b/.ssh/authorized_keys", 1<<20, "", 1001); !errors.Is(err, errBadOwner) {
		t.Fatalf("file of another user: %v", err)
	}
	if _, err := readUserFile(ctx, "home/b/.ssh/authorized_keys", 1<<20, "", 4242); err != nil {
		t.Fatalf("file of its user: %v", err)
	}
}

// Сбор не висит на ссылке в /proc из домашнего каталога, а пропуск виден в errors отчета
func TestCollectUsersSkipsProcLinks(t *testing.T) {
	dir := t.TempDir()
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etc/passwd"), []byte("ops:x:1001:1001::/home/ops:/bin/bash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "home/ops/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/proc/self/status", filepath.Join(dir, "home/ops/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	done := make(chan *Report, 1)
	go func() {
		r := &Report{}
		collectUsers(context.Background(), r)
		done <- r
	}()
	select {
	case r := <-done:
		if len(r.Users.AuthorizedKeys) != 0 || !strings.Contains(strings.Join(r.Errors, "\n"), "authorized_keys") {
			t.Fatalf("keys %+v errors %v", r.Users.AuthorizedKeys, r.Errors)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("collectUsers hangs on a link into /proc")
	}
}

// Аргументы команд в sudoers (в них бывают пароли и токены) в отчет не идут, а правило учетки
// сбора панель узнает по полному тексту (AUDIT_RULE в backend/app/collector/checks.py)
func TestSudoRuleTextDropsArguments(t *testing.T) {
	for in, want := range map[string]string{
		auditSudoRule: auditSudoRule,
		"deploy ALL=(ALL) NOPASSWD: /usr/bin/mysql -uroot -pS3cret":                                          "deploy ALL=(ALL) NOPASSWD: /usr/bin/mysql <args>",
		`ci ALL=(root) NOPASSWD: /usr/bin/curl -H "Authorization: Bearer x", /usr/bin/systemctl restart app`: "ci ALL=(root) NOPASSWD: /usr/bin/curl <args>, /usr/bin/systemctl <args>",
		"ops ALL=(ALL:ALL) ALL":                          "ops ALL=(ALL:ALL) ALL",
		"%ops ALL=(ALL) NOPASSWD: ALL":                   "%ops ALL=(ALL) NOPASSWD: ALL",
		"web ALL=(root) /usr/bin/systemctl *":            "web ALL=(root) /usr/bin/systemctl *",
		`web ALL=(root) /usr/bin/id ""`:                  `web ALL=(root) /usr/bin/id ""`,
		"ed ALL=(root) sudoedit /etc/nginx/nginx.conf":   "ed ALL=(root) sudoedit /etc/nginx/nginx.conf",
		`bk ALL=(root) NOPASSWD: /bin/tar -czf /b\,x /d`: "bk ALL=(root) NOPASSWD: /bin/tar <args>",
		"op ALL=(root) sha256:abc /usr/bin/x --token=t":  "op ALL=(root) sha256:abc /usr/bin/x <args>",
		"op ALL = /usr/bin/x a, NOEXEC: /usr/bin/y b":    "op ALL = /usr/bin/x <args>, NOEXEC: /usr/bin/y <args>",
	} {
		if got := sudoRuleText(in); got != want {
			t.Errorf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
}

// nft и iptables-nft-save на хосте без загруженного nf_tables подгрузили бы модуль ядра: не вызываются
func TestFirewallDoesNotLoadNfTables(t *testing.T) {
	oldRoot, oldTools, oldLoaded := rootDir, toolDirs, nfTablesLoadedFn
	defer func() { rootDir, toolDirs, nfTablesLoadedFn = oldRoot, oldTools, oldLoaded }()
	rootDir = t.TempDir()
	bin := t.TempDir()
	toolDirs = []string{bin}
	marker := filepath.Join(t.TempDir(), "called")
	script := "#!/bin/sh\necho called >> '" + marker + "'\necho '# Generated by iptables-nft-save v1.8.10 (nf_tables)'\n"
	if err := os.WriteFile(filepath.Join(bin, "iptables-nft-save"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	nfTablesLoadedFn = func() bool { return false }
	raw := readFirewallRaw(context.Background(), nil, errNoTool)
	if _, err := os.Stat(marker); err == nil || len(raw.ipt) != 0 {
		t.Fatalf("iptables-nft-save called without nf_tables loaded: %v", raw.ipt)
	}
	nfTablesLoadedFn = func() bool { return true }
	raw = readFirewallRaw(context.Background(), nil, errNoTool)
	if _, err := os.Stat(marker); err != nil || raw.ipt["4"] == nil {
		t.Fatalf("iptables-nft-save not called with nf_tables loaded: %v %v", raw.ipt, raw.iptErr)
	}

	// модуль: /proc/modules, затем /sys/module
	if err := os.MkdirAll(filepath.Join(rootDir, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "proc/modules"), []byte("nf_tables 1 0 - Live 0x0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if !nfTablesLoaded() {
		t.Fatal("nf_tables in /proc/modules not seen")
	}
	if err := os.WriteFile(filepath.Join(rootDir, "proc/modules"), []byte("nf_tables_set 1 0 - Live 0x0\next4 1 0 - Live 0x0\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "sys/module/nf_tables"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !nfTablesLoaded() {
		t.Fatal("built-in nf_tables in /sys/module not seen")
	}
}

// Отчет пишется без второй копии SBOM в памяти, а JSON тот же, что у json.Marshal
func TestWriteReportJSONMatchesMarshal(t *testing.T) {
	r := &Report{Host: Host{Hostname: "host-1"}, SBOM: json.RawMessage(`{"bomFormat": "CycloneDX", "x": "<a&b>"}`)}
	r.Docker.Images = []ImageSBOM{{SBOM: json.RawMessage(`{"components":[1,2]}`)}, {}, {SBOM: json.RawMessage(`[]`)}}
	r.Errors = []string{`kaskan-raw-0-0 "quoted"`}
	var buf bytes.Buffer
	if err := writeReportJSON(&buf, r); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(buf.Bytes(), &a); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, buf.Bytes())
	}
	_ = json.Unmarshal(want, &b)
	ga, _ := json.Marshal(a)
	gb, _ := json.Marshal(b)
	if !bytes.Equal(ga, gb) || !bytes.HasSuffix(buf.Bytes(), []byte("}\n")) {
		t.Fatalf("report differs:\n%s\n%s", ga, gb)
	}
	if string(r.SBOM) != `{"bomFormat": "CycloneDX", "x": "<a&b>"}` || string(r.Docker.Images[0].SBOM) != `{"components":[1,2]}` {
		t.Fatal("SBOM fields not restored")
	}
	r.Docker.Images[1].SBOM = json.RawMessage(`{broken`)
	if err := writeReportJSON(&bytes.Buffer{}, r); err == nil {
		t.Fatal("invalid embedded SBOM accepted")
	}
	if string(r.Docker.Images[1].SBOM) != `{broken` {
		t.Fatal("SBOM field not restored after an error")
	}
}

// Текст ответа панели в журнале: без переводов строки, ESC и смены направления текста
func TestPrintable(t *testing.T) {
	in := "bad token\n2026/12/15 kaskan-agent: forged line\x1b[2J\u202etxt\u2028x\tok"
	got := printable(in)
	if strings.ContainsAny(got, "\n\x1b\u202e\u2028\t") || !strings.Contains(got, "forged line") || !strings.HasPrefix(got, "bad token ") {
		t.Fatalf("%q", got)
	}
	if printable("обычный текст") != "обычный текст" {
		t.Fatal("plain text changed")
	}
}

// Поддельная панель не гоняет полные сборы подряд: следующий не раньше minCollectGap после прошлого
func TestCollectGapLeft(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if collectGapLeft(time.Time{}, now) != 0 {
		t.Fatal("first collection must not wait")
	}
	if got := collectGapLeft(now.Add(-time.Minute), now); got != minCollectGap-time.Minute {
		t.Fatalf("gap left: %s", got)
	}
	if collectGapLeft(now.Add(-minCollectGap-time.Second), now) != 0 {
		t.Fatal("gap passed but still waiting")
	}
}

// Нехватка места во временном каталоге Syft (ограниченный tmpfs) видна в errors отчета, а не роняет сбор
func TestSyftNoSpaceCounted(t *testing.T) {
	sbomTmpFull.Store(0)
	defer sbomTmpFull.Store(0)
	full := &os.PathError{Op: "write", Path: "/tmp/syft-archive-1/x.jar", Err: syscall.ENOSPC}
	if !isNoSpace(full) || !isNoSpace(fmt.Errorf("copy: %w", full)) || !isNoSpace(errors.New("write /tmp/x: file too large")) ||
		isNoSpace(errors.New("zip: not a valid zip file")) || isNoSpace(nil) {
		t.Fatal("isNoSpace")
	}
	var l tmpLogger
	l.Debugf("unable to extract %s: %v", "nested.jar", full)
	l.WithFields("error", full, "path", "/srv/app.jar").Debug("skipping archive")
	l.Warn("unrelated", errors.New("boom"))
	countTmpUnknowns(map[file.Coordinates][]string{
		{RealPath: "/srv/big.jar"}: {"unable to read java archive: write /tmp/syft-1/big.jar: no space left on device"},
		{RealPath: "/srv/bad.jar"}: {"zip: not a valid zip file"},
	})
	if got := sbomTmpFull.Load(); got != 3 {
		t.Fatalf("counted %d", got)
	}
	old := tmpSandboxErr
	tmpSandboxErr = nil
	defer func() { tmpSandboxErr = old }()
	if note := tmpNote(); !strings.Contains(note, "was full") || !strings.Contains(note, "3 times") {
		t.Fatalf("note: %q", note)
	}
}

// Ограниченный /tmp: tmpfs не больше tmpLimitedMax
func TestTmpLimited(t *testing.T) {
	if tmpLimited(t.TempDir()) {
		var sf unix.Statfs_t
		_ = unix.Statfs(t.TempDir(), &sf)
		if int64(sf.Type) != unix.TMPFS_MAGIC || int64(sf.Blocks)*int64(sf.Bsize) > tmpLimitedMax {
			t.Fatal("tmpLimited on an unlimited directory")
		}
	}
	if tmpLimited("/proc") || tmpLimited(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("tmpLimited on proc or a missing directory")
	}
}

// Узел проверки: часовой предел по всем заданиям, лишнее не проверяется и отмечается для панели
func TestProbeHourlyBudget(t *testing.T) {
	b := &checkBudget{limit: 100, window: time.Hour}
	t0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	if n := b.take(t0, 60); n != 60 {
		t.Fatalf("first: %d", n)
	}
	if n := b.take(t0.Add(time.Minute), 60); n != 40 {
		t.Fatalf("second: %d", n)
	}
	if n := b.take(t0.Add(2*time.Minute), 10); n != 0 {
		t.Fatalf("over limit: %d", n)
	}
	if n := b.take(t0.Add(time.Hour+30*time.Second), 70); n != 60 {
		t.Fatalf("after the first left the window: %d", n)
	}
	var none *checkBudget
	if none.take(t0, 5000) != 5000 {
		t.Fatal("nil budget limits")
	}

	a, c := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	task := probeTask{ID: "t", Budget: time.Minute, Targets: []probeTarget{
		{AssetID: 1, Addr: a, Ports: []uint16{22, 80, 443}}, {AssetID: 2, Addr: c, Ports: []uint16{25, 587}}}}
	cut := task.firstChecks(4)
	if cut.checks() != 4 || cut.OverLimit != 1 || len(cut.Targets) != 2 || len(cut.Targets[1].Ports) != 1 || task.checks() != 5 {
		t.Fatalf("cut: %+v", cut)
	}
	if note := probeNote(cut, 4); !strings.Contains(note, "skipped 1 ports") {
		t.Fatalf("note: %q", note)
	}
	if zero := task.firstChecks(0); zero.checks() != 0 || zero.OverLimit != 5 {
		t.Fatalf("zero: %+v", zero)
	}
	if same := task.firstChecks(10); same.checks() != 5 || same.OverLimit != 0 {
		t.Fatalf("all: %+v", same)
	}
}
