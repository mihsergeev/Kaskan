//go:build linux

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Все данные в тестах синтетические.

const dpkgStatus = `Package: openssh-server
Status: install ok installed
Priority: optional
Architecture: amd64
Source: openssh (1:9.6p1-3ubuntu13.5)
Version: 1:9.6p1-3ubuntu13.5
Description: secure shell (SSH) server
 multi-line description

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0

Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc
Version: 2.39-0ubuntu8.3
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs := parseDpkgStatus([]byte(dpkgStatus))
	if len(pkgs) != 2 {
		t.Fatalf("want 2 installed packages, got %d: %+v", len(pkgs), pkgs)
	}
	p := pkgs[0]
	if p.Name != "openssh-server" || p.Version != "1:9.6p1-3ubuntu13.5" || p.Source != "openssh" ||
		p.SourceVersion != "1:9.6p1-3ubuntu13.5" || p.Arch != "amd64" || p.Type != "deb" {
		t.Fatalf("bad package: %+v", p)
	}
	if pkgs[1].Source != "glibc" || pkgs[1].SourceVersion != "" {
		t.Fatalf("source without version: %+v", pkgs[1])
	}
}

func TestParseApkAndRpm(t *testing.T) {
	apk := parseApkInstalled([]byte("C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\nP:busybox\nV:1.36.1-r29\nA:x86_64\n"))
	if len(apk) != 2 || apk[0].Name != "musl" || apk[0].Source != "musl" || apk[1].Version != "1.36.1-r29" {
		t.Fatalf("apk: %+v", apk)
	}
	rpm := parseRpmQuery([]byte("openssl\t1:3.0.7-27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
		"gpg-pubkey\t(none):abc-def\t(none)\t(none)\nbash\t(none):5.1.8-9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n"))
	if len(rpm) != 2 || rpm[0].Version != "1:3.0.7-27.el9" || rpm[1].Version != "5.1.8-9.el9" ||
		rpm[1].Source != "bash-5.1.8-9.el9" {
		t.Fatalf("rpm: %+v", rpm)
	}
}

func TestDecodeProcAddr(t *testing.T) {
	cases := map[string]string{
		"0100007F:0016":                         "127.0.0.1:22",
		"00000000:01BB":                         "0.0.0.0:443",
		"00000000000000000000000000000000:0050": ":::80",
		"0000000000000000FFFF00000200000A:1F90": "10.0.0.2:8080",
		"B80D0120000000000000000001000000:0035": "2001:db8::1:53",
	}
	for in, want := range cases {
		ip, port, err := decodeProcAddr(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got := ip + ":" + strconv.Itoa(port)
		if got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0200000A:0016 0300000A:D431 01 00000000:00000000 02:00095E9A 00000000     0        0 33333 4 0000000000000000 20 4 30 10 -1
`

func TestParseProcNet(t *testing.T) {
	socks := parseProcNet([]byte(procTCP), "tcp")
	if len(socks) != 2 {
		t.Fatalf("want 2 listening, got %+v", socks)
	}
	if socks[0].port != 22 || socks[0].addr != "0.0.0.0" || socks[0].inode != "12345" {
		t.Fatalf("bad socket %+v", socks[0])
	}
	if socks[1].port != 5432 || socks[1].uid != 112 {
		t.Fatalf("bad socket %+v", socks[1])
	}
}

func TestShadowNeverLeaksHash(t *testing.T) {
	shadow := "root:$6$saltsalt$SYNTHETICHASHSYNTHETICHASH:19000:0:99999:7:::\n" +
		"empty::19000:0:99999:7:::\nlocked:!$6$x$y:19000::::::\nsvc:*:19000::::::\nnopw:!:19000::::::\n"
	st := parseShadow([]byte(shadow))
	want := map[string]string{"root": "set", "empty": "empty", "locked": "locked", "svc": "none", "nopw": "none"}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: got %q want %q", k, st[k], v)
		}
	}
	b, _ := json.Marshal(st)
	if bytes.Contains(b, []byte("SYNTHETICHASH")) || bytes.Contains(b, []byte("$6$")) {
		t.Fatal("hash leaked into output")
	}
}

func TestParseSudoers(t *testing.T) {
	data := "# comment NOPASSWD\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n" +
		"deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app\n" +
		"%ops ALL=(ALL) \\\n  NOPASSWD: ALL\n@includedir /etc/sudoers.d\n"
	rules := parseSudoers("/etc/sudoers", []byte(data))
	if len(rules) != 2 || !strings.HasPrefix(rules[0].Rule, "deploy ") || rules[1].Rule != "%ops ALL=(ALL) NOPASSWD: ALL" {
		t.Fatalf("rules: %+v", rules)
	}
}

func TestAuthorizedKeys(t *testing.T) {
	// ключ синтетический: тип и base64 корректны, значение - не настоящий ключ
	data := "# keys\n" +
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx ops@example.invalid\n" +
		`restrict,from="192.0.2.10",command="sudo -n /usr/local/libexec/kaskan/kaskan-agent collect --stdout --mode ssh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx kaskan-panel` + "\n" +
		"garbage line\n"
	keys := parseAuthorizedKeys("ops", "/home/ops/.ssh/authorized_keys", []byte(data))
	if len(keys) != 2 {
		t.Fatalf("want 2 keys, got %+v", keys)
	}
	if !strings.HasPrefix(keys[0].Fingerprint, "SHA256:") || keys[0].Comment != "ops@example.invalid" {
		t.Fatalf("key: %+v", keys[0])
	}
	if strings.Join(keys[1].Options, ",") != "command,from,restrict" {
		t.Fatalf("options: %+v", keys[1].Options)
	}
	b, _ := json.Marshal(keys)
	if bytes.Contains(b, []byte("AAAAC3")) || bytes.Contains(b, []byte("192.0.2.10")) {
		t.Fatal("key material or option values leaked")
	}
}

func TestKeyFiles(t *testing.T) {
	u := passwdEntry{name: "ops", uid: 1001, home: "/home/ops"}
	got := keyFiles(".ssh/authorized_keys /etc/ssh/keys/%u", u)
	if strings.Join(got, " ") != "/home/ops/.ssh/authorized_keys /etc/ssh/keys/ops" {
		t.Fatalf("got %v", got)
	}
}

func TestParseSshdT(t *testing.T) {
	cfg := parseSshdT([]byte("port 22\nport 2221\npermitrootlogin prohibit-password\npasswordauthentication no\n" +
		"hostkey /etc/ssh/ssh_host_ed25519_key\nsubsystem sftp /usr/lib/openssh/sftp-server\n"))
	if cfg["port"] != "22 2221" || cfg["permitrootlogin"] != "prohibit-password" || cfg["passwordauthentication"] != "no" {
		t.Fatalf("cfg %+v", cfg)
	}
	if _, ok := cfg["hostkey"]; ok {
		t.Fatal("host key paths are not needed")
	}
	// аргументы AuthorizedKeysCommand (токены в заголовках и адресах) в отчет не идут
	cfg = parseSshdT([]byte("authorizedkeyscommand /usr/local/bin/keys --header Authorization:Bearer-S3cr3t %u\n" +
		"authorizedkeyscommanduser nobody\n"))
	if cfg["authorizedkeyscommand"] != "/usr/local/bin/keys <args>" {
		t.Fatalf("authorizedkeyscommand %q", cfg["authorizedkeyscommand"])
	}
	if cfg = parseSshdT([]byte("authorizedkeyscommand none\n")); cfg["authorizedkeyscommand"] != "none" {
		t.Fatalf("authorizedkeyscommand none: %q", cfg["authorizedkeyscommand"])
	}
}

func TestFirewallParsers(t *testing.T) {
	nft := `{"nftables":[{"metainfo":{"version":"1.1.3"}},{"table":{"family":"inet","name":"filter"}},
{"chain":{"family":"inet","table":"filter","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[]}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[]}}]}`
	rules, policy, err := parseNftJSON([]byte(nft))
	if err != nil || rules != 2 || policy != "drop" {
		t.Fatalf("nft: %d %q %v", rules, policy, err)
	}
	ipt := "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A FORWARD -j DOCKER\nCOMMIT\n"
	rules, policy = parseIptablesSave([]byte(ipt))
	if rules != 2 || policy != "accept" {
		t.Fatalf("iptables: %d %q", rules, policy)
	}
}

func TestOSReleaseAndMounts(t *testing.T) {
	osr := parseOSRelease([]byte("NAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 26.04 LTS\"\n"))
	if osr.ID != "ubuntu" || osr.VersionID != "26.04" || osr.PrettyName != "Ubuntu 26.04 LTS" {
		t.Fatalf("os: %+v", osr)
	}
	mounts := parseMounts([]byte("/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\nproc /proc proc rw 0 0\n"))
	if len(mounts) != 2 || mounts[1].Options != "rw,nosuid,nodev" {
		t.Fatalf("mounts: %+v", mounts)
	}
	ex := mountExcludes([]byte("/dev/sda1 / ext4 rw 0 0\nserver:/data /mnt/my\\040share nfs4 rw 0 0\n/dev/sdb1 /srv ext4 rw 0 0\n"))
	if len(ex) != 1 || ex[0] != "./mnt/my share" {
		t.Fatalf("excludes: %+v", ex)
	}
	// fuse пользователя с табом и обратной косой в имени: тоже исключение, а не обход внутри
	ex = mountExcludes([]byte("u /home/ops/a\\011b\\134c fuse.sshfs rw 0 0\n"))
	if len(ex) != 1 || ex[0] != "./home/ops/a\tb\\\\c" || !newSBOMMatcher(ex).match("./home/ops/a\tb\\c") {
		t.Fatalf("excludes: %q", ex)
	}
	// [x] и * в имени точки монтирования - буквально, а не шаблон (иначе обход зашел бы внутрь)
	ex = mountExcludes([]byte("u /home/ops/[x]* fuse rw 0 0\n"))
	if m := newSBOMMatcher(ex); !m.match("./home/ops/[x]*") || m.match("./home/ops/x1") {
		t.Fatalf("excludes: %q", ex)
	}
	for in, want := range map[string]string{`a\040b`: "a b", `a\012b`: "a\nb", `a\\b`: `a\\b`, `a\9xyz`: `a\9xyz`,
		`tail\04`: `tail\04`, `\134\040`: `\ `} {
		if got := unescapeMountPath(in); got != want {
			t.Errorf("unescapeMountPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckPanelURL(t *testing.T) {
	good := []string{"https://kaskan.example.invalid", "https://192.0.2.5:8443/", "http://127.0.0.1:18140", "http://localhost:8080"}
	bad := []string{"http://kaskan.example.invalid", "ftp://x", "https://user:pw@x.invalid", "https://x.invalid/?a=1", "", "http://192.0.2.5"}
	for _, u := range good {
		if _, err := checkPanelURL(u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range bad {
		if _, err := checkPanelURL(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}

// Полный сбор на синтетическом корне: отчет собирается, кодируется и
// разбирается обратно, ошибки разделов не роняют сбор.
func TestCollectOnFakeRoot(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", "ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n")
	write("var/lib/dpkg/status", dpkgStatus)
	write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nops:x:1001:1001::/home/ops:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")
	write("etc/shadow", "root:$6$s$h:1::::::\ntoor::1::::::\nops:!:1::::::\n")
	write("etc/group", "sudo:x:27:ops\ndocker:x:999:ops,ci\n")
	write("etc/sudoers.d/ops", "ops ALL=(ALL) NOPASSWD: ALL\n")
	write("etc/sudoers.d/README.disabled", "x ALL=(ALL) NOPASSWD: ALL\n")
	write("home/ops/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx ops\n")
	write("var/run/reboot-required", "*** System restart required ***\n")
	write("etc/ufw/ufw.conf", "ENABLED=yes\n")
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()

	r := collect(context.Background(), collectOptions{Mode: "file", Timeout: time.Minute, NoSBOM: true})
	if r.Host.OS.ID != "debian" || len(r.Packages) != 2 || !r.Host.RebootRequired {
		t.Fatalf("host/packages: %+v %d", r.Host.OS, len(r.Packages))
	}
	if strings.Join(r.Users.UID0, ",") != "root,toor" || strings.Join(r.Users.EmptyPassword, ",") != "toor" {
		t.Fatalf("users: %+v", r.Users)
	}
	if len(r.Users.SudoNopasswd) != 1 || len(r.Users.AuthorizedKeys) != 1 || r.Users.PrivilegedGroups["docker"][0] != "ci" {
		t.Fatalf("sudo/keys/groups: %+v", r.Users)
	}
	if !r.Firewall.Active || r.Firewall.UFW != "active" {
		t.Fatalf("firewall: %+v", r.Firewall)
	}
	gz, err := encodeReport(r)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil || back["schema"].(float64) != SchemaVersion {
		t.Fatalf("roundtrip: %v", err)
	}
	if bytes.Contains(raw, []byte("$6$")) {
		t.Fatal("password hash in report")
	}
}

// Регрессия: authorized_keys в домашнем каталоге и файлы из SBOM - под контролем пользователей
// сервера. FIFO вместо файла вешал сбор от root навсегда (open ждет писателя, сбор по SSH держал
// замок), а ссылка на устройство открывала устройство (у /dev/watchdog открытие запускает таймер
// перезагрузки). Такие пути не открываются, обычные файлы и ссылки на них читаются как раньше.
func TestUserControlledPathsOnlyRegularFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx "
	write("etc/passwd", "ops:x:1001:1001::/home/ops:/bin/bash\ndev:x:1002:1002::/home/dev:/bin/bash\n"+
		"qa:x:1003:1003::/home/qa:/bin/bash\neve:x:1004:1004::/home/eve:/bin/bash\n"+
		"fay:x:1005:1005::/home/fay:/bin/bash\ngus:x:1006:1006::/home/gus:/bin/bash\n")
	write("home/ops/.ssh/authorized_keys2", key+"ops\n")
	fifo := filepath.Join(dir, "home/ops/.ssh/authorized_keys")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "home/dev/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(dir, "home/dev/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	write("home/qa/keys", key+"qa\n")
	if err := os.MkdirAll(filepath.Join(dir, "home/qa/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../keys", filepath.Join(dir, "home/qa/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	// ссылка на ключи root в закрытом /root (владелец допустим): раньше они попадали в отчет под именем eve,
	// хотя sshd с правами eve этот файл не прочел бы
	write("root/.ssh/authorized_keys", key+"root\n")
	if err := os.MkdirAll(filepath.Join(dir, "home/eve/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../root/.ssh/authorized_keys", filepath.Join(dir, "home/eve/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	// жесткая ссылка на тот же файл root (fs.protected_hardlinks=0): путь внутри домашнего каталога, но файл
	// чужой и закрыт - тоже не ключи gus
	if err := os.Chmod(filepath.Join(dir, "root/.ssh/authorized_keys"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "home/gus/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "root/.ssh/authorized_keys"), filepath.Join(dir, "home/gus/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	// ссылка на открытый всем файл вне домашнего каталога (общий каталог ключей) читается, как и sshd
	write("etc/ssh/keys/fay", key+"fay\n")
	if err := os.MkdirAll(filepath.Join(dir, "home/fay/.ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../etc/ssh/keys/fay", filepath.Join(dir, "home/fay/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "root"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()

	done := make(chan *Report, 1)
	go func() {
		r := &Report{}
		collectUsers(context.Background(), r)
		done <- r
	}()
	var r *Report
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("collectUsers hangs on a FIFO in a home directory")
	}
	var got []string
	for _, k := range r.Users.AuthorizedKeys {
		got = append(got, k.User+":"+k.Comment)
	}
	if strings.Join(got, ",") != "fay:fay,ops:ops,qa:qa" {
		t.Fatalf("authorized keys: %v", got)
	}
	if !strings.Contains(strings.Join(r.Errors, " "), "a link to a file the user cannot read") {
		t.Fatalf("skipped link not reported: %v", r.Errors)
	}
	if _, err := readSmall("home/dev/.ssh/authorized_keys", 1024); !errors.Is(err, errNotRegular) {
		t.Fatalf("device behind a symlink: %v", err)
	}
	if _, err := readSmall("home/nobody/.ssh/authorized_keys", 1024); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}

	hashed := make(chan error, 2)
	go func() {
		_, _, err := hashFile(fifo, &budget{bytes: 1 << 20, files: 10}, true)
		hashed <- err
	}()
	go func() {
		_, err := md5File(filepath.Join(dir, "home/dev/.ssh/authorized_keys"), &budget{bytes: 1 << 20, files: 10})
		hashed <- err
	}()
	for range 2 {
		select {
		case err := <-hashed:
			if !errors.Is(err, errNotRegular) {
				t.Fatalf("hash of a FIFO or a device: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("hashing a FIFO from the SBOM hangs")
		}
	}
}

// Регрессия: на сервере Kubernetes 15 образов без SBOM резервировали ~11.5 минут из 15 и SBOM
// хоста не успевал (file count before SBOM did not finish in time). Резерв под образы - не больше
// трети времени сбора, без образов - только 20 секунд на отправку.
func TestSBOMReserveCapped(t *testing.T) {
	timeout := 15 * time.Minute
	if got := sbomReserve(0, timeout); got != 20*time.Second {
		t.Fatalf("no images: reserve %v, want 20s", got)
	}
	if got := sbomReserve(2, timeout); got != 20*time.Second+90*time.Second {
		t.Fatalf("2 images: reserve %v, want 1m50s", got)
	}
	if got := sbomReserve(15, timeout); got != 20*time.Second+5*time.Minute {
		t.Fatalf("15 images: reserve %v, want 5m20s (capped at a third)", got)
	}
	if host := timeout - sbomReserve(maxImageSBOMs, timeout); host < 9*time.Minute {
		t.Fatalf("host SBOM keeps only %v of %v", host, timeout)
	}
}

// Регрессия (ревью): вывод утилиты сверх maxToolOutput обрезался молча, и обрезанный iptables-save давал неверную
// доступность портов. Теперь это ошибка, а вывод в пределе остается
func TestRunToolReportsTruncatedOutput(t *testing.T) {
	if _, err := findTool("head"); err != nil {
		t.Skip("no head")
	}
	out, err := runTool(context.Background(), 20, "head", "-c", strconv.Itoa(maxToolOutput+10), "/dev/zero")
	if !errors.Is(err, errToolOutputTruncated) || len(out) != maxToolOutput {
		t.Fatalf("over the limit: %d bytes, %v", len(out), err)
	}
	out, err = runTool(context.Background(), 20, "head", "-c", "100", "/dev/zero")
	if err != nil || len(out) != 100 {
		t.Fatalf("small output: %d bytes, %v", len(out), err)
	}
}
