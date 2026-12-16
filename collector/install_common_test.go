package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestServiceSID(t *testing.T) {
	// SID службы WinDefend - известное значение (sc.exe showsid WinDefend)
	if got := serviceSID("WinDefend"); got != "S-1-5-80-1913148863-3492339771-4165695881-2087618961-4109116736" {
		t.Fatalf("WinDefend: %s", got)
	}
	if serviceSID("kaskan-agent") != serviceSID("KASKAN-AGENT") {
		t.Fatal("the service SID must not depend on case")
	}
	if got := serviceSID("kaskan-agent"); got != "S-1-5-80-2010717336-434319082-2529417243-78135908-2279269916" {
		t.Fatalf("kaskan-agent: %s", got)
	}
}

func TestWindowsManifest(t *testing.T) {
	if m, s := windowsManifest(true); m != "manifest-windows-legacy.txt" || s != "manifest-windows-legacy.sig" {
		t.Fatal(m, s)
	}
	if m, _ := windowsManifest(false); m != "manifest-windows.txt" {
		t.Fatal(m)
	}
	sha := strings.Repeat("ab", 32)
	text := "kaskan-agent-manifest 1\nversion 0.12.0\nreleased 2026-12-12T10:00:00Z\nmin_version 0.12.0\n" +
		"windows-amd64-legacy " + sha + " 5677056\n"
	m, err := parseWindowsManifest([]byte(text), true)
	if err != nil || m.Version != "0.12.0" || m.MinVersion != "0.12.0" || m.Artifacts["amd64-legacy"].Size != 5677056 ||
		m.Artifacts["amd64-legacy"].SHA256 != sha {
		t.Fatalf("%+v %v", m, err)
	}
	// строка Linux в манифесте Windows - порча, и наоборот
	for _, bad := range []string{
		"kaskan-agent-manifest 1\nversion 0.12.0\nlinux-amd64 " + sha + " 10\n",
		"kaskan-agent-manifest 1\nversion 0.12.0\nwindows-arm64 " + sha + " 10\n",
		"kaskan-agent-manifest 1\nversion 0.12.0\n",
		"kaskan-agent-manifest 2\nversion 0.12.0\nwindows-amd64 " + sha + " 10\n",
	} {
		if _, err := parseWindowsManifest([]byte(bad), true); err == nil {
			t.Fatalf("accepted %q", bad)
		}
		if _, err := parseWindowsManifest([]byte(bad), false); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	// у каждого манифеста Windows своя строка: legacy-сборка в manifest-windows.txt и обычная в
	// manifest-windows-legacy.txt - порча
	plain := "kaskan-agent-manifest 1\nversion 0.12.0\nwindows-amd64 " + sha + " 10\n"
	if m, err := parseWindowsManifest([]byte(plain), false); err != nil || m.Artifacts["amd64"].Size != 10 {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := parseWindowsManifest([]byte(plain), true); err == nil {
		t.Fatal("manifest-windows-legacy.txt must refuse a windows-amd64 line")
	}
	if _, err := parseWindowsManifest([]byte(text), false); err == nil {
		t.Fatal("manifest-windows.txt must refuse a windows-amd64-legacy line")
	}
	if _, err := parseManifest([]byte("kaskan-agent-manifest 1\nversion 0.12.0\nwindows-amd64-legacy " + sha + " 10\n")); err == nil {
		t.Fatal("manifest.txt must refuse a windows line")
	}
}

func TestWindowsManifestSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	data := []byte("kaskan-agent-manifest 1\nversion 0.12.0\nwindows-amd64-legacy " + strings.Repeat("0", 64) + " 1\n")
	sig := []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n")
	if fp, err := verifyManifest(data, sig, []ed25519.PublicKey{other, pub}); err != nil || fp != keyFingerprint(pub) {
		t.Fatal(fp, err)
	}
	if _, err := verifyManifest(data, sig, []ed25519.PublicKey{other}); err == nil {
		t.Fatal("a manifest signed by a key that is not built in must be refused")
	}
	tampered := append([]byte{}, data...)
	tampered[len(tampered)-2] = '2'
	if _, err := verifyManifest(tampered, sig, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("a changed manifest must be refused")
	}
}

func TestEnrollBody(t *testing.T) {
	var got map[string]any
	if err := json.Unmarshal(enrollBody("WIN-2008R2\"; x", "6.1.7601", "amd64-legacy"), &got); err != nil {
		t.Fatal(err)
	}
	if got["mode"] != "agent" || got["hostname"] != "WIN-2008R2x" || got["os_id"] != "windows" ||
		got["os_version"] != "6.1.7601" || got["arch"] != "amd64-legacy" {
		t.Fatalf("%v", got)
	}
	if keys, ok := got["host_keys"].([]any); !ok || len(keys) != 0 {
		t.Fatalf("host_keys: %v", got["host_keys"])
	}
	if n := len(enrollHostname(strings.Repeat("a", 300))); n != 200 {
		t.Fatal(n)
	}
}

func TestEnrollAnswerAndTokens(t *testing.T) {
	a := parseInstallAnswer("mode=agent\nconnection=12\r\nagent_token=ksa_abcDEF-123_x\npoll_seconds=60\n")
	if a["agent_token"] != "ksa_abcDEF-123_x" || a["connection"] != "12" || a["poll_seconds"] != "60" {
		t.Fatalf("%v", a)
	}
	for tok, ok := range map[string]bool{"kse_abc-DEF_1": true, "ksa_abc": false, "kse_": false, "kse_a b": false,
		"kse_a\n": false} {
		if installTokenRe.MatchString(tok) != ok {
			t.Fatalf("%q", tok)
		}
	}
	if !agentTokenRe.MatchString("ksa_x") || agentTokenRe.MatchString("kse_x") {
		t.Fatal("agent token")
	}
}

func TestInstallPanelError(t *testing.T) {
	cases := map[error]string{
		panelError{Code: 403, Body: `{"detail":"ip_denied","reason":"192.0.2.10"}`}: "came from 192.0.2.10",
		panelError{Code: 401, Body: "{}"}:                                           "installation token",
		panelError{Code: 429, Body: "{}"}:                                           "wait 15 minutes",
		panelError{Code: 503, Body: "{}"}:                                           "answered 503",
		errors.New("dial tcp: timeout"):                                             "unreachable",
	}
	for in, want := range cases {
		if got := installPanelError(in, "https://panel.example.invalid").Error(); !strings.Contains(got, want) {
			t.Fatalf("%v -> %s", in, got)
		}
	}
}

func TestDataSDDL(t *testing.T) {
	svc := serviceSID("kaskan-agent")
	for _, s := range []string{dataDirSDDL(svc), stateDirSDDL(svc), confSDDL(svc)} {
		// владелец Administrators, DACL защищен от наследования, только SYSTEM, Administrators и служба
		if !strings.HasPrefix(s, "O:BAG:SYD:PAI(") || !strings.Contains(s, ";;;"+svc+")") || strings.Contains(s, ";;;BU)") ||
			strings.Count(s, "(A;") != 3 {
			t.Fatal(s)
		}
	}
}

// multiSZ16 - значение REG_MULTI_SZ, как его хранит реестр: строки через нуль и завершающий нуль
func multiSZ16(items ...string) []byte {
	var out []byte
	for _, s := range items {
		for _, c := range utf16.Encode([]rune(s)) {
			out = binary.LittleEndian.AppendUint16(out, c)
		}
		out = append(out, 0, 0)
	}
	return append(out, 0, 0)
}

func TestSplitMultiSZ(t *testing.T) {
	// удаление - пустая цель: пустые строки внутри списка сохраняются
	got := splitMultiSZ(multiSZ16(`\??\C:\a.txt`, "", `\??\C:\b`, `!\??\C:\c`))
	want := []string{`\??\C:\a.txt`, "", `\??\C:\b`, `!\??\C:\c`}
	if strings.Join(got, "|") != strings.Join(want, "|") || len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	if got := splitMultiSZ(multiSZ16(`\??\C:\Програм\файл`, "")); len(got) != 2 || got[0] != `\??\C:\Програм\файл` {
		t.Fatalf("non-ASCII: %q", got)
	}
	if got := splitMultiSZ(nil); got != nil {
		t.Fatalf("empty: %q", got)
	}
	if got := splitMultiSZ([]byte{0, 0, 0, 0}); got != nil {
		t.Fatalf("only terminators: %q", got)
	}
}

func TestPendingConflicts(t *testing.T) {
	dirs := []string{`C:\Program Files\Kaskan`, `C:\ProgramData\Kaskan`}
	items := splitMultiSZ(multiSZ16(
		`\??\C:\Program Files\Kaskan\kaskan-agent.exe.0123456789ab.old`, "", // наш - не мешает
		`\??\C:\Program Files\Kaskan`, "", // сам каталог: непустой не удаляется
		`\??\C:\Program Files\Kaskan\kaskan-agent.exe`, "", // удалит новый exe
		`\??\C:\PROGRAM FILES\KASKAN\release.json`, "", // регистр не важен
		`\??\C:\Windows\Temp\x.tmp`, "", // чужой каталог
		`\??\C:\Windows\Temp\evil.exe`, `!\??\C:\Program Files\Kaskan\kaskan-agent.exe`, // подмена
		`\??\C:\Program Files\Kaskan`, `\??\C:\Program Files\Kaskan-moved`, // переименование каталога
		`\??\C:\ProgramData\Kaskan\agent.conf`, "",
		`\??\C:\Program Files\KaskanOther\x`, "", // похожее имя - не наш каталог
		`\??\C:\Program Files\Kaskan\kaskan-agent.exe.old`, "", // не наш формат .old
	))
	got := pendingConflicts(items, dirs, nil)
	want := []string{
		`\??\C:\Program Files\Kaskan\kaskan-agent.exe`,
		`\??\C:\PROGRAM FILES\KASKAN\release.json`,
		`\??\C:\Windows\Temp\evil.exe -> \??\C:\Program Files\Kaskan\kaskan-agent.exe`,
		`\??\C:\Program Files\Kaskan -> \??\C:\Program Files\Kaskan-moved`,
		`\??\C:\ProgramData\Kaskan\agent.conf`,
		`\??\C:\Program Files\Kaskan\kaskan-agent.exe.old`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// короткие имена 8.3 приводятся canon
	canon := func(p string) string { return strings.Replace(p, `C:\PROGRA~1`, `C:\Program Files`, 1) }
	if got := pendingConflicts([]string{`\??\C:\PROGRA~1\Kaskan\kaskan-agent.exe`, ""}, dirs, canon); len(got) != 1 {
		t.Fatalf("8.3: %q", got)
	}
	// пусто и нечетное число строк (источник без цели - удаление)
	if got := pendingConflicts(nil, dirs, nil); got != nil {
		t.Fatalf("nil: %q", got)
	}
	if got := pendingConflicts([]string{`\??\C:\Program Files\Kaskan\version.txt`}, dirs, nil); len(got) != 1 {
		t.Fatalf("odd: %q", got)
	}
}
