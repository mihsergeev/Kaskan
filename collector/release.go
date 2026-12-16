package main

// Проверка подписанных выпусков kaskan-agent, общая для самообновления на Linux (update.go) и установки
// самим exe на Windows (install_windows.go): вшитые ключи релиза, разбор манифеста, подпись, сравнение версий.

import (
	"crypto/ed25519"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

//go:embed signing-keys.txt
var signingKeysText string

// trustedKeys - открытые ключи подписи сборок, вшитые в бинарник. Тесты подставляют свои.
var trustedKeys = mustParseSigningKeys(signingKeysText)

const (
	manifestHeader = "kaskan-agent-manifest 1"
	maxManifest    = 4096
	maxSignature   = 512
)

var (
	releaseVersionRe = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,32}$`)
	artifactRe       = regexp.MustCompile(`^linux-(amd64|arm64) ([0-9a-f]{64}) ([0-9]{1,12})$`)
	// сборки Windows: у каждого манифеста своя строка - windows-amd64 (manifest-windows.txt) и
	// windows-amd64-legacy (manifest-windows-legacy.txt); чужая строка - порча манифеста
	windowsArtifactRe = regexp.MustCompile(`^windows-(amd64) ([0-9a-f]{64}) ([0-9]{1,12})$`)
	legacyArtifactRe  = regexp.MustCompile(`^windows-(amd64-legacy) ([0-9a-f]{64}) ([0-9]{1,12})$`)
	nonDigitsRe       = regexp.MustCompile(`[^0-9]+`)
)

func parseSigningKeys(text string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad signing key %q", clip(line, 60))
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys, nil
}

func mustParseSigningKeys(text string) []ed25519.PublicKey {
	keys, err := parseSigningKeys(text)
	if err != nil {
		panic(err)
	}
	return keys
}

// keyFingerprint - отпечаток в форме SHA256:... (как в SECURITY.md и установщике)
func keyFingerprint(k ed25519.PublicKey) string {
	sum := sha256.Sum256(k)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
}

// ---------------------------------------------------------------- манифест

type releaseArtifact struct {
	SHA256 string
	Size   int64
}

// releaseManifest - manifest.txt (тот же формат разбирают install.sh и backend dist.py)
type releaseManifest struct {
	Version    string
	Released   string
	MinVersion string
	Artifacts  map[string]releaseArtifact
}

func parseManifest(data []byte) (releaseManifest, error) {
	return parseManifestLines(data, artifactRe)
}

// parseManifestLines - манифест со строками сборок по artifact (linux-* в manifest.txt, windows-* в манифестах
// Windows); незнакомая строка - порча
func parseManifestLines(data []byte, artifact *regexp.Regexp) (releaseManifest, error) {
	m := releaseManifest{Artifacts: map[string]releaseArtifact{}}
	bad := errors.New("bad manifest")
	if len(data) > maxManifest {
		return m, bad
	}
	lines := strings.Split(string(data), "\n")
	if lines[0] != manifestHeader {
		return m, bad
	}
	for _, line := range lines[1:] {
		switch {
		case line == "":
		case strings.HasPrefix(line, "version "):
			m.Version = line[len("version "):]
		case strings.HasPrefix(line, "released "):
			m.Released = line[len("released "):]
		case strings.HasPrefix(line, "min_version "):
			m.MinVersion = line[len("min_version "):]
			if !releaseVersionRe.MatchString(m.MinVersion) {
				return m, bad
			}
		default:
			a := artifact.FindStringSubmatch(line)
			if a == nil {
				return m, bad
			}
			var size int64
			if _, err := fmt.Sscan(a[3], &size); err != nil {
				return m, bad
			}
			m.Artifacts[a[1]] = releaseArtifact{SHA256: a[2], Size: size}
		}
	}
	if !releaseVersionRe.MatchString(m.Version) || len(m.Artifacts) == 0 {
		return m, bad
	}
	return m, nil
}

// verifyManifest - подпись манифеста одним из ключей keys (вшитых). Возвращает отпечаток ключа.
func verifyManifest(data, sigText []byte, keys []ed25519.PublicKey) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("no signing keys are built into this agent")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("manifest signature is damaged")
	}
	for _, k := range keys {
		if ed25519.Verify(k, data, sig) {
			return keyFingerprint(k), nil
		}
	}
	return "", errors.New("manifest signature does not match any signing key built into the agent")
}

// versionLess - a младше b: числовые поля по порядку, как ver_lt в install.sh и
// version_less в dist.py (0.9.1 < 0.10.0, нечисловые части - разделители). Пред-выпуск - дефис и буква
// (1.0.0-rc1, 1.0.0-beta.2) - младше выпуска с теми же числами: иначе 1.0.0-rc1 считался новее 1.0.0
// (лишнее поле 1). Цифры после дефиса (0.12.0-1) - пересборка, она новее, как раньше.
func versionLess(a, b string) bool {
	ca, pa := splitPrerelease(strings.TrimPrefix(a, "v"))
	cb, pb := splitPrerelease(strings.TrimPrefix(b, "v"))
	if c := cmpFields(ca, cb); c != 0 {
		return c < 0
	}
	if pa == "" || pb == "" {
		return pa != "" && pb == ""
	}
	// оба пред-выпуска: сначала метка (alpha < beta < rc), затем ее числа
	la, lb := leadingLetters(pa), leadingLetters(pb)
	if la != lb {
		return la < lb
	}
	return cmpFields(pa, pb) < 0
}

// splitPrerelease - "1.0.0-rc1" -> ("1.0.0", "rc1"); без дефиса с буквой после него - (v, "")
func splitPrerelease(v string) (core, pre string) {
	for i := 0; i+1 < len(v); i++ {
		if c := v[i+1]; v[i] == '-' && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return v[:i], strings.ToLower(v[i+1:])
		}
	}
	return v, ""
}

func leadingLetters(s string) string {
	i := 0
	for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
		i++
	}
	return s[:i]
}

// cmpFields - числовые поля по порядку (недостающее - ноль)
func cmpFields(a, b string) int {
	x := nonDigitsRe.Split(a, -1)
	y := nonDigitsRe.Split(b, -1)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q string
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if c := cmpDigits(p, q); c != 0 {
			return c
		}
	}
	return 0
}

// cmpDigits сравнивает десятичные числа любой длины ("" - ноль)
func cmpDigits(p, q string) int {
	p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
	if len(p) != len(q) {
		if len(p) < len(q) {
			return -1
		}
		return 1
	}
	return strings.Compare(p, q)
}
