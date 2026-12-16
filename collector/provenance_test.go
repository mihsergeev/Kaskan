//go:build linux

package main

import (
	"context"
	"crypto/md5" //nolint:gosec
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func md5hex(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec
	return hex.EncodeToString(h[:])
}

func withRoot(t *testing.T, dir string) {
	t.Helper()
	old := rootDir
	rootDir = dir
	t.Cleanup(func() { rootDir = old })
}

func usrmerge(t *testing.T, dir string) {
	t.Helper()
	for _, d := range []string{"usr/bin", "usr/lib"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("usr/bin", filepath.Join(dir, "bin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/lib", filepath.Join(dir, "lib")); err != nil {
		t.Fatal(err)
	}
}

// Пакет с измененным файлом (не тем, что в SBOM), целый пакет, пакет без md5sums, отведенный
// путь (dpkg-divert), отсутствующий файл документации и путь со старым /lib при usrmerge.
func TestFileIntegrity(t *testing.T) {
	dir := t.TempDir()
	usrmerge(t, dir)
	withRoot(t, dir)
	const meta = "usr/lib/python3/dist-packages/PyJWT-2.10.1.dist-info/METADATA"
	const code = "usr/lib/python3/dist-packages/jwt/api_jws.py"
	writeFile(t, dir, meta, "Name: PyJWT\n")
	writeFile(t, dir, code, "patched by hand\n")
	writeFile(t, dir, "var/lib/dpkg/info/python3-jwt.md5sums",
		md5hex("Name: PyJWT\n")+"  "+meta+"\n"+
			md5hex("original\n")+"  "+code+"\n"+
			md5hex("doc\n")+"  usr/share/doc/python3-jwt/copyright\n")
	// целый пакет; файл в md5sums по старому пути /lib (usrmerge)
	writeFile(t, dir, "usr/lib/x86_64-linux-gnu/libssl.so.3", "lib\n")
	writeFile(t, dir, "var/lib/dpkg/info/libssl3t64:amd64.md5sums",
		md5hex("lib\n")+"  lib/x86_64-linux-gnu/libssl.so.3\n")
	// отведенный путь: по нему лежит файл другого пакета
	writeFile(t, dir, "usr/bin/tool", "other package\n")
	writeFile(t, dir, "var/lib/dpkg/info/tool.md5sums", md5hex("tool\n")+"  usr/bin/tool\n")
	writeFile(t, dir, "var/lib/dpkg/diversions", "/usr/bin/tool\n/usr/bin/tool.distrib\nlocal\n")

	owners := map[string]string{
		meta:                                    "python3-jwt",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3": "libssl3t64:amd64",
		"/usr/bin/tool":                         "tool",
		"/usr/lib/node/x/package.json":          "nodejs",
	}
	fi := verifyOwners(context.Background(), owners, &budget{bytes: 1 << 20, files: 100})
	if !fi.Checked {
		t.Fatalf("not checked: %+v", fi)
	}
	jwt := fi.Packages["python3-jwt"]
	if jwt.Status != integrityChanged || jwt.Files != 2 || jwt.Missing != 1 || jwt.ChangedCount != 1 ||
		len(jwt.Changed) != 1 || jwt.Changed[0].Path != "/"+code || jwt.Changed[0].MD5 != md5hex("patched by hand\n") {
		t.Fatalf("python3-jwt: %+v", jwt)
	}
	// METADATA сам совпал: по пути - ok, а пакет в целом изменен (панель смотрит на оба)
	if fi.Paths[meta] != integrityOK {
		t.Fatalf("meta path: %q", fi.Paths[meta])
	}
	if p := fi.Packages["libssl3t64:amd64"]; p.Status != integrityOK || p.Files != 1 {
		t.Fatalf("libssl: %+v", p)
	}
	if fi.Paths["/usr/lib/x86_64-linux-gnu/libssl.so.3"] != integrityOK {
		t.Fatalf("libssl path: %v", fi.Paths)
	}
	if p := fi.Packages["tool"]; p.Status != integrityOK || p.Files != 0 {
		t.Fatalf("diverted: %+v", p)
	}
	if p := fi.Packages["nodejs"]; p.Status != integrityNoSums {
		t.Fatalf("no md5sums: %+v", p)
	}
	if _, ok := fi.Paths["/usr/lib/node/x/package.json"]; ok {
		t.Fatal("path of a package without md5sums got a verdict")
	}

	// лимит чтения: пакет не сверен, а не «целый»
	fi = verifyOwners(context.Background(), owners, &budget{bytes: 4, files: 100})
	if fi.Checked || fi.Packages["python3-jwt"].Status != integrityUnchecked || fi.Error == "" {
		t.Fatalf("budget: %+v %+v", fi, fi.Packages["python3-jwt"])
	}
	if _, ok := fi.Paths[meta]; ok {
		t.Fatal("unchecked package got a path verdict")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if fi = verifyOwners(ctx, owners, &budget{bytes: 1 << 20, files: 100}); fi.Checked || fi.Error != "timeout" {
		t.Fatalf("cancelled: %+v", fi)
	}

	// без проверенных владельцев блока нет
	r := &Report{}
	collectFileIntegrity(context.Background(), r)
	if r.FileIntegrity != nil {
		t.Fatal("integrity without owners")
	}
}

const goSBOM = `{"bomFormat":"CycloneDX","components":[
{"bom-ref":"a","type":"library","name":"github.com/example/app","version":"v0.0.0-20260101000000-0123456789ab+dirty","purl":"pkg:golang/github.com/example/app@v0.0.0-20260101000000-0123456789ab%2Bdirty","properties":[{"name":"syft:package:type","value":"go-module"},{"name":"syft:location:0:path","value":"opt/app/bin/app"}]},
{"bom-ref":"b","type":"library","name":"golang.org/x/net","version":"v0.23.0","purl":"pkg:golang/golang.org/x/net@v0.23.0","properties":[{"name":"syft:package:type","value":"go-module"},{"name":"syft:location:0:path","value":"opt/app/bin/app"}]},
{"bom-ref":"c","type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0","properties":[{"name":"syft:package:type","value":"python"},{"name":"syft:location:0:path","value":"opt/venv/lib/python3.14/site-packages/requests-2.31.0.dist-info/METADATA"}]},
{"bom-ref":"d","type":"library","name":"stdlib","version":"go1.27.4","purl":"pkg:golang/stdlib@1.27.4","properties":[{"name":"syft:location:0:path","value":"usr/bin/missing"}]}
]}`

func TestSBOMGoPaths(t *testing.T) {
	got := sbomGoPaths([]byte(goSBOM))
	if len(got) != 2 || got[0] != "opt/app/bin/app" || got[1] != "usr/bin/missing" {
		t.Fatalf("go paths: %q", got)
	}
}

// SHA-256 и buildinfo Go-бинарника (сам тестовый бинарник - Go ELF), SHA-256 файла без владельца,
// отсутствующий файл и лимит объема.
func TestBinaries(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	withRoot(t, dir)
	writeFile(t, dir, "opt/app/bin/app", string(data))
	const venv = "opt/venv/lib/python3.14/site-packages/requests-2.31.0.dist-info/METADATA"
	writeFile(t, dir, venv, "Name: requests\n")

	r := &Report{SBOM: []byte(goSBOM), FileOwners: &FileOwners{Checked: true, Paths: 3, Owners: map[string]string{}}}
	collectBinaries(context.Background(), r)
	b := r.Binaries
	if b == nil || b.Paths != 3 || !b.Checked || b.Skipped != 0 {
		t.Fatalf("binaries: %+v", b)
	}
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	if b.SHA256["opt/app/bin/app"] != want {
		t.Fatalf("sha: %v", b.SHA256)
	}
	vsum := sha256.Sum256([]byte("Name: requests\n"))
	if b.SHA256[venv] != hex.EncodeToString(vsum[:]) {
		t.Fatalf("venv sha: %v", b.SHA256)
	}
	if _, ok := b.SHA256["usr/bin/missing"]; ok {
		t.Fatal("missing file got a SHA")
	}
	if len(b.Go) != 1 {
		t.Fatalf("go builds: %+v", b.Go)
	}
	g := b.Go[0]
	bi, _ := debug.ReadBuildInfo()
	if g.Path != "opt/app/bin/app" || g.SHA256 != want || g.Size != int64(len(data)) || g.GoVersion != bi.GoVersion ||
		g.Module != bi.Main.Path {
		t.Fatalf("go build: %+v", g)
	}

	// лимит объема: файл не хэшируется, сбор не «полный»
	out := hashBinaries(context.Background(), []string{"opt/app/bin/app"}, nil, &budget{bytes: 10, files: 10})
	if out.Checked || out.Skipped != 1 || len(out.SHA256) != 0 {
		t.Fatalf("budget: %+v", out)
	}
	// не Go-файл: buildinfo нет, только SHA
	f, err := os.Open(filepath.Join(dir, venv))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if g := readGoBuild(f); g != nil {
		t.Fatalf("buildinfo from text: %+v", g)
	}
}

func TestGoBuildSettings(t *testing.T) {
	// поля vcs берутся из BuildInfo как есть; vcs.modified=true - dirty
	bi := &debug.BuildInfo{GoVersion: "go1.27.4", Path: "github.com/example/app/cmd/app",
		Main: debug.Module{Path: "github.com/example/app", Version: "v0.0.0-20260101000000-0123456789ab+dirty"},
		Settings: []debug.BuildSetting{{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "0123456789abcdef"},
			{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"}, {Key: "vcs.modified", Value: "true"}}}
	g := fromBuildInfo(bi)
	if g.Module != "github.com/example/app" || g.Package != "github.com/example/app/cmd/app" || g.VCS != "git" ||
		g.Revision != "0123456789abcdef" || g.Time != "2026-01-01T00:00:00Z" || g.Modified == nil || !*g.Modified {
		t.Fatalf("settings: %+v", g)
	}
	bi.Settings = nil
	if g = fromBuildInfo(bi); g.Modified != nil || g.Revision != "" {
		t.Fatalf("no vcs: %+v", g)
	}
}
