//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Синтетический SBOM: системный jaraco.context из deb, его вложенная копия в setuptools (владелец -
// python3-setuptools), копия в venv без владельца и пакет ОС (место - status dpkg, не сверяется).
const ownersSBOM = `{"bomFormat":"CycloneDX","components":[
{"name":"jaraco.context","properties":[{"name":"syft:package:type","value":"python"},{"name":"syft:location:0:path","value":"/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA"}]},
{"name":"jaraco.context","properties":[{"name":"syft:location:0:path","value":"/usr/lib/python3/dist-packages/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA"}]},
{"name":"jaraco.context","properties":[{"name":"syft:location:0:path","value":"/opt/app/venv/lib/python3.13/site-packages/jaraco.context-6.0.1.dist-info/METADATA"}]},
{"name":"snapd","properties":[{"name":"syft:location:0:path","value":"/usr/lib/snapd/snapd"}]},
{"name":"bash","properties":[{"name":"syft:location:0:path","value":"/var/lib/dpkg/status"}]},
{"name":"odd","properties":[{"name":"syft:location:0:path","value":"/usr/lib/x\"y/METADATA"}]}
]}`

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSBOMLocationPaths(t *testing.T) {
	got := sbomLocationPaths([]byte(ownersSBOM))
	want := []string{
		"/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA",
		"/usr/lib/python3/dist-packages/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA",
		"/opt/app/venv/lib/python3.13/site-packages/jaraco.context-6.0.1.dist-info/METADATA",
		"/usr/lib/snapd/snapd",
		`/usr/lib/x"y/METADATA`,
	}
	if len(got) != len(want) {
		t.Fatalf("paths: %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("path %d: %q, want %q", i, got[i], want[i])
		}
	}
}

func TestFileOwnersFromDpkgLists(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "var/lib/dpkg/info/python3-jaraco.context.list",
		"/.\n/usr\n/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info\n"+
			"/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA\n")
	writeFile(t, dir, "var/lib/dpkg/info/python3-setuptools.list",
		"/usr/lib/python3/dist-packages/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA\n")
	// usrmerge: dpkg помнит /lib/..., SBOM видит /usr/lib/...
	writeFile(t, dir, "var/lib/dpkg/info/snapd:amd64.list", "/lib/snapd/snapd\n")
	writeFile(t, dir, "var/lib/dpkg/info/python3-jaraco.context.md5sums", "/usr/lib/snapd/snapd\n")
	if err := os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(dir, "bin")); err != nil {
		t.Fatal(err)
	}
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()

	r := &Report{SBOM: []byte(ownersSBOM)}
	collectFileOwners(context.Background(), r)
	fo := r.FileOwners
	if fo == nil || !fo.Checked || fo.Error != "" || fo.Paths != 5 {
		t.Fatalf("owners: %+v", fo)
	}
	want := map[string]string{
		"/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA":                    "python3-jaraco.context",
		"/usr/lib/python3/dist-packages/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA": "python3-setuptools",
		"/usr/lib/snapd/snapd": "snapd:amd64",
	}
	if len(fo.Owners) != len(want) {
		t.Fatalf("owners: %v", fo.Owners)
	}
	for p, pkg := range want {
		if fo.Owners[p] != pkg {
			t.Fatalf("%s: %q, want %q", p, fo.Owners[p], pkg)
		}
	}
	// копия в venv не из deb: владельца нет, но проверка прошла
	if _, ok := fo.Owners["/opt/app/venv/lib/python3.13/site-packages/jaraco.context-6.0.1.dist-info/METADATA"]; ok {
		t.Fatal("venv copy got an owner")
	}
}

func TestFileOwnersNotMergedAndLimits(t *testing.T) {
	dir := t.TempDir()
	// без usrmerge /lib и /usr/lib - разные файлы: владелец /lib/x не переносится на /usr/lib/x
	writeFile(t, dir, "var/lib/dpkg/info/snapd.list", "/lib/snapd/snapd\n")
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()
	owners, err := dpkgOwners(context.Background(), []string{"/usr/lib/snapd/snapd"})
	if err != nil || len(owners) != 0 {
		t.Fatalf("not merged: %v %v", owners, err)
	}
	// списки больше бюджета чтения: ошибка, а не неполный ответ («нет владельца»)
	if _, err := scanList(filepath.Join(dir, "var/lib/dpkg/info/snapd.list"), 4, func(string) {}); err == nil {
		t.Fatal("budget not enforced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dpkgOwners(ctx, []string{"/usr/lib/snapd/snapd"}); err == nil {
		t.Fatal("cancelled context ignored")
	}
	// без SBOM или без dpkg блока нет: панель считает снимок «без владельцев»
	r := &Report{}
	collectFileOwners(context.Background(), r)
	if r.FileOwners != nil {
		t.Fatal("owners without sbom")
	}
}

// Регрессия (стенд и рабочая панель): Syft при сканировании «/» пишет места без ведущей косой
// (usr/lib/python3/...). Агент брал только абсолютные пути, и у каждого снимка было paths=0 -
// панель не видела ни одного владельца. Ключ владельца - строка из SBOM как есть: по ней ищет панель.
func TestFileOwnersRelativeSBOMPaths(t *testing.T) {
	const sbom = `{"components":[
{"name":"jaraco.context","properties":[{"name":"syft:location:0:path","value":"usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA"}]},
{"name":"snapd","properties":[{"name":"syft:location:0:path","value":"usr/lib/snapd/snapd"}]},
{"name":"bash","properties":[{"name":"syft:location:0:path","value":"var/lib/dpkg/status"}]},
{"name":"app","properties":[{"name":"syft:location:0:path","value":"opt/app/venv/lib/python3.13/site-packages/x-1.0.dist-info/METADATA"}]}
]}`
	dir := t.TempDir()
	writeFile(t, dir, "var/lib/dpkg/info/python3-jaraco.context.list",
		"/usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA\n")
	writeFile(t, dir, "var/lib/dpkg/info/snapd:amd64.list", "/lib/snapd/snapd\n")
	if err := os.MkdirAll(filepath.Join(dir, "usr/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(dir, "bin")); err != nil {
		t.Fatal(err)
	}
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()

	r := &Report{SBOM: []byte(sbom)}
	collectFileOwners(context.Background(), r)
	fo := r.FileOwners
	if fo == nil || !fo.Checked || fo.Paths != 3 {
		t.Fatalf("owners: %+v", fo)
	}
	if fo.Owners["usr/lib/python3/dist-packages/jaraco.context-6.0.1.dist-info/METADATA"] != "python3-jaraco.context" ||
		fo.Owners["usr/lib/snapd/snapd"] != "snapd:amd64" || len(fo.Owners) != 2 {
		t.Fatalf("owners: %v", fo.Owners)
	}
}
