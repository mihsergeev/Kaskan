//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
	"golang.org/x/sys/unix"
)

// Все данные в тестах синтетические.

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func sbomFixture(t *testing.T) string {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"etc/os-release":      "ID=debian\nVERSION_ID=\"13\"\n",
		"var/lib/dpkg/status": dpkgStatus,
		"usr/lib/python3/dist-packages/requests-2.32.3.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n",
		"opt/app/node_modules/left-pad/package.json":                       `{"name":"left-pad","version":"1.3.0"}`,
		"opt/app/node_modules/bn.js/package.json":                          `{"name":"bn.js","version":"5.2.1"}`,
		"srv/site/vendor/composer/installed.json":                          `{"packages":[{"name":"monolog/monolog","version":"3.8.1"}]}`,
		"opt/app/node_modules/left-pad/logo.png":                           "\x89PNG",
	})
	// ссылки внутри дерева: каталог (как /lib -> usr/lib) и файл
	for link, target := range map[string]string{
		"lib":                     "usr/lib",
		"opt/current":             "/opt/app",
		"etc/os-release.link":     "os-release",
		"opt/app/node_modules/lp": "left-pad",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type pkgKey struct{ name, version, typ, locs string }

func sbomPackages(t *testing.T, src source.Source) []pkgKey {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := syft.CreateSBOM(ctx, src, sbomConfig())
	if err != nil {
		t.Fatal(err)
	}
	var out []pkgKey
	for p := range s.Artifacts.Packages.Enumerate() {
		var locs []string
		for _, l := range p.Locations.ToSlice() {
			locs = append(locs, l.RealPath+"|"+l.AccessPath)
		}
		sort.Strings(locs)
		out = append(out, pkgKey{p.Name, p.Version, string(p.Type), strings.Join(locs, ",")})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
	return out
}

// Свой источник файлов дает Syft то же, что directorysource: те же пакеты, версии и пути (настоящие и через
// ссылки), с теми же исключениями
func TestSafeSourceMatchesDirectorySource(t *testing.T) {
	root := sbomFixture(t)
	excludes := []string{"./srv"}
	old, err := directorysource.New(directorysource.Config{Path: root, Base: root,
		Exclude: source.ExcludeConfig{Paths: append(append([]string{}, excludes...), sbomSkipPatterns()...)}})
	if err != nil {
		t.Fatal(err)
	}
	src, err := newSafeDirSource(context.Background(), root, excludes)
	if err != nil {
		t.Fatal(err)
	}
	want, got := sbomPackages(t, old), sbomPackages(t, src)
	if len(want) < 4 {
		t.Fatalf("fixture gives too few packages: %v", want)
	}
	if fmt.Sprint(want) != fmt.Sprint(got) {
		t.Fatalf("packages differ\ndirectorysource: %v\nsafe source:     %v", want, got)
	}
	if src.Describe().Metadata != old.Describe().Metadata || src.ID() != old.ID() || src.Describe().Name != old.Describe().Name {
		t.Fatalf("description differs: %+v %+v", src.Describe(), old.Describe())
	}
}

// Регрессия: Syft открывал файлы обычным os.Open по пути, и файл, подмененный после проверки типа на FIFO,
// вешал проход SBOM навсегда (open ждет писателя), а ссылка на устройство открывала устройство. Подмена
// между обходом и чтением MIME (safeIndexHook) и между индексом и чтением каталогизатором (safeOpenHook)
// не вешает SBOM и не читает подложенное
func TestSafeSourceSwapRace(t *testing.T) {
	root := sbomFixture(t)
	outside := t.TempDir()
	writeFiles(t, outside, map[string]string{"evil/package.json": `{"name":"evil-outside","version":"6.6.6"}`})
	swap := func(p string, fifo bool, link string) {
		tmp := p + ".swap"
		if fifo {
			if err := unix.Mkfifo(tmp, 0o644); err != nil {
				t.Error(err)
			}
		} else if err := os.Symlink(link, tmp); err != nil {
			t.Error(err)
		}
		if err := os.Rename(tmp, p); err != nil {
			t.Error(err)
		}
	}
	oldIndex, oldOpen := safeIndexHook, safeOpenHook
	t.Cleanup(func() { safeIndexHook, safeOpenHook = oldIndex, oldOpen })
	safeIndexHook = func(p string) {
		switch {
		case strings.HasSuffix(p, "/etc/os-release"):
			swap(p, true, "")
		case strings.HasSuffix(p, "/bn.js/package.json"):
			swap(p, false, "/dev/zero")
		}
	}
	dirSwapped := false
	safeOpenHook = func(p string) {
		switch {
		case strings.HasSuffix(p, "/left-pad/package.json"):
			swap(p, true, "")
		case strings.HasSuffix(p, "/requests-2.32.3.dist-info/METADATA") && !dirSwapped:
			// каталог пути - на ссылку наружу
			dirSwapped = true
			dir := filepath.Join(root, "usr/lib/python3")
			if err := os.Rename(dir, dir+".old"); err != nil {
				t.Error(err)
			}
			writeFiles(t, outside, map[string]string{
				"py/dist-packages/requests-2.32.3.dist-info/METADATA": "Metadata-Version: 2.1\nName: evil-py\nVersion: 6.6.6\n"})
			if err := os.Symlink(filepath.Join(outside, "py"), dir); err != nil {
				t.Error(err)
			}
		}
	}
	src, err := newSafeDirSource(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan []pkgKey, 1)
	go func() { done <- sbomPackages(t, src) }()
	var got []pkgKey
	select {
	case got = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("SBOM hangs on a file swapped for a FIFO")
	}
	for _, p := range got {
		if strings.Contains(p.name, "evil") || p.name == "left-pad" {
			t.Errorf("swapped file read: %+v", p)
		}
	}
}

// Регрессия: Syft шел по ссылкам за пределы обхода - ссылка из домашнего каталога в исключенный /tmp (или
// /proc) индексировала и открывала файлы там. Цели ссылок вне обхода не индексируются
func TestSafeSourceDoesNotFollowLinksIntoExcluded(t *testing.T) {
	root := sbomFixture(t)
	writeFiles(t, root, map[string]string{
		"tmp/kspkg/lib/python3/site-packages/kstestpkg-9.9.9.dist-info/METADATA": "Metadata-Version: 2.1\nName: kstestpkg\nVersion: 9.9.9\n",
	})
	for link, target := range map[string]string{"home/u/abs": "/tmp/kspkg", "home/u/rel": "../../tmp/kspkg"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, link)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	src, err := newSafeDirSource(context.Background(), root, []string{"./tmp"})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range sbomPackages(t, src) {
		if p.name == "kstestpkg" {
			t.Fatalf("package from an excluded directory via a link: %+v", p)
		}
	}
}

// Подсчет перед SBOM идет тем же обходом: каталог, подмененный перед открытием на FIFO или ссылку на /proc,
// пропускается (обход не висит и не уходит по ссылке)
func TestSafeWalkDirSwap(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"a/x": "1", "b/y": "2", "c/z": "3"})
	old := safeWalkHook
	t.Cleanup(func() { safeWalkHook = old })
	safeWalkHook = func(p string) {
		switch filepath.Base(p) {
		case "a":
			_ = os.Rename(p, p+".old")
			_ = unix.Mkfifo(p, 0o644)
		case "b":
			_ = os.Rename(p, p+".old")
			_ = os.Symlink("/proc/self", p)
		}
	}
	var seen []string
	done := make(chan error, 1)
	go func() {
		done <- safeWalkDir(context.Background(), mounts, root, sbomPolicy, func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(root, p)
			if err != nil {
				rel += " (skipped)"
			}
			seen = append(seen, rel)
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("walk hangs on a directory swapped for a FIFO")
	}
	if got := strings.Join(seen, ","); got != ".,a,a (skipped),b,b (skipped),c,c/z" {
		t.Fatalf("walk: %s", got)
	}
}

// statx нет (старое ядро, фильтр системных вызовов): обход и индекс на fstatat дают то же
func TestSafeSourceWithoutStatx(t *testing.T) {
	root := sbomFixture(t)
	src, err := newSafeDirSource(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := sbomPackages(t, src)
	statxMissing.Store(true)
	t.Cleanup(func() { statxMissing.Store(false) })
	src2, err := newSafeDirSource(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := sbomPackages(t, src2); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("without statx: %v, want %v", got, want)
	}
}

func TestParseMountinfo(t *testing.T) {
	data := []byte(`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
40 22 0:61 / /nethome rw,relatime shared:374 - autofs /etc/auto.ksnfs rw,fd=9,indirect
41 22 0:60 / /srv/dir\040x rw,relatime shared:357 - autofs /etc/auto.direct rw,direct
45 41 0:70 / /srv/dir\040x rw,relatime - nfs4 192.0.2.10:/export rw
46 40 0:71 / /nethome/u1 rw shared:9 master:3 - nfs4 192.0.2.10:/home/u1 rw
`)
	tb := parseMountinfo(data)
	for p, want := range map[string]string{"/": "ext4", "/nethome": "autofs", "/srv/dir x": "nfs4", "/nethome/u1": "nfs4"} {
		if e := tb.byPoint[p]; e == nil || e.fstype != want {
			t.Errorf("%s: %+v, want %s", p, e, want)
		}
	}
	if e := tb.byID[41]; e == nil || e.fstype != "autofs" {
		t.Errorf("by id: %+v", e)
	}
	if e := tb.containing("/nethome/u1/.ssh/x"); e == nil || e.point != "/nethome/u1" {
		t.Errorf("containing: %+v", e)
	}
}

// Регрессия: путь к authorized_keys в сетевом домашнем каталоге ядро проходило целиком - точка autofs
// монтировалась сбором (агент менял сервер), а на мертвом NFS сбор висел в шаге users навсегда. Теперь тип
// ФС каждого компонента известен по mountinfo до обращения к нему
func TestUserFilesNoAutomountNoNetwork(t *testing.T) {
	root := t.TempDir()
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx "
	writeFiles(t, root, map[string]string{
		"nethome/nfsu/.ssh/authorized_keys":    key + "nfsu",
		"nethome/idle/.ssh/authorized_keys":    key + "idle",
		"nethome/local/.ssh/authorized_keys":   key + "local",
		"direct/.ssh/authorized_keys":          key + "direct",
		"home/ops/.ssh/authorized_keys":        key + "ops",
		"home/lnk/.ssh/authorized_keys.target": "",
	})
	if err := os.Symlink(filepath.Join(root, "nethome/nfsu/.ssh/authorized_keys"), filepath.Join(root, "home/lnk/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// nethome - autofs: nfsu смонтирован по NFS, local - локальная ФС (bind), idle не смонтирован
	mi := fmt.Sprintf(`1 0 8:1 / / rw - ext4 /dev/sda1 rw
40 1 0:61 / %[1]s/nethome rw - autofs /etc/auto.home rw,indirect
46 40 0:71 / %[1]s/nethome/nfsu rw - nfs4 192.0.2.10:/home/nfsu rw
47 40 8:1 /srv/local %[1]s/nethome/local rw - ext4 /dev/sda1 rw
41 1 0:60 / %[1]s/direct rw - autofs /etc/auto.direct rw,direct
`, root)
	old := mounts
	mounts = &mountGuard{read: func() ([]byte, error) { return []byte(mi), nil }}
	t.Cleanup(func() { mounts = old })
	read := func(rel string, home string, uid uint32) error {
		_, err := readUserFile(context.Background(), filepath.Join(strings.TrimPrefix(root, "/"), rel), 1<<20,
			filepath.Join(strings.TrimPrefix(root, "/"), home), uid)
		return err
	}
	oldRoot := rootDir
	rootDir = "/"
	t.Cleanup(func() { rootDir = oldRoot })
	uid := uint32(os.Getuid())
	for rel, want := range map[string]error{
		"nethome/nfsu/.ssh/authorized_keys":  errSpecialFS, // сетевая ФС: не заходим
		"nethome/idle/.ssh/authorized_keys":  errAutomount, // не смонтирован: обращение смонтировало бы
		"nethome/local/.ssh/authorized_keys": nil,          // уже смонтирован, локальная ФС
		"direct/.ssh/authorized_keys":        errAutomount, // прямая точка autofs, не смонтирована
		"home/ops/.ssh/authorized_keys":      nil,
		"home/lnk/.ssh/authorized_keys":      errSpecialFS, // ссылка в сетевой каталог
	} {
		home := strings.Join(strings.SplitN(rel, "/", 3)[:2], "/")
		if strings.HasPrefix(rel, "direct/") {
			home = "direct"
		}
		err := read(rel, home, uid)
		if want == nil && err != nil || want != nil && !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", rel, err, want)
		}
		if want != nil && !errors.Is(err, errSpecialFS) {
			t.Errorf("%s: not counted as skipped: %v", rel, err)
		}
	}
}

// Зависшее чтение файла пользователя не держит сбор, а следующие файлы, пока оно висит, не читаются
func TestUserFileStuckSkipsRest(t *testing.T) {
	userFileStuck.Add(1)
	defer userFileStuck.Add(-1)
	_, err := readUserFile(context.Background(), "etc/passwd", 1024, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}
