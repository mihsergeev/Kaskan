//go:build linux

package main

import (
	"context"
	"go/build"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/anchore/syft/syft/source/directorysource"
)

// Подсчет перед SBOM и исключения Syft пропускают по имени одни и те же файлы: иначе бюджет
// считался бы не по тем файлам, которые потом индексирует Syft.
func TestSBOMSkipNameMatchesSyft(t *testing.T) {
	root := t.TempDir()
	fns, err := directorysource.GetDirectoryExclusionFunctions(root, sbomSkipPatterns())
	if err != nil || len(fns) != 1 {
		t.Fatalf("exclusions: %v %d", err, len(fns))
	}
	for name, want := range map[string]bool{
		"photo.jpg": true, "PHOTO.JPG": true, "logo.svg": true, "a.b.png": true, "font.woff2": true,
		"clip.mp4": true, "mod.cpython-312.pyc": true, "index.js.map": true, "README.md": true,
		"Python.h": true, "__pycache__": true, ".git": true, ".png": true,
		// регистр вперемешку Syft не совпадает - и подсчет его считает
		"Photo.Jpg": false,
		// файлы, которые ищут каталогизаторы, остаются
		"package.json": false, "METADATA": false, "app.jar": false, "plugin.php": false, "libssl.so.3": false,
		"nginx": false, "python3.12": false, "index.ts": false, "index.js": false, "top_level.txt": false,
		"status": false, "x.tar.gz": false, "map": false, "jpg": false,
		// каталоги пакетов npm с точкой в имени: исключение Syft пропустило бы их целиком
		"bn.js": false, "normalize.css": false, "index.d.ts": false,
	} {
		if got := sbomSkipName(name); got != want {
			t.Errorf("sbomSkipName(%q) = %v, want %v", name, got, want)
		}
		p := filepath.ToSlash(filepath.Join(root, "var/www/site", name))
		syft := fns[0](root, p, nil, nil) != nil
		if syft != want {
			t.Errorf("syft exclusion of %q = %v, want %v", name, syft, want)
		}
	}
}

// Картинки, шрифты и байт-код не идут ни в бюджет файлов, ни в индекс Syft, а пакеты рядом с
// ними находятся как раньше: каталог загрузок сайта не вытесняет из SBOM node_modules и
// site-packages и не раздувает память агента.
func TestSBOMSkipsMediaKeepsPackages(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("opt/app/node_modules/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`)
	write("opt/app/node_modules/left-pad/index.js.map", "{}")
	write("opt/app/node_modules/left-pad/README.md", "# left-pad")
	write("opt/app/node_modules/bn.js/package.json", `{"name":"bn.js","version":"5.2.1"}`)
	write("opt/venv/lib/python3.12/site-packages/requests-2.32.3.dist-info/METADATA",
		"Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n")
	write("opt/venv/lib/python3.12/site-packages/requests/__pycache__/api.cpython-312.pyc", "x")
	for i := 0; i < 300; i++ {
		write("srv/site/uploads/"+strconv.Itoa(i)+".jpg", "\xff\xd8\xff")
	}
	write("srv/site/uploads/readme.txt", "x")

	oldMin := sbomMinSkip
	sbomMinSkip = 1
	t.Cleanup(func() { sbomMinSkip = oldMin })
	_, skipped, err := sbomBudget(context.Background(), dir, nil, 4)
	if err != nil {
		t.Fatal(err)
	}
	// в бюджет вошли два package.json, METADATA и readme.txt: картинок, карт и байт-кода в счете нет,
	// поэтому ни один каталог не пропущен
	if len(skipped) != 0 {
		t.Fatalf("skipped = %v", skipped)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	doc, count, err := buildSBOM(ctx, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if count["npm"] != 2 || count["python"] != 1 {
		t.Fatalf("count = %v", count)
	}
	for _, s := range []string{".jpg", ".pyc", ".map", "README.md"} {
		if strings.Contains(string(doc), s+`"`) {
			t.Errorf("sbom mentions %s files", s)
		}
	}
}

// Сторож обновлений Syft: ни один шаблон каталогизаторов (строки "**/..." в исходниках Syft из
// кэша модулей) не ищет файлы, которые агент не отдает Syft по имени (sbomSkipExts,
// sbomSkipDirNames). Если новый каталогизатор захочет такие файлы, тест назовет его шаблон.
func TestSBOMSkipNotWantedBySyft(t *testing.T) {
	dir := syftModuleDir(t)
	lit := regexp.MustCompile(`"(\*\*/[^"]*)"`)
	var patterns []string
	for _, sub := range []string{"syft/pkg/cataloger", "syft/file/cataloger"} {
		err := filepath.WalkDir(filepath.Join(dir, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
				strings.Contains(p, string(filepath.Separator)+"internal"+string(filepath.Separator)+"pkgtest") {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range lit.FindAllSubmatch(data, -1) {
				patterns = append(patterns, string(m[1]))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(patterns) < 100 {
		t.Fatalf("only %d cataloger patterns found in %s", len(patterns), dir)
	}
	for _, pat := range patterns {
		for _, alt := range expandBraces(pat) {
			segs := strings.Split(alt, "/")
			last := segs[len(segs)-1]
			// «любая запись каталога» (**/nix/store/*, **/lib/dpkg/status.d/*): записи хранилища
			// Nix - каталоги и файлы <хэш>-<имя>, статусы dpkg - имена пакетов, картинок там нет.
			// «что угодно внутри» (**/ibm/**, **/*zulu*/**) - не выбор файлов, а дополнительное
			// условие к бинарнику java, уже найденному по имени
			if last == "*" || last == "**" {
				last = ""
			}
			for e := range sbomSkipExts {
				if globMatch(last, "a."+e) || globMatch(last, "A."+strings.ToUpper(e)) ||
					strings.HasSuffix(strings.ToLower(last), "."+e) {
					t.Errorf("syft pattern %q wants *.%s files that the agent skips", pat, e)
				}
			}
			// каталог «любой» (* между косыми) не ищет именно служебные каталоги - их проверяем по
			// явным именам и маскам с буквами
			for _, seg := range segs {
				for d := range sbomSkipDirNames {
					if seg != "**" && seg != "*" && globMatch(seg, d) {
						t.Errorf("syft pattern %q looks inside %s that the agent skips", pat, d)
					}
				}
			}
		}
	}
}

func globMatch(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	return ok
}

// expandBraces раскрывает {a,b} шаблонов doublestar (без вложенности: в Syft ее нет).
func expandBraces(p string) []string {
	i := strings.IndexByte(p, '{')
	j := strings.IndexByte(p, '}')
	if i < 0 || j < i {
		return []string{p}
	}
	var out []string
	for _, alt := range strings.Split(p[i+1:j], ",") {
		out = append(out, expandBraces(p[:i]+alt+p[j+1:])...)
	}
	return out
}

// syftModuleDir - исходники Syft той версии, с которой собран тест, в кэше модулей.
func syftModuleDir(t *testing.T) string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info")
	}
	ver := ""
	for _, m := range bi.Deps {
		if m.Path == "github.com/anchore/syft" {
			ver = m.Version
			if m.Replace != nil {
				ver = m.Replace.Version
			}
		}
	}
	if ver == "" {
		t.Fatal("syft is not a dependency")
	}
	cache := os.Getenv("GOMODCACHE")
	if cache == "" {
		cache = filepath.Join(build.Default.GOPATH, "pkg", "mod")
	}
	dir := filepath.Join(cache, "github.com", "anchore", "syft@"+ver)
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("syft sources are not in the module cache: %v", err)
	}
	return dir
}

func writeTree(t *testing.T, dir string, files map[string]int) {
	t.Helper()
	for rel, n := range files {
		p := filepath.Join(dir, filepath.Dir(rel))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(rel)
		for i := 0; i < n; i++ {
			name := base
			if n > 1 {
				name = strconv.Itoa(i) + base
			}
			if err := os.WriteFile(filepath.Join(p, name), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Поддерево только из картинок уходит в исключения Syft одним верхним каталогом: Syft не делает
// lstat каждой картинки (кэш inode в памяти службы, чтение диска) и не сверяет их пути с
// исключениями. Каталог, где рядом с картинками есть другие файлы, обходится как обычно.
func TestSBOMCountPureNamedDirs(t *testing.T) {
	old := sbomNamedDirMin
	sbomNamedDirMin = 100
	t.Cleanup(func() { sbomNamedDirMin = old })
	dir := t.TempDir()
	writeTree(t, dir, map[string]int{
		"srv/site/app/node_modules/x/package.json": 1,
		"srv/site/uploads/2024/a/.jpg":             60,
		"srv/site/uploads/2024/b/.jpg":             60,
		"srv/site/uploads/2025/c/.png":             5,
		"srv/site/uploads/2025/c/.webp":            5,
		"srv/site/static/.png":                     200,
		"srv/site/static/site.css":                 1, // не по имени: static обходится
		"opt/media/videos/.mp4":                    80,
		"opt/media/thumbs/.jpg":                    80,
		"opt/tiny/.jpg":                            10, // мелкий: исключение не стоит сверки
		"opt/app/bin/app":                          1,
		"usr/share/app/icons/.svg":                 150,
		"usr/bin/ls":                               1,
	})
	extra, skipped, err := sbomBudget(context.Background(), dir, nil, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Errorf("skipped = %v", skipped)
	}
	got := map[string]bool{}
	for _, e := range extra {
		got[e] = true
	}
	want := []string{"./srv/site/uploads", "./opt/media", "./usr/share"}
	for _, w := range want {
		if !got[w] {
			t.Errorf("extra %v has no %s", extra, w)
		}
	}
	if len(extra) != len(want) {
		t.Errorf("extra = %v, want %v", extra, want)
	}
}

// Картинок в каталоге больше sbomNamedHugeFactor бюджетов: подсчет перестает его обходить и
// каталог пропускается как огромный, с записью в списке пропущенных. Раньше на это хватало
// бюджета, когда картинки шли в счет; без предела обход миллионов картинок занял бы весь сбор.
func TestSBOMCountNamedHuge(t *testing.T) {
	dir := t.TempDir()
	tree := map[string]int{"data/app/package.json": 1}
	for _, d := range []string{"a", "b", "c", "d", "e", "f"} {
		tree["data/photos/"+d+"/.jpg"] = 20
	}
	writeTree(t, dir, tree)
	extra, skipped, found, err := sbomCount(context.Background(), dir, nil, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(extra) != 1 || extra[0] != "./data" {
		t.Errorf("extra = %v", extra)
	}
	if len(skipped) != 1 || !strings.HasPrefix(skipped[0], "/data: > ") {
		t.Errorf("skipped = %v", skipped)
	}
	if found["./data"] <= 40 {
		t.Errorf("found = %v", found)
	}
}
