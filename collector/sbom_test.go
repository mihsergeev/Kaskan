//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSBOMUnit(t *testing.T) {
	for rel, want := range map[string]string{
		"./data/app/x.json":                     "./data",
		"./var/lib/k0s/containerd/a/b":          "./var/lib/k0s",
		"./var/log.txt":                         "./var",
		"./opt/app/node_modules/x/package.json": "./opt/app",
		"./home/ops/venv/lib/site.py":           "./home/ops",
		"./usr/bin/ls":                          "./usr",
	} {
		if got := sbomUnit(rel); got != want {
			t.Errorf("sbomUnit(%q) = %q, want %q", rel, got, want)
		}
	}
	for unit, kept := range map[string]bool{
		"./usr": true, "./etc": true, "./var/lib/dpkg": true, "./var": true, "./var/lib": true,
		"./data": false, "./var/lib/k0s": false, "./opt/app": false, "./home/ops": false,
	} {
		if sbomKept(unit) != kept {
			t.Errorf("sbomKept(%q) = %v", unit, !kept)
		}
	}
}

// Регрессия: узел k0s с 354 тыс. файлов образов в /var/lib/k0s и 267 тыс. файлов
// данных в /data - Syft строил индекс всех файлов и агент упирался в MemoryMax=1G.
func TestSBOMBudgetSkipsBiggestDataDirs(t *testing.T) {
	dir := t.TempDir()
	files := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files("usr/lib/python3/dist-packages", 40) // пакеты ОС: не пропускаются никогда
	files("var/lib/dpkg/info", 10)
	files("data/uploads", 50)
	files("var/lib/k0s/containerd/snapshots", 200) // в списке исключений: не считается вовсе
	files("var/lib/k0s/bin", 3)
	files("opt/app", 30)
	files("home/ops/.cache/pip", 500) // исключение с маской ./home/*/.cache

	oldMin := sbomMinSkip
	sbomMinSkip = 1
	defer func() { sbomMinSkip = oldMin }()
	ctx := context.Background()

	// в бюджете - ничего не пропускаем
	if extra, skipped, _ := sbomBudget(ctx, dir, sbomExcludes, 1000); extra != nil || skipped != nil {
		t.Fatalf("under budget: %v %v", extra, skipped)
	}
	// 133 файла при бюджете 90: сначала самый большой каталог без пакетов ОС
	extra, skipped, _ := sbomBudget(ctx, dir, sbomExcludes, 90)
	if strings.Join(extra, ",") != "./data" || strings.Join(skipped, ",") != "/data: 50" {
		t.Fatalf("budget 90: %v %v", extra, skipped)
	}
	// бюджет меньше пакетов ОС: пропускаем все, что можно, а /usr и dpkg остаются
	extra, _, _ = sbomBudget(ctx, dir, sbomExcludes, 10)
	if strings.Join(extra, ",") != "./data,./opt/app,./var/lib/k0s" {
		t.Fatalf("budget 10: %v", extra)
	}
}

// Регрессия (сервер с десятками образов): SBOM образа не успевал в свою долю времени,
// sbomWithTimeout возвращал «timeout», а проход Syft продолжал работать и держать память.
// Следующий образ запускал новый проход рядом, и агент упирался в MemoryMax=1G.
func TestSBOMOnePassAtATime(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	old := buildSBOMFn
	buildSBOMFn = func(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
		started <- struct{}{}
		<-release // Syft, который не смотрит на контекст
		return []byte("{}"), map[string]int{"deb": 1}, nil
	}
	defer func() { buildSBOMFn = old }()

	short := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 50*time.Millisecond)
	}
	ctx, cancel := short()
	if _, _, err := sbomWithTimeout(ctx, "/", nil); err == nil || err.Error() != "timeout" {
		t.Fatalf("first pass: %v", err)
	}
	cancel()
	// первый проход еще идет: второй не начинается
	ctx, cancel = short()
	if _, _, err := sbomWithTimeout(ctx, "/", nil); !errors.Is(err, errSBOMBusy) {
		t.Fatalf("second pass while the first runs: %v", err)
	}
	cancel()
	if n := len(started); n != 1 {
		t.Fatalf("passes started: %d", n)
	}
	// зависший проход (FIFO, подмененный после проверки) держит слот: дольше sbomStuckAfter - служба
	// перезапускается перед следующим сбором
	if sbomStuck(time.Now()) || !sbomStuck(time.Now().Add(sbomStuckAfter+time.Minute)) {
		t.Fatal("a pass that holds the slot must count as hung only after sbomStuckAfter")
	}
	// первый закончился - следующий идет как обычно
	close(release)
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	doc, count, err := sbomWithTimeout(ctx, "/", nil)
	if err != nil || string(doc) != "{}" || count["deb"] != 1 {
		t.Fatalf("after release: %s %v %v", doc, count, err)
	}
	if sbomStuck(time.Now().Add(sbomStuckAfter + time.Minute)) {
		t.Fatal("a free slot is not hung")
	}
}

// Регрессия (рабочий сервер, 2,76 млн файлов в /projects): подсчет файлов сам не укладывался во время,
// обрывался и возвращал «исключений нет» - Syft шел по всему дереву, и агент падал по памяти.
func TestSBOMBudgetHugeDirAndCut(t *testing.T) {
	dir := t.TempDir()
	files := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files("usr/bin", 5)
	files("opt/app", 3)
	for i := 0; i < 10; i++ {
		files("projects/p"+strconv.Itoa(i), 20) // 200 файлов при бюджете 30
	}
	oldMin := sbomMinSkip
	sbomMinSkip = 1
	defer func() { sbomMinSkip = oldMin }()

	// огромный каталог дальше бюджета не считается, но исключается и помечается «больше»
	extra, skipped, _ := sbomBudget(context.Background(), dir, sbomExcludes, 30)
	if strings.Join(extra, ",") != "./projects" || !strings.HasPrefix(skipped[0], "/projects: > ") {
		t.Fatalf("huge: %v %v", extra, skipped)
	}
	if n, _ := strconv.Atoi(strings.TrimPrefix(skipped[0], "/projects: > ")); n >= 200 {
		t.Fatalf("counted the whole huge directory: %v", skipped)
	}

	// подсчет прерван по времени: SBOM не строится вовсе (ошибка), а не «без исключений»
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if extra, _, err := sbomBudget(ctx, dir, sbomExcludes, 1000); !errors.Is(err, errSBOMCountCut) || extra != nil {
		t.Fatalf("cut: %v %v", extra, err)
	}
}

// Регрессия (рабочий сервер, /projects и /app по 250 тыс. файлов): каждый сбор заново обходил огромные
// каталоги только ради решения их пропустить, подсчет не успевал за отведенное время, и сборы
// через раз приходили без SBOM. Теперь огромный каталог запоминается и следующий подсчет его не
// обходит, а обрыв по времени не теряет уже найденное.
func TestSBOMHugeMemo(t *testing.T) {
	dir := t.TempDir()
	files := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files("usr/bin", 5)
	files("opt/app", 3)
	for i := 0; i < 10; i++ {
		files("projects/p"+strconv.Itoa(i), 20)
	}
	oldMin, oldNow := sbomMinSkip, sbomNow
	sbomMinSkip = 1
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	sbomNow = func() time.Time { return now }
	defer func() {
		sbomMinSkip, sbomNow = oldMin, oldNow
		sbomHuge.units, sbomHuge.at = nil, time.Time{}
	}()
	sbomHuge.units, sbomHuge.at = nil, time.Time{}

	// первый подсчет полный: /projects огромный, запоминается
	if sbomHugeKnown() != nil {
		t.Fatal("memo before the first count")
	}
	_, _, found, err := sbomCount(context.Background(), dir, sbomExcludes, 30, nil)
	if err != nil || len(found) != 1 || found["./projects"] <= 30 {
		t.Fatalf("first count: %v %v", found, err)
	}
	sbomHugeRemember(found, true)

	// следующий подсчет в /projects не заходит (иначе снова насчитал бы его огромным), но пропускает
	known := sbomHugeKnown()
	extra, skipped, found, err := sbomCount(context.Background(), dir, sbomExcludes, 30, known)
	if err != nil || strings.Join(extra, ",") != "./projects" || len(found) != 0 ||
		!strings.HasPrefix(skipped[0], "/projects: > ") || !strings.HasSuffix(skipped[0], " (earlier count)") {
		t.Fatalf("memo count: %v %v %v %v", extra, skipped, found, err)
	}
	sbomHugeRemember(found, false)
	if k := sbomHugeKnown(); k["./projects"] != known["./projects"] {
		t.Fatalf("memo lost after a count with memo: %v", k)
	}

	// каталог пакетов ОС из памяти не пропускается никогда
	if extra, _, _, _ := sbomCount(context.Background(), dir, sbomExcludes, 1000, map[string]int{"./usr": 999}); extra != nil {
		t.Fatalf("kept dir skipped: %v", extra)
	}

	// через неделю подсчет снова полный
	now = now.Add(sbomHugeRecount)
	if sbomHugeKnown() != nil {
		t.Fatal("memo older than a week is still used")
	}

	// полный подсчет оборвался: найденное до обрыва все равно запоминается, и следующий
	// сбор не начинает полный подсчет заново
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, found, err = sbomCount(ctx, dir, sbomExcludes, 30, nil); !errors.Is(err, errSBOMCountCut) || found == nil {
		t.Fatalf("cut: %v %v", found, err)
	}
	sbomHugeRemember(map[string]int{"./projects": 31}, true) // обрыв случился после /projects
	if k := sbomHugeKnown(); len(k) != 1 || k["./projects"] != 31 {
		t.Fatalf("memo after a cut full count: %v", k)
	}
	// ничего огромного не нашлось - память пуста, следующий подсчет полный
	sbomHugeRemember(map[string]int{}, true)
	if sbomHugeKnown() != nil {
		t.Fatal("empty memo is used")
	}
}

// Регрессия (стенд, server-2): второй dockerd с data-root /var/lib/<имя>/docker-data и драйвером vfs.
// Файловые системы контейнеров попадали в SBOM хоста, рядом с deb оказывались пакеты apk из alpine,
// и Trivy отказывался сканировать такой SBOM («multiple types of OS packages»).
func TestSBOMBudgetSkipsContainerDataRoots(t *testing.T) {
	dir := t.TempDir()
	files := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files("usr/bin", 5)
	files("var/lib/x1/docker-data/image/vfs/layerdb", 2)
	files("var/lib/x1/docker-data/vfs/dir/abc/lib/apk/db", 3)
	files("var/lib/x1/docker-data/volumes/v1", 4)
	files("data/ctr/io.containerd.snapshotter.v1.overlayfs/snapshots/1", 3)
	files("data/ctr/io.containerd.content.v1.content/blobs", 2)
	files("srv/vfs/notes", 2) // каталог vfs без image/vfs рядом - обычные файлы
	// каталог, куда пишут все: подкаталог io.containerd.x не прячет его от SBOM
	files("srv/www/io.containerd.fake/x", 2)
	if err := os.Chmod(filepath.Join(dir, "srv/www"), 0o777); err != nil {
		t.Fatal(err)
	}

	extra, skipped, err := sbomBudget(context.Background(), dir, sbomExcludes, 1000)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(extra)
	if strings.Join(extra, ",") != "./data/ctr,./var/lib/x1/docker-data" {
		t.Fatalf("roots: %v", extra)
	}
	if len(skipped) != 2 || !strings.HasSuffix(skipped[0], ": container data") {
		t.Fatalf("skipped: %v", skipped)
	}
}

// Регрессия (ревью): из памяти в исключения Syft попадали первые 10 огромных каталогов, а обход
// пропускал все запомненные. С 11-го каталог и не считался, и не исключался, и Syft шел в него
// целиком. Теперь пропускается без обхода только то, что уходит в исключения, остальное снова
// находится огромным на бюджете и тоже исключается. Не уместилось в исключения - SBOM не строим.
func TestSBOMHugeMemoOverLimit(t *testing.T) {
	dir := t.TempDir()
	files := func(rel string, n int) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	files("usr/bin", 5)
	known := map[string]int{}
	for i := 0; i < 12; i++ {
		u := "data" + strconv.Itoa(i)
		for j := 0; j < 5; j++ {
			files(u+"/s"+strconv.Itoa(j), 10)
		}
		known["./"+u] = 31
	}
	oldMin, oldKnown, oldExtra, oldList := sbomMinSkip, sbomKnownMax, sbomExtraMax, sbomSkippedMax
	sbomMinSkip, sbomKnownMax = 1, 10
	defer func() { sbomMinSkip, sbomKnownMax, sbomExtraMax, sbomSkippedMax = oldMin, oldKnown, oldExtra, oldList }()

	extra, skipped, found, err := sbomCount(context.Background(), dir, sbomExcludes, 30, known)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(extra)
	if len(extra) != 12 || len(skipped) != 12 {
		t.Fatalf("every huge directory must be excluded: %v %v", extra, skipped)
	}
	// 10 из памяти не обходились, 2 сверх предела обойдены только до бюджета (не все 50 файлов)
	if len(found) != 2 {
		t.Fatalf("found again: %v", found)
	}
	for u, n := range found {
		if _, ok := known[u]; !ok || n <= 30 || n >= 50 {
			t.Fatalf("found again: %v", found)
		}
	}

	// исключений не хватает на все огромные каталоги: SBOM в этот сбор не строится
	sbomExtraMax = 11
	if extra, _, found, err := sbomCount(context.Background(), dir, sbomExcludes, 30, known); !errors.Is(err, errSBOMTooManyHuge) || extra != nil || len(found) != 2 {
		t.Fatalf("over the exclusion limit: %v %v %v", extra, found, err)
	}

	// строк о пропущенных не больше, чем принимает панель, а исключения не урезаются
	sbomExtraMax, sbomSkippedMax = 64, 5
	extra, skipped, _, err = sbomCount(context.Background(), dir, sbomExcludes, 30, known)
	if err != nil || len(extra) != 12 || len(skipped) != 5 || skipped[4] != "... 8 more directories" {
		t.Fatalf("skipped list: %v %v %v", extra, skipped, err)
	}
}
