//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sbomHugeRestart - как перезапуск службы: память процесса пуста, файл не прочитан.
func sbomHugeRestart() {
	sbomHuge.Lock()
	defer sbomHuge.Unlock()
	sbomHuge.units, sbomHuge.at, sbomHuge.loaded, sbomHuge.saved = nil, time.Time{}, false, nil
}

// Регрессия (узел k0s, /data больше 250 тыс. файлов): память огромных каталогов жила только в
// процессе, и каждое обновление агента (перезапуск службы) давало полный подсчет и сбор без SBOM
// хоста. Теперь память в файле каталога состояния переживает перезапуск, в том числе найденное
// оборванным подсчетом.
func TestSBOMHugeMemoSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 80; i++ {
		p := filepath.Join(dir, "data", "pvc-"+strconv.Itoa(i%8))
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "f"+strconv.Itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldFile, oldNow := sbomHugeFile, sbomNow
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	sbomNow = func() time.Time { return now }
	sbomHugeFile = filepath.Join(t.TempDir(), "sbom-huge.json")
	t.Cleanup(func() { sbomHugeFile, sbomNow = oldFile, oldNow; sbomHugeRestart() })
	sbomHugeRestart()

	// файла нет - подсчет полный, найденное записывается
	known := sbomHugeKnown()
	if known != nil {
		t.Fatalf("memo without a file: %v", known)
	}
	_, _, found, err := sbomCount(context.Background(), dir, sbomExcludes, 30, known)
	if err != nil || found["./data"] <= 30 {
		t.Fatalf("first count: %v %v", found, err)
	}
	sbomHugeRemember(found, true)
	if st, err := os.Stat(sbomHugeFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("memo file: %v %v", st, err)
	}

	// перезапуск: память из файла, /data пропускается без обхода
	sbomHugeRestart()
	known = sbomHugeKnown()
	extra, skipped, _, err := sbomCount(context.Background(), dir, sbomExcludes, 30, known)
	if err != nil || strings.Join(extra, ",") != "./data" || !strings.HasSuffix(skipped[0], "(earlier count)") {
		t.Fatalf("after restart: %v %v %v", extra, skipped, err)
	}

	// неизменная память файл не переписывает
	if err := os.Remove(sbomHugeFile); err != nil {
		t.Fatal(err)
	}
	sbomHugeRemember(map[string]int{}, false)
	if _, err := os.Stat(sbomHugeFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unchanged memo rewritten: %v", err)
	}

	// полный подсчет оборвался: найденное до обрыва тоже переживает перезапуск
	now = now.Add(sbomHugeRecount)
	sbomHugeRemember(map[string]int{"./var/lib/k0s": 31}, true)
	sbomHugeRestart()
	if k := sbomHugeKnown(); len(k) != 1 || k["./var/lib/k0s"] != 31 {
		t.Fatalf("cut count after restart: %v", k)
	}
	// неделя прошла - подсчет снова полный и после перезапуска
	now = now.Add(sbomHugeRecount)
	sbomHugeRestart()
	if k := sbomHugeKnown(); k != nil {
		t.Fatalf("stale memo after restart: %v", k)
	}
}

// Файл памяти - недоверенный ввод: битый, огромный, из будущего, ссылка, с путями пакетов ОС или
// с выходом из корня - не используется целиком, подсчет полный.
func TestSBOMHugeFileUntrusted(t *testing.T) {
	oldFile, oldNow := sbomHugeFile, sbomNow
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	sbomNow = func() time.Time { return now }
	dir := t.TempDir()
	sbomHugeFile = filepath.Join(dir, "sbom-huge.json")
	t.Cleanup(func() { sbomHugeFile, sbomNow = oldFile, oldNow; sbomHugeRestart() })
	at := `"2026-12-10T10:00:00Z"`
	load := func(content string) map[string]int {
		t.Helper()
		_ = os.Remove(sbomHugeFile)
		if err := os.WriteFile(sbomHugeFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		sbomHugeRestart()
		return sbomHugeKnown()
	}
	good := `{"rules":2,"at":` + at + `,"units":{"./data":250017,"./var/lib/k0s":300000}}`
	if k := load(good); len(k) != 2 || k["./data"] != 250017 {
		t.Fatalf("good file: %v", k)
	}
	many := make([]string, sbomExtraMax+1)
	for i := range many {
		many[i] = `"./d` + strconv.Itoa(i) + `":300000`
	}
	bad := map[string]string{
		"garbage": "{not json",
		"huge":    `{"rules":2,"at":` + at + `,"units":{"./data":250017},"pad":"` + strings.Repeat("x", sbomHugeFileMax) + `"}`,
		"future":  `{"rules":2,"at":"2026-12-11T12:00:00Z","units":{"./data":250017}}`,
		"no time": `{"rules":2,"units":{"./data":250017}}`,
		// файл агента до правил sbomSkipName: каталоги считались вместе с картинками
		"old rules":  `{"at":` + at + `,"units":{"./data":250017}}`,
		"new rules":  `{"rules":3,"at":` + at + `,"units":{"./data":250017}}`,
		"too many":   `{"rules":2,"at":` + at + `,"units":{` + strings.Join(many, ",") + `}}`,
		"os":         `{"rules":2,"at":` + at + `,"units":{"./data":250017,"./usr":300000}}`,
		"var":        `{"rules":2,"at":` + at + `,"units":{"./var":300000}}`,
		"dotdot":     `{"rules":2,"at":` + at + `,"units":{"./data/../usr":300000}}`,
		"parent":     `{"rules":2,"at":` + at + `,"units":{"./..":300000}}`,
		"not unit":   `{"rules":2,"at":` + at + `,"units":{"./data/pvc-1":300000}}`,
		"glob":       `{"rules":2,"at":` + at + `,"units":{"./d*":300000}}`,
		"no prefix":  `{"rules":2,"at":` + at + `,"units":{"data":300000}}`,
		"control":    `{"rules":2,"at":` + at + `,"units":{"./da\nta":300000}}`,
		"zero":       `{"rules":2,"at":` + at + `,"units":{"./data":0}}`,
		"wrong type": `{"rules":2,"at":` + at + `,"units":["./data"]}`,
	}
	for name, content := range bad {
		if k := load(content); k != nil {
			t.Errorf("%s: memo used: %v", name, k)
		}
	}
	// ссылка на годный файл и каталог вместо файла не читаются
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(sbomHugeFile)
	if err := os.Symlink(real, sbomHugeFile); err != nil {
		t.Fatal(err)
	}
	sbomHugeRestart()
	if k := sbomHugeKnown(); k != nil {
		t.Errorf("symlink followed: %v", k)
	}
	_ = os.Remove(sbomHugeFile)
	if err := os.Mkdir(sbomHugeFile, 0o700); err != nil {
		t.Fatal(err)
	}
	sbomHugeRestart()
	if k := sbomHugeKnown(); k != nil {
		t.Errorf("directory used: %v", k)
	}
}

// Регрессия (узел k0s, ~100 подов): ~3000 точек монтирования rootfs контейнеров и томов подов
// шли в исключения, и каждый файл сверялся с каждой через path.Match (~1 мс на файл). Подсчет 330
// тыс. файлов не успевал за время SBOM. Монтирования внутри исключенных каталогов отбрасываются,
// точные пути проверяются по таблице.
func TestSBOMCompactMountExcludes(t *testing.T) {
	var b strings.Builder
	b.WriteString("/dev/md1 / ext4 rw 0 0\n")
	for i := 0; i < 1500; i++ {
		id := strconv.Itoa(i)
		b.WriteString("overlay /run/k0s/containerd/io.containerd.runtime.v2.task/k8s.io/" + id + "/rootfs overlay rw 0 0\n")
		b.WriteString("tmpfs /var/lib/kubelet/pods/" + id + "/volumes/kubernetes.io~projected/kube-api-access tmpfs rw 0 0\n")
	}
	b.WriteString("server:/share /srv/nfs nfs4 rw 0 0\ntmpfs /srv/nfs/inner tmpfs rw 0 0\n")
	b.WriteString("tmpfs /home/ops/.cache/x tmpfs rw 0 0\ntmpfs /data/app/tmp tmpfs rw 0 0\ntmpfs /data/app/tmp tmpfs rw 0 0\n")
	ex := sbomCompact(append(append([]string{}, sbomExcludes...), mountExcludes([]byte(b.String()))...))
	got := strings.Join(ex[len(sbomExcludes):], ",")
	if got != "./srv/nfs,./data/app/tmp" || strings.Join(ex[:len(sbomExcludes)], ",") != strings.Join(sbomExcludes, ",") {
		t.Fatalf("compact: %v", got)
	}
	// точные пути - по таблице, path.Match только для шаблонов
	m := newSBOMMatcher(ex)
	if strings.Join(m.globs, ",") != "./home/*/.cache,./home/*/.npm/_cacache" {
		t.Fatalf("globs: %v", m.globs)
	}
	for rel, want := range map[string]bool{
		"./srv/nfs": true, "./data/app/tmp": true, "./proc": true, "./home/ops/.cache": true,
		"./home/ops/.npm/_cacache": true,
		"./srv":                    false, "./data/app": false, "./home/ops": false, "./data/app/tmp2": false, "./home/ops/.npm": false,
	} {
		if m.match(rel) != want {
			t.Errorf("match(%q) != %v", rel, want)
		}
	}
	// подсчет с исключениями таблицей: исключенная точка монтирования не считается
	dir := t.TempDir()
	for _, rel := range []string{"data/app/tmp/a", "data/app/tmp/b", "data/app/c", "srv/nfs/d"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, rel), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldMin := sbomMinSkip
	sbomMinSkip = 1
	defer func() { sbomMinSkip = oldMin }()
	if extra, skipped, _, err := sbomCount(context.Background(), dir, ex, 0, nil); err != nil ||
		strings.Join(extra, ",") != "./data" || strings.Join(skipped, ",") != "/data: 1" {
		t.Fatalf("count: %v %v %v", extra, skipped, err)
	}
}

func TestAgentStateDir(t *testing.T) {
	for env, want := range map[string]string{
		"/var/lib/kaskan/agent":    "/var/lib/kaskan/agent",
		"/var/lib/kaskan/agent:/x": "/var/lib/kaskan/agent",
		"":                         "",
		"var/lib/kaskan/agent":     "",
		"/var/lib/../agent":        "",
	} {
		t.Setenv("STATE_DIRECTORY", env)
		if got := agentStateDir(); got != want {
			t.Errorf("STATE_DIRECTORY=%q: %q, want %q", env, got, want)
		}
	}
}
