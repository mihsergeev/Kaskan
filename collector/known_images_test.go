//go:build linux

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Образы со свежим SBOM в панели (known_images): агент не ищет их файловую систему и
// не запускает Syft, а отправляет образ с пометкой sbom_cached; контейнеры - как обычно.
func TestKnownImagesSkipSBOM(t *testing.T) {
	dir, err := os.MkdirTemp("", "kd") // короткий путь: у unix-сокета предел 108 байт
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, d := range []string{"var/run", "merged/a/etc", "merged/b/etc"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "var/run/docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	containers := map[string][2]string{ // id -> образ, rootfs
		"c1": {imgA, "/merged/a"}, "c2": {imgB, "/merged/b"}, "c3": {imgA, "/merged/a"},
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method != http.MethodGet:
			http.Error(w, "read only", http.StatusMethodNotAllowed)
		case r.URL.Path == "/info":
			_, _ = io.WriteString(w, infoJSON)
		case r.URL.Path == "/containers/json":
			_, _ = io.WriteString(w, `[{"Id":"c1"},{"Id":"c2"},{"Id":"c3"}]`)
		default:
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			c := containers[id]
			_, _ = fmt.Fprintf(w, `{"Id":%q,"Name":"/app-%s","Image":%q,"State":{"Status":"running","Running":true},
				"Config":{"Image":"app/%s:1"},"GraphDriver":{"Data":{"MergedDir":%q}}}`, id, id, c[0], id, c[1])
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	old := rootDir
	rootDir = dir
	defer func() { rootDir = old }()
	var built []string
	oldFn := buildSBOMFn
	buildSBOMFn = func(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
		built = append(built, root)
		return []byte(`{"bomFormat":"CycloneDX"}`), map[string]int{"deb": 3}, nil
	}
	defer func() { buildSBOMFn = oldFn }()

	run := func(known map[string]bool) *Report {
		r := &Report{Docker: Docker{Containers: []Container{}, Images: []ImageSBOM{}}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		collectImageSBOMs(ctx, r, collectDocker(ctx, r, known))
		return r
	}
	r := run(map[string]bool{imgA: true, "sha256:" + strings.Repeat("f", 64): true})
	if len(r.Docker.Containers) != 3 || len(r.Docker.Images) != 2 {
		t.Fatalf("containers %d, images %d: %v", len(r.Docker.Containers), len(r.Docker.Images), r.Errors)
	}
	a, b := r.Docker.Images[0], r.Docker.Images[1]
	if a.ImageID != imgA || !a.SBOMCached || a.SBOM != nil || a.Stats != nil || strings.Join(a.Containers, ",") != "app-c1,app-c3" {
		t.Fatalf("cached image: %+v", a)
	}
	if b.ImageID != imgB || b.SBOMCached || string(b.SBOM) != `{"bomFormat":"CycloneDX"}` || b.Stats.Components != 3 {
		t.Fatalf("built image: %+v", b)
	}
	if len(built) != 1 || built[0] != filepath.Join(dir, "merged/b") {
		t.Fatalf("syft passes: %v", built)
	}
	if js := mustJSON(t, r.Docker.Images); strings.Count(js, `"sbom_cached":true`) != 1 {
		t.Fatalf("json: %s", js)
	}
	// без списка (старая панель) - SBOM всех образов, пометки нет
	built = nil
	r = run(nil)
	if len(built) != 2 || len(r.Docker.Images) != 2 || strings.Contains(mustJSON(t, r.Docker.Images), "sbom_cached") {
		t.Fatalf("no known images: %v %+v", built, r.Docker.Images)
	}
}

// Кэшированные образы не мешают остальным: при занятом Syft пропускаются только те,
// чей SBOM надо строить, а образы из панели остаются в отчете на своих местах.
func TestCachedImagesSurviveBusySyft(t *testing.T) {
	sbomSlot <- struct{}{} // прошлый проход еще идет
	defer func() { <-sbomSlot }()
	roots := []imageRoot{{img: ImageSBOM{ImageID: imgA, Image: "a:1", SBOMCached: true}, cached: true}}
	for i := 0; i < 10; i++ { // доля времени на образ ~1 с: тест не ждет долго
		roots = append(roots, imageRoot{img: ImageSBOM{ImageID: fmt.Sprint("x", i), Image: fmt.Sprint("x:", i)}, root: t.TempDir()})
	}
	roots = append(roots, imageRoot{img: ImageSBOM{ImageID: imgB, Image: "b:1", SBOMCached: true}, cached: true})
	r := &Report{}
	// 15 с запаса до конца сбора + ~10.5 с на образы
	ctx, cancel := context.WithTimeout(context.Background(), 25500*time.Millisecond)
	defer cancel()
	collectImageSBOMs(ctx, r, roots)
	if len(r.Docker.Images) != 2 || r.Docker.Images[0].ImageID != imgA || r.Docker.Images[1].ImageID != imgB {
		t.Fatalf("images: %+v", r.Docker.Images)
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "x:0 and 9 more images") {
		t.Fatalf("errors: %v", r.Errors)
	}
}

// Каталогизаторы Syft идут последовательно - и для хоста, и для образов (одна sbomConfig).
func TestSBOMConfigSerial(t *testing.T) {
	if p := sbomConfig().Parallelism; p != 1 {
		t.Fatalf("syft parallelism %d, want 1 (serial)", p)
	}
}

// Общий бюджет SBOM в отчете: когда SBOM хоста и уже собранных образов его выбрали, Syft для
// остальных образов не запускается, а SBOM, который не влез, в отчет не идет. Причина - в
// stats образа и в ошибках отчета. Иначе отчет больше предела панели отвергается целиком.
func TestImageSBOMsWithinReportBudget(t *testing.T) {
	oldBudget, oldFn := reportSBOMBudget, buildSBOMFn
	reportSBOMBudget = 1 << 20
	defer func() { reportSBOMBudget, buildSBOMFn = oldBudget, oldFn }()
	sizes := map[string]int{}
	var built []string
	buildSBOMFn = func(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
		built = append(built, root)
		return []byte(`{"x":"` + strings.Repeat("a", sizes[root]) + `"}`), map[string]int{"deb": 1}, nil
	}
	var roots []imageRoot
	for i, size := range []int{300 << 10, 500 << 10, 200 << 10, 100 << 10} {
		root := t.TempDir()
		sizes[root] = size
		roots = append(roots, imageRoot{img: ImageSBOM{ImageID: fmt.Sprint("img", i), Image: fmt.Sprint("img:", i)}, root: root})
	}
	r := &Report{SBOM: []byte(`{"host":"` + strings.Repeat("h", 300<<10) + `"}`)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	collectImageSBOMs(ctx, r, roots)
	if len(r.Docker.Images) != 4 {
		t.Fatalf("images: %d", len(r.Docker.Images))
	}
	imgs := r.Docker.Images
	// хост 300 КиБ + первый образ 300 КиБ; второй (500 КиБ) не влез в остаток ~424 КиБ, третий влез;
	// на четвертый осталось меньше minImageSBOMRoom - Syft не запускался
	if imgs[0].SBOM == nil || imgs[0].Stats.Error != "" || imgs[2].SBOM == nil {
		t.Fatalf("fitting SBOMs dropped: %+v %+v", imgs[0].Stats, imgs[2].Stats)
	}
	if imgs[1].SBOM != nil || !strings.Contains(imgs[1].Stats.Error, "report size limit") {
		t.Fatalf("oversized SBOM kept: %+v", imgs[1].Stats)
	}
	if imgs[3].SBOM != nil || imgs[3].Stats == nil || !strings.Contains(imgs[3].Stats.Error, "report size limit") {
		t.Fatalf("image over the budget: %+v", imgs[3].Stats)
	}
	if len(built) != 3 {
		t.Fatalf("syft ran %d times, want 3 (not for the image over the budget)", len(built))
	}
	if len(r.Errors) != 1 || !strings.Contains(r.Errors[0], "2 images without SBOM") {
		t.Fatalf("errors: %v", r.Errors)
	}
	total := len(r.SBOM)
	for _, img := range imgs {
		total += len(img.SBOM)
	}
	if total > reportSBOMBudget {
		t.Fatalf("SBOMs take %d bytes, budget %d", total, reportSBOMBudget)
	}
}

// Панель приняла больше образов (max_images): Docker отдает их все, SBOM строится только у первых
// maxImageSBOMs, rootfs остальных не ищется, они идут в отчет «в очереди».
func TestDockerImagesOverBuildLimit(t *testing.T) {
	dir, err := os.MkdirTemp("", "kd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	const n = maxImageSBOMs + 3
	var ids []string
	for i := 0; i < n; i++ {
		if err := os.MkdirAll(filepath.Join(dir, fmt.Sprintf("merged/%d/etc", i)), 0o755); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, fmt.Sprintf(`{"Id":"c%d"}`, i))
	}
	if err := os.MkdirAll(filepath.Join(dir, "var/run"), 0o755); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "var/run/docker.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/info":
			_, _ = io.WriteString(w, infoJSON)
		case r.URL.Path == "/containers/json":
			_, _ = io.WriteString(w, "["+strings.Join(ids, ",")+"]")
		default:
			var i int
			_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/containers/c"), "%d", &i)
			_, _ = fmt.Fprintf(w, `{"Id":"c%d","Name":"/app-%d","Image":"sha256:%064x","State":{"Status":"running","Running":true},
				"Config":{"Image":"app/%d:1"},"GraphDriver":{"Data":{"MergedDir":"/merged/%d"}}}`, i, i, i, i, i)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	withRoot(t, dir)
	built := 0
	oldFn := buildSBOMFn
	buildSBOMFn = func(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
		built++
		return []byte(`{"bomFormat":"CycloneDX"}`), map[string]int{"deb": 1}, nil
	}
	defer func() { buildSBOMFn = oldFn }()
	r := &Report{Docker: Docker{Containers: []Container{}, Images: []ImageSBOM{}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	roots := collectDockerImages(ctx, r, nil, 100)
	limitBuilds(roots, maxImageSBOMs)
	if len(roots) != n || roots[maxImageSBOMs-1].root == "" || roots[maxImageSBOMs].root != "" || !roots[n-1].deferred {
		t.Fatalf("roots: %+v", roots)
	}
	collectImageSBOMs(ctx, r, roots)
	if built != maxImageSBOMs || len(r.Docker.Images) != n || len(r.Errors) != 0 {
		t.Fatalf("built %d, images %d, errors %v", built, len(r.Docker.Images), r.Errors)
	}
	if img := r.Docker.Images[n-1]; img.SBOM != nil || img.Stats == nil || !img.Stats.Queued || !strings.HasPrefix(img.Stats.Error, "queued:") {
		t.Fatalf("queued: %+v", img)
	}
	// без max_images (старая панель) - как раньше: не больше maxImageSBOMs образов, все со SBOM
	r = &Report{Docker: Docker{Containers: []Container{}, Images: []ImageSBOM{}}}
	if roots := collectDocker(ctx, r, nil); len(roots) != maxImageSBOMs || uncachedImages(roots) != maxImageSBOMs {
		t.Fatalf("legacy: %d images", len(roots))
	}
}
