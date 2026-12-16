//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Дерево каталогов задач containerd - синтетическое, как у k0s 1.36 и k3s: config.json с
// аннотациями CRI и rootfs/ рядом. Имена образов и реестров - документационные.

const (
	k0sTasks = "run/k0s/containerd/io.containerd.runtime.v2.task/k8s.io"
	k3sTasks = "run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io"
)

var (
	webDigest = strings.Repeat("c", 64)
	apiDigest = strings.Repeat("d", 64)
	webImage  = "registry.example.invalid/app/web-app@sha256:" + webDigest
	apiImage  = "registry.example.invalid/app/api@sha256:" + apiDigest
	seaImage  = "chrislusf/seaweedfs:4.56"
	dnsImage  = "registry.k8s.io/coredns/coredns:v1.12.0"
	seaLayers = "/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs:" +
		"/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/11/fs"
)

const composerInstalled = `{"packages":[{"name":"yiisoft/yii2","version":"2.0.49","version_normalized":"2.0.49.0",
"type":"library","source":{"type":"git","url":"https://github.com/yiisoft/yii2-framework.git","reference":"abc"},
"dist":{"type":"zip","url":"https://api.github.com/repos/yiisoft/yii2-framework/zipball/abc","reference":"abc"}}],
"dev":false,"dev-package-names":[]}`

type fakeTree struct {
	t   *testing.T
	dir string
}

func (f fakeTree) write(rel, content string) {
	f.t.Helper()
	p := filepath.Join(f.dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func criConfig(typ, ns, pod, name, image string) string {
	a := map[string]string{
		"io.kubernetes.cri.container-type":    typ,
		"io.kubernetes.cri.sandbox-namespace": ns,
		"io.kubernetes.cri.sandbox-name":      pod,
	}
	if name != "" {
		a["io.kubernetes.cri.container-name"] = name
	}
	if image != "" {
		a["io.kubernetes.cri.image-name"] = image
	}
	b, _ := json.Marshal(map[string]any{"ociVersion": "1.2.1", "root": map[string]any{"path": "rootfs", "readonly": true},
		"annotations": a})
	return string(b)
}

// task - каталог задачи; withRootfs - rootfs с файлами (смонтирован), иначе пустой каталог.
func (f fakeTree) task(root, id, config string, withRootfs bool) {
	f.t.Helper()
	if config != "" {
		f.write(root+"/"+id+"/config.json", config)
	}
	if withRootfs {
		f.write(root+"/"+id+"/rootfs/etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	} else if err := os.MkdirAll(filepath.Join(f.dir, root, id, "rootfs"), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

// k8sHost - сервер с k0s (и задачей k3s): приложения по дайджесту и тегу, системный образ,
// песочницы pause, битые и неполные задачи.
func k8sHost(t *testing.T) string {
	dir := t.TempDir()
	f := fakeTree{t, dir}
	f.task(k0sTasks, "t1sandbox", criConfig("sandbox", "shop", "web-1", "", "registry.k8s.io/pause:3.10"), true)
	f.task(k0sTasks, "t2web", criConfig("container", "shop", "web-1", "php-fpm", webImage), true)
	f.write(k0sTasks+"/t2web/rootfs/app/composer.lock", `{"packages":[]}`)
	f.write(k0sTasks+"/t2web/rootfs/app/vendor/composer/installed.json", composerInstalled)
	f.task(k0sTasks, "t3web", criConfig("container", "shop", "web-2", "php-fpm", webImage), true)
	f.task(k0sTasks, "t4sea", criConfig("container", "storage", "seaweed-0", "volume", seaImage), true)
	f.task(k0sTasks, "t5dns", criConfig("container", "kube-system", "coredns-0", "coredns", dnsImage), true)
	f.task(k0sTasks, "t6bad", "{not json", true)
	f.task(k0sTasks, "t7noimage", criConfig("container", "shop", "x", "x", ""), true)
	f.task(k0sTasks, "t8noconfig", "", true)
	// контейнер ушел: rootfs уже размонтирован - образа нет в отчете
	f.task(k0sTasks, "t9gone", criConfig("container", "web", "nginx-0", "nginx", "nginx:1.27"), false)
	f.write(k0sTasks+"/notadir", "x")
	if err := os.Symlink(filepath.Join(dir, k0sTasks, "t2web"), filepath.Join(dir, k0sTasks, "t10link")); err != nil {
		t.Fatal(err)
	}
	f.task(k3sTasks, "k1api", criConfig("container", "api", "api-0", "api", apiImage), true)
	f.write("proc/self/mountinfo", strings.Join([]string{
		"25 1 0:23 / /run rw,nosuid shared:5 - tmpfs tmpfs rw,mode=755",
		"901 25 0:301 / /" + k0sTasks + "/t4sea/rootfs rw,relatime shared:400 - overlay overlay ro,lowerdir=" + seaLayers +
			",upperdir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/90/fs,workdir=/x/90/work",
		"902 25 8:1 /var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs /" + k0sTasks +
			"/t5dns/rootfs ro,relatime shared:1 - ext4 /dev/sda1 rw",
		"short line",
	}, "\n")+"\n")
	return dir
}

func imageKeys(images []imageRoot) string {
	var out []string
	for _, ir := range images {
		out = append(out, ir.img.Image)
	}
	return strings.Join(out, " | ")
}

// Перечисление задач, отбор контейнеров (без песочниц и битых), группировка по образу,
// ключи образов и порядок: приложения по дайджесту, приложения по тегу, системные.
func TestCRIImages(t *testing.T) {
	dir := k8sHost(t)
	withRoot(t, dir)
	r := &Report{}
	images := collectCRI(r, nil, 100)
	if len(r.Errors) != 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	if got := imageKeys(images); got != strings.Join([]string{webImage, apiImage, seaImage, dnsImage}, " | ") {
		t.Fatalf("images: %s", got)
	}
	web, api, sea, dns := images[0], images[1], images[2], images[3]
	if web.img.ImageID != "sha256:"+webDigest || api.img.ImageID != "sha256:"+apiDigest {
		t.Fatalf("pinned keys: %s %s", web.img.ImageID, api.img.ImageID)
	}
	if strings.Join(web.img.Containers, ",") != "shop/web-1/php-fpm,shop/web-2/php-fpm" || web.img.Runtime != "containerd" {
		t.Fatalf("web: %+v", web.img)
	}
	if web.root != filepath.Join(dir, k0sTasks, "t2web", "rootfs") || web.cached || web.img.SBOMCached {
		t.Fatalf("web root: %+v", web)
	}
	if api.root != filepath.Join(dir, k3sTasks, "k1api", "rootfs") {
		t.Fatalf("k3s root: %s", api.root)
	}
	// тег: ключ от имени и слоев; слои взяты из mountinfo (overlay - lowerdir, bind - путь снимка)
	if want, _ := criImageKey(seaImage, "overlay:"+seaLayers); sea.img.ImageID != want {
		t.Fatalf("tag key: %s, want %s", sea.img.ImageID, want)
	}
	if want, _ := criImageKey(dnsImage, "ext4:/var/lib/k0s/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/7/fs"); dns.img.ImageID != want {
		t.Fatalf("bind key: %s", dns.img.ImageID)
	}
	for _, ir := range images {
		if !imageIDRe.MatchString(ir.img.ImageID) {
			t.Fatalf("key %q is not sha256:<64 hex>: the panel would not cache it", ir.img.ImageID)
		}
	}

	// образы со SBOM в панели: без rootfs и без SBOM
	images = collectCRI(r, map[string]bool{web.img.ImageID: true, dns.img.ImageID: true}, 100)
	if len(images) != 4 || !images[0].cached || !images[0].img.SBOMCached || images[0].root != "" || !images[3].cached {
		t.Fatalf("cached: %+v", images)
	}
	// предел образов: берутся первые по приоритету, от кэша выбор не зависит
	if got := imageKeys(collectCRI(r, map[string]bool{web.img.ImageID: true}, 2)); got != webImage+" | "+apiImage {
		t.Fatalf("limit: %s", got)
	}
	if collectCRI(r, nil, 0) != nil {
		t.Fatal("no room left, but images collected")
	}
}

// Ключ образа: дайджест для закрепленных, для тегов - имя и слои. Тег переехал на другой образ
// (другие слои) - другой ключ, и панель не выдаст прежний SBOM за новый.
func TestCRIImageKey(t *testing.T) {
	k, pinned := criImageKey(webImage, "overlay:/a")
	if k != "sha256:"+webDigest || !pinned {
		t.Fatalf("pinned: %s %v", k, pinned)
	}
	a1, p := criImageKey(seaImage, "overlay:/s/12/fs:/s/11/fs")
	a2, _ := criImageKey(seaImage, "overlay:/s/12/fs:/s/11/fs")
	b, _ := criImageKey(seaImage, "overlay:/s/14/fs:/s/11/fs")
	c, _ := criImageKey(seaImage, "")
	d, _ := criImageKey("chrislusf/seaweedfs:4.57", "overlay:/s/12/fs:/s/11/fs")
	if p || a1 != a2 || a1 == b || a1 == c || a1 == d || !imageIDRe.MatchString(a1) || len(a1) > 80 {
		t.Fatalf("tag keys: %s %s %s %s %s", a1, a2, b, c, d)
	}
	// дайджест не в конце или не sha256 - это не закрепление
	for _, img := range []string{"repo@sha256:" + webDigest + "x", "repo@sha512:" + webDigest, "repo:sha256-" + webDigest} {
		if _, pinned := criImageKey(img, ""); pinned {
			t.Fatalf("%s taken as pinned", img)
		}
	}
}

// Нет Kubernetes - нет образов и ошибок.
func TestCRINoTaskDirs(t *testing.T) {
	withRoot(t, t.TempDir())
	r := &Report{}
	if images := collectCRI(r, nil, 15); images != nil || len(r.Errors) != 0 {
		t.Fatalf("images %v, errors %v", images, r.Errors)
	}
}

// mountinfo длиннее предела - отпечатков нет ни у кого: ключ не зависит от того, какие строки
// успели прочитать.
func TestCRILayersOverLimit(t *testing.T) {
	dir := k8sHost(t)
	withRoot(t, dir)
	f := fakeTree{t, dir}
	data, _ := os.ReadFile(filepath.Join(dir, "proc/self/mountinfo"))
	f.write("proc/self/mountinfo", string(data)+strings.Repeat("#", maxMountinfo))
	tasks := listCRITasks(&Report{})
	criLayers(tasks)
	for _, tk := range tasks {
		if tk.Layers != "" {
			t.Fatalf("layers from a cut mountinfo: %+v", tk)
		}
	}
}

func TestOverlayLayers(t *testing.T) {
	info := "1 0 0:1 / /a/rootfs rw - overlay overlay rw,lowerdir=/l/2:/l/1,upperdir=/u,workdir=/w\n" +
		"2 0 0:2 / /a/rootfs2 rw - overlay overlay rw,lowerdir=/x\n" + // не rootfs
		"3 0 8:1 /snap/5/fs /b/rootfs ro shared:1 master:2 - ext4 /dev/sda1 rw\n" +
		"4 0 8:1 / /c/rootfs ro - ext4 /dev/sda1 rw\n" + // корень ФС: отпечатка нет
		"5 0 0:3 / /d\\040e/rootfs rw - overlay overlay rw,lowerdir=/l/3\n" +
		"garbage\n"
	got := overlayLayers([]byte(info))
	want := map[string]string{"/a/rootfs": "overlay:/l/2:/l/1", "/b/rootfs": "ext4:/snap/5/fs", "/d e/rootfs": "overlay:/l/3"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v", got)
	}
}

// Предел SBOM за сбор: строятся первые maxImageSBOMs образов без кэша, остальные идут в отчет без
// SBOM с пометкой «в очереди», кэшированные - как раньше. Время делится только между строящимися.
func TestImageSBOMsQueuedOverLimit(t *testing.T) {
	oldFn := buildSBOMFn
	defer func() { buildSBOMFn = oldFn }()
	built := 0
	buildSBOMFn = func(ctx context.Context, root string, excludes []string) ([]byte, map[string]int, error) {
		built++
		return []byte(`{"bomFormat":"CycloneDX"}`), map[string]int{"php-composer": 1}, nil
	}
	roots := []imageRoot{{img: ImageSBOM{ImageID: imgA, Image: "a:1", SBOMCached: true}, cached: true}}
	for i := 0; i < maxImageSBOMs+3; i++ {
		roots = append(roots, imageRoot{img: ImageSBOM{ImageID: fmt.Sprint("x", i), Image: fmt.Sprint("x:", i)}, root: t.TempDir()})
	}
	limitBuilds(roots, maxImageSBOMs)
	if n := uncachedImages(roots); n != maxImageSBOMs {
		t.Fatalf("to build: %d", n)
	}
	r := &Report{}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	collectImageSBOMs(ctx, r, roots)
	if built != maxImageSBOMs || len(r.Docker.Images) != maxImageSBOMs+4 || len(r.Errors) != 0 {
		t.Fatalf("built %d, images %d, errors %v", built, len(r.Docker.Images), r.Errors)
	}
	for _, img := range r.Docker.Images[maxImageSBOMs+1:] {
		if img.SBOM != nil || img.Stats == nil || !img.Stats.Queued || !strings.HasPrefix(img.Stats.Error, "queued:") {
			t.Fatalf("queued image: %+v", img)
		}
	}
}

// Сервер с k0s без Docker: образы все равно в отчете, SBOM строится
// настоящим Syft по rootfs контейнера и находит пакеты composer приложения.
func TestCollectK8sImagesWithoutDocker(t *testing.T) {
	dir := k8sHost(t)
	f := fakeTree{t, dir}
	f.write("etc/os-release", "ID=debian\nVERSION_ID=\"13\"\n")
	withRoot(t, dir)
	r := collect(context.Background(), collectOptions{Mode: "file", Timeout: 3 * time.Minute,
		KnownImages: map[string]bool{"sha256:" + apiDigest: true}})
	// сокета Docker нет: контейнеров Docker нет (present зависит от бинарника docker на машине тестов)
	if r.Docker.Daemon != nil || len(r.Docker.Containers) != 0 {
		t.Fatalf("docker: %+v", r.Docker)
	}
	if len(r.Docker.Images) != 4 {
		t.Fatalf("images %d: %v", len(r.Docker.Images), r.Errors)
	}
	var web, api *ImageSBOM
	for i := range r.Docker.Images {
		switch img := &r.Docker.Images[i]; img.Image {
		case webImage:
			web = img
		case apiImage:
			api = img
		}
	}
	if web == nil || api == nil || !api.SBOMCached || api.SBOM != nil || api.Runtime != "containerd" {
		t.Fatalf("images: %+v", r.Docker.Images)
	}
	if web.Stats == nil || web.Stats.Error != "" || web.Stats.ByType["php-composer"] < 1 ||
		!strings.Contains(string(web.SBOM), "yiisoft/yii2") {
		t.Fatalf("web SBOM: %+v %.300s", web.Stats, web.SBOM)
	}
	// rootfs контейнера - не часть SBOM хоста (./run в исключениях)
	if strings.Contains(string(r.SBOM), "yiisoft") {
		t.Fatal("container packages in the host SBOM")
	}
	js := mustJSON(t, r.Docker.Images)
	if strings.Count(js, `"runtime":"containerd"`) != 4 {
		t.Fatalf("runtime: %s", js)
	}
}
