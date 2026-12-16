//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Образы контейнеров Kubernetes на containerd (k0s, k3s, RKE2, kubeadm, MicroK8s): только чтение
// каталогов задач containerd на хосте. Для каждой работающей задачи shim держит каталог
// <state>/io.containerd.runtime.v2.task/k8s.io/<id>/ с config.json (OCI spec, аннотации CRI) и
// rootfs/ - смонтированной файловой системой контейнера. Ни сокет containerd, ни crictl/ctr не
// трогаются, ничего не монтируется: SBOM строится по rootfs так же, как у Docker.

// criTaskRoots - каталоги задач пространства имен k8s.io у известных дистрибутивов.
var criTaskRoots = []string{
	"run/k0s/containerd/io.containerd.runtime.v2.task/k8s.io",                      // k0s
	"run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io",                      // k3s, RKE2
	"run/containerd/io.containerd.runtime.v2.task/k8s.io",                          // containerd (kubeadm и др.)
	"var/snap/microk8s/common/run/containerd/io.containerd.runtime.v2.task/k8s.io", // MicroK8s
}

const (
	// maxCRITasks - сколько каталогов задач читается с одного корня (на сервере k0s их ~1000)
	maxCRITasks = 5000
	// maxCRIConfig - предел config.json: обычно 10-50 КБ, больше бывает от огромного env
	maxCRIConfig = 4 << 20
	// maxImageContainers - сколько контейнеров образа уходит в отчет (ImageIn.containers в панели)
	maxImageContainers = 50
	// maxMountinfo - /proc/self/mountinfo читается один раз за сбор; длиннее - отпечатки слоев не
	// берутся вовсе (иначе ключ образа менялся бы от того, попала ли строка в прочитанное)
	maxMountinfo = 16 << 20
	// runtimeContainerd - пометка образа из containerd в отчете (у образов Docker поле пустое)
	runtimeContainerd = "containerd"
)

// criSpec - из OCI spec нужны только аннотации CRI.
type criSpec struct {
	Annotations map[string]string `json:"annotations"`
}

// criTask - контейнер (не песочница pause) из каталога задачи.
type criTask struct {
	ID        string
	Namespace string
	Pod       string
	Container string
	Image     string // io.kubernetes.cri.image-name как есть
	Rootfs    string // путь на хосте (hostPath)
	// Layers - отпечаток слоев образа на этом хосте (lowerdir оверлея rootfs); пусто - неизвестен
	Layers string
}

// criTaskFromSpec разбирает config.json задачи. ok=false - песочница, не CRI или без образа.
func criTaskFromSpec(id string, data []byte) (criTask, bool) {
	var spec criSpec
	if json.Unmarshal(data, &spec) != nil {
		return criTask{}, false
	}
	a := spec.Annotations
	if a["io.kubernetes.cri.container-type"] != "container" {
		return criTask{}, false
	}
	img := strings.TrimSpace(a["io.kubernetes.cri.image-name"])
	if img == "" {
		return criTask{}, false
	}
	return criTask{
		ID: id, Image: img,
		Namespace: a["io.kubernetes.cri.sandbox-namespace"],
		Pod:       a["io.kubernetes.cri.sandbox-name"],
		Container: a["io.kubernetes.cri.container-name"],
	}, true
}

// criTaskName - имя каталога задачи: CRI дает 64 hex, но берем любое безопасное имя.
var criTaskName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// listCRITasks - контейнеры всех известных корней задач. Корня нет - не ошибка (на хосте нет k8s).
func listCRITasks(r *Report) []criTask {
	var out []criTask
	bad := 0
	for _, rel := range criTaskRoots {
		dir := hostPath(rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				r.addErr("containerd", err)
			}
			continue
		}
		n := 0
		for _, e := range entries {
			// e.IsDir() по типу из readdir: ссылка на каталог не годится
			if !e.IsDir() || !criTaskName.MatchString(e.Name()) {
				continue
			}
			if n++; n > maxCRITasks {
				r.addErr("containerd", fmt.Errorf("%s: more than %d tasks, the rest skipped", "/"+rel, maxCRITasks))
				break
			}
			data, err := readSmall(rel+"/"+e.Name()+"/config.json", maxCRIConfig+1)
			if err != nil {
				continue // задача только создается или уже ушла
			}
			if len(data) > maxCRIConfig {
				bad++
				continue
			}
			t, ok := criTaskFromSpec(e.Name(), data)
			if !ok {
				continue
			}
			t.Rootfs = filepath.Join(dir, e.Name(), "rootfs")
			out = append(out, t)
		}
	}
	if bad > 0 {
		r.addErr("containerd", fmt.Errorf("%d task configs over %d MiB skipped", bad, maxCRIConfig>>20))
	}
	return out
}

// overlayLayers - отпечаток слоев по точкам монтирования из mountinfo: у overlay - lowerdir (слои
// образа, у всех контейнеров одного образа одинаковые и меняются вместе с образом), у bind-монтирования
// снимка - путь снимка внутри ФС. Ключ карты - точка монтирования.
func overlayLayers(mountinfo []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(mountinfo), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+3 >= len(f) {
			continue
		}
		mp := strings.ReplaceAll(f[4], `\040`, " ")
		if !strings.HasSuffix(mp, "/rootfs") {
			continue
		}
		fstype, super := f[sep+1], f[sep+3]
		fp := ""
		if fstype == "overlay" {
			for _, o := range strings.Split(super, ",") {
				if v, ok := strings.CutPrefix(o, "lowerdir="); ok {
					fp = "overlay:" + v
				}
			}
		} else if f[3] != "/" {
			fp = fstype + ":" + f[3]
		}
		if fp != "" {
			out[mp] = fp
		}
	}
	return out
}

// criLayers проставляет задачам отпечатки слоев. mountinfo больше предела - отпечатков нет ни у кого.
func criLayers(tasks []criTask) {
	data, err := readSmall("proc/self/mountinfo", maxMountinfo+1)
	if err != nil || len(data) > maxMountinfo {
		return
	}
	layers := overlayLayers(data)
	for i := range tasks {
		t := &tasks[i]
		// в mountinfo пути пространства имен агента: это пути хоста, а в тестах - внутри rootDir
		rel, err := filepath.Rel(rootDir, t.Rootfs)
		if err != nil {
			continue
		}
		if fp, ok := layers["/"+filepath.ToSlash(rel)]; ok {
			t.Layers = fp
		} else if fp, ok := layers[t.Rootfs]; ok {
			t.Layers = fp
		}
	}
}

var criDigestRe = regexp.MustCompile(`@sha256:([0-9a-f]{64})$`)

// criImageKey - ключ образа (image_id в отчете и в known_images панели), всегда sha256:<64 hex>:
//   - образ закреплен по дайджесту (repo@sha256:...) - этот дайджест: содержимое им и задано;
//   - по тегу - sha256 от имени образа и отпечатка слоев на этом хосте. Тег может переехать на
//     другой образ: тогда после перезапуска подов у контейнеров другие слои, другой ключ, и
//     панель не выдаст прежний SBOM за новый. Отпечатка нет (mountinfo не прочитан) - ключ
//     только от имени, и переезд тега виден лишь при пересборке SBOM панелью раз в неделю.
func criImageKey(image, layers string) (key string, pinned bool) {
	if m := criDigestRe.FindStringSubmatch(image); m != nil {
		return "sha256:" + m[1], true
	}
	h := sha256.Sum256([]byte("kaskan-cri-image\x00" + image + "\x00" + layers))
	return "sha256:" + hex.EncodeToString(h[:]), false
}

// criSystemNamespace - пространства имен самого кластера: их образы сканируются после приложений.
func criSystemNamespace(ns string) bool {
	return strings.HasPrefix(ns, "kube-") || strings.HasSuffix(ns, "-system") || ns == "tigera-operator"
}

type criImage struct {
	ir     imageRoot
	system bool // все контейнеры образа в системных пространствах имен
	pinned bool
	n      int // контейнеров
	roots  []string
}

// groupCRIImages - один образ на ключ, контейнеры «namespace/pod/container» (отсортированы, не больше
// maxImageContainers). Порядок - приоритет: приложения раньше системных, закрепленные по дайджесту
// раньше тегов, больше контейнеров - раньше, дальше по имени. От кэша панели порядок не зависит:
// при пределе образов в отчете в него каждый раз попадают одни и те же, и их SBOM копятся в кэше.
func groupCRIImages(tasks []criTask) []*criImage {
	byKey := map[string]*criImage{}
	for _, t := range tasks {
		key, pinned := criImageKey(t.Image, t.Layers)
		ci, ok := byKey[key]
		if !ok {
			ci = &criImage{ir: imageRoot{img: ImageSBOM{ImageID: key, Image: clip(t.Image, 255), Runtime: runtimeContainerd}},
				system: true, pinned: pinned}
			byKey[key] = ci
		}
		ci.n++
		ci.system = ci.system && criSystemNamespace(t.Namespace)
		ci.ir.img.Containers = append(ci.ir.img.Containers, clip(t.Namespace+"/"+t.Pod+"/"+t.Container, 128))
		ci.roots = append(ci.roots, t.Rootfs)
	}
	out := make([]*criImage, 0, len(byKey))
	for _, ci := range byKey {
		cs := uniqueSorted(ci.ir.img.Containers, maxImageContainers)
		ci.ir.img.Containers = cs
		sort.Strings(ci.roots)
		out = append(out, ci)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.system != b.system {
			return !a.system
		}
		if a.pinned != b.pinned {
			return a.pinned
		}
		if a.n != b.n {
			return a.n > b.n
		}
		if a.ir.img.Image != b.ir.img.Image {
			return a.ir.img.Image < b.ir.img.Image
		}
		return a.ir.img.ImageID < b.ir.img.ImageID
	})
	return out
}

// nonEmptyDir - каталог (не ссылка) и в нем что-то есть: rootfs смонтирован.
func nonEmptyDir(p string) bool {
	st, err := os.Lstat(p)
	if err != nil || !st.IsDir() {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	names, _ := f.Readdirnames(1)
	return len(names) > 0
}

// collectCRI - образы работающих контейнеров Kubernetes на containerd, не больше limit.
// known - образы со свежим SBOM в панели: идут без rootfs и без SBOM.
func collectCRI(r *Report, known map[string]bool, limit int) []imageRoot {
	if limit <= 0 {
		return nil
	}
	tasks := listCRITasks(r)
	if len(tasks) == 0 {
		return nil
	}
	criLayers(tasks)
	var out []imageRoot
	for _, ci := range groupCRIImages(tasks) {
		if len(out) >= limit {
			break
		}
		ir := ci.ir
		if known[ir.img.ImageID] {
			ir.cached, ir.img.SBOMCached = true, true
			out = append(out, ir)
			continue
		}
		for _, root := range ci.roots {
			if nonEmptyDir(root) {
				ir.root = root
				break
			}
		}
		if ir.root == "" {
			continue // контейнеры ушли, пока читали: как у Docker без rootfs - образа нет в отчете
		}
		out = append(out, ir)
	}
	return out
}
