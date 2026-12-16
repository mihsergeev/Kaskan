//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Docker - только GET-запросы к docker.sock: сведения о демоне, контейнерах и
// SBOM образов работающих контейнеров (по их файловой системе на хосте).
// Ничего не запускается, не останавливается и не скачивается.

const (
	maxContainers = 300
	// maxImageSBOMs - сколько SBOM образов строится за один сбор (проходы Syft) и сколько образов
	// идет в отчет, если панель не сказала больше (max_images в ответе на опрос, старая панель
	// принимает до 15). Остальные образы ждут следующих сборов, кэш панели (known_images) копится.
	maxImageSBOMs = 15
	// maxReportImages - больше этого образов в отчете не бывает, что бы ни ответила панель
	maxReportImages = 100
	// minImageSBOMRoom - меньше этого места в бюджете SBOM отчета образ не сканируется:
	// SBOM даже маленького образа обычно больше
	minImageSBOMRoom = 256 << 10
)

// reportSBOMBudget - сколько места в отчете на все SBOM (хост и образы, JSON до сжатия).
// Панель принимает отчет до 192 МиБ после распаковки (MAX_RAW в report.py); остальное -
// пакеты, файлы-владельцы, целостность, бинарники, контейнеры - укладывается в ~40 МиБ
// запаса. Без общего бюджета 15 образов по 48 МиБ (maxSBOMBytes) дали бы отчет, который
// панель отвергнет целиком, а агент держал бы в памяти (MemoryMax=1G) сотни мегабайт.
var reportSBOMBudget = 150 << 20

var errReportSBOMBudget = errors.New("report size limit")

type DockerDaemon struct {
	StorageDriver      string   `json:"storage_driver"`
	CgroupVersion      string   `json:"cgroup_version"`
	SecurityOptions    []string `json:"security_options"`
	LiveRestore        bool     `json:"live_restore"`
	Rootless           bool     `json:"rootless"`
	UsernsRemap        bool     `json:"userns_remap"`
	InsecureRegistries []string `json:"insecure_registries"`
	TCPHosts           []string `json:"tcp_hosts"`
	TLSVerify          bool     `json:"tls_verify"`
	Iptables           bool     `json:"iptables"`
	NoNewPrivileges    bool     `json:"no_new_privileges"`
	ICC                bool     `json:"icc"`
	Swarm              string   `json:"swarm"`
	LogDriver          string   `json:"log_driver"`
}

type ContainerMount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	RW          bool   `json:"rw"`
}

type ContainerPort struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
}

type ContainerNetwork struct {
	Name string `json:"name"`
	// Internal - сеть без выхода наружу (docker network create --internal); читается
	// только для прокси сокета
	Internal bool `json:"internal"`
}

type Container struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Image          string           `json:"image"`
	ImageID        string           `json:"image_id"`
	State          string           `json:"state"`
	Privileged     bool             `json:"privileged"`
	CapAdd         []string         `json:"cap_add"`
	CapDrop        []string         `json:"cap_drop"`
	NetworkMode    string           `json:"network_mode"`
	PidMode        string           `json:"pid_mode"`
	IpcMode        string           `json:"ipc_mode"`
	UsernsMode     string           `json:"userns_mode"`
	User           string           `json:"user"`
	ReadonlyRootfs bool             `json:"readonly_rootfs"`
	SecurityOpt    []string         `json:"security_opt"`
	Devices        []string         `json:"devices"`
	Mounts         []ContainerMount `json:"mounts"`
	Ports          []ContainerPort  `json:"ports"`
	Restart        string           `json:"restart"`
	MemoryLimit    int64            `json:"memory_limit"`
	PidsLimit      int64            `json:"pids_limit"`
	CPULimited     bool             `json:"cpu_limited"`
	Healthcheck    bool             `json:"healthcheck"`
	Compose        string           `json:"compose_project"`

	Networks []ContainerNetwork `json:"networks"`
	// SocketProxy - фильтр запросов, только у образов известных прокси сокета (socket_proxy.go)
	SocketProxy *SocketProxy `json:"socket_proxy,omitempty"`
}

type ImageSBOM struct {
	ImageID    string          `json:"image_id"`
	Image      string          `json:"image"`
	Containers []string        `json:"containers"`
	SBOM       json.RawMessage `json:"sbom,omitempty"`
	Stats      *SBOMStats      `json:"stats,omitempty"`
	// SBOMCached - SBOM не строился: у панели есть свежий SBOM этого образа (known_images)
	SBOMCached bool `json:"sbom_cached,omitempty"`
	// Runtime - откуда образ: "containerd" - контейнер Kubernetes (containerd.go), пусто - Docker
	Runtime string `json:"runtime,omitempty"`
}

// reportRawDocs - готовые SBOM в отчете: хоста и образов (writeReportJSON пишет их мимо буфера JSON)
func reportRawDocs(r *Report) []*json.RawMessage {
	out := []*json.RawMessage{&r.SBOM}
	for i := range r.Docker.Images {
		out = append(out, &r.Docker.Images[i].SBOM)
	}
	return out
}

type dockerAPI struct {
	http *http.Client
}

// newDockerAPI - клиент к docker.sock на один сбор: после сбора соединение закрывает close. Раньше
// простаивающее соединение keep-alive оставалось открытым (у Transport нет срока простоя по умолчанию),
// и служба агента копила по соединению к dockerd на каждый сбор.
func newDockerAPI(sock string) *dockerAPI {
	return &dockerAPI{http: &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			IdleConnTimeout: 30 * time.Second,
		},
	}}
}

func (d *dockerAPI) close() { d.http.CloseIdleConnections() }

func (d *dockerAPI) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

// --- разбор ответов API (отдельно от сети - для тестов)

type infoDoc struct {
	ServerVersion     string   `json:"ServerVersion"`
	LoggingDriver     string   `json:"LoggingDriver"`
	Driver            string   `json:"Driver"`
	CgroupVersion     string   `json:"CgroupVersion"`
	SecurityOptions   []string `json:"SecurityOptions"`
	LiveRestore       bool     `json:"LiveRestoreEnabled"`
	ExperimentalBuild bool     `json:"ExperimentalBuild"`
	Swarm             struct {
		LocalNodeState string `json:"LocalNodeState"`
	} `json:"Swarm"`
	RegistryConfig struct {
		InsecureRegistryCIDRs []string `json:"InsecureRegistryCIDRs"`
		IndexConfigs          map[string]struct {
			Secure bool `json:"Secure"`
		} `json:"IndexConfigs"`
	} `json:"RegistryConfig"`
}

func daemonFromInfo(info infoDoc) DockerDaemon {
	d := DockerDaemon{
		StorageDriver: clip(info.Driver, 64), CgroupVersion: clip(info.CgroupVersion, 8),
		LiveRestore: info.LiveRestore, Iptables: true, ICC: true, Swarm: clip(info.Swarm.LocalNodeState, 32),
		SecurityOptions: []string{}, InsecureRegistries: []string{}, TCPHosts: []string{},
		LogDriver: clip(info.LoggingDriver, 32),
	}
	for _, o := range info.SecurityOptions {
		d.SecurityOptions = append(d.SecurityOptions, clip(o, 100))
		if strings.Contains(o, "name=rootless") {
			d.Rootless = true
		}
		if strings.Contains(o, "name=userns") {
			d.UsernsRemap = true
		}
	}
	// 127.0.0.0/8 и ::1 Docker считает «небезопасными» всегда - это не настройка
	for _, c := range info.RegistryConfig.InsecureRegistryCIDRs {
		if c != "127.0.0.0/8" && c != "::1/128" {
			d.InsecureRegistries = append(d.InsecureRegistries, clip(c, 100))
		}
	}
	for name, ic := range info.RegistryConfig.IndexConfigs {
		if !ic.Secure && name != "docker.io" {
			d.InsecureRegistries = append(d.InsecureRegistries, clip(name, 200))
		}
	}
	d.InsecureRegistries = uniqueSorted(d.InsecureRegistries, 50)
	return d
}

// applyDaemonJSON дополняет сведения настройками /etc/docker/daemon.json.
func applyDaemonJSON(d *DockerDaemon, data []byte) {
	var cfg map[string]any
	if json.Unmarshal(data, &cfg) != nil {
		return
	}
	if hosts, ok := cfg["hosts"].([]any); ok {
		for _, h := range hosts {
			if s, ok := h.(string); ok && strings.HasPrefix(s, "tcp://") {
				d.TCPHosts = append(d.TCPHosts, clip(s, 200))
			}
		}
	}
	if v, ok := cfg["tlsverify"].(bool); ok {
		d.TLSVerify = v
	}
	if v, ok := cfg["userns-remap"].(string); ok && v != "" {
		d.UsernsRemap = true
	}
	if v, ok := cfg["iptables"].(bool); ok {
		d.Iptables = v
	}
	if v, ok := cfg["icc"].(bool); ok {
		d.ICC = v
	}
	if v, ok := cfg["no-new-privileges"].(bool); ok {
		d.NoNewPrivileges = v
	}
	if v, ok := cfg["live-restore"].(bool); ok {
		d.LiveRestore = d.LiveRestore || v
	}
}

var tcpHostRe = regexp.MustCompile(`(?:-H|--host)[= ]+(tcp://\S+)`)

// unitTCPHosts - адреса tcp:// из ExecStart службы docker (частая дыра: API без TLS).
func unitTCPHosts(data []byte) []string {
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ExecStart") {
			continue
		}
		for _, m := range tcpHostRe.FindAllStringSubmatch(line, -1) {
			out = append(out, clip(strings.Trim(m[1], `"'`), 200))
		}
		if strings.Contains(line, "--tlsverify") {
			out = append(out, "tlsverify")
		}
	}
	return out
}

type inspectDoc struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	Image string `json:"Image"`
	// Args и Config.Env читаются только у прокси сокета (socketProxyConfig)
	Args  []string `json:"Args"`
	State struct {
		Status  string `json:"Status"`
		Running bool   `json:"Running"`
		Pid     int    `json:"Pid"`
	} `json:"State"`
	Config struct {
		Image       string            `json:"Image"`
		User        string            `json:"User"`
		Env         []string          `json:"Env"`
		Labels      map[string]string `json:"Labels"`
		Healthcheck *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`
	HostConfig struct {
		Privileged     bool     `json:"Privileged"`
		CapAdd         []string `json:"CapAdd"`
		CapDrop        []string `json:"CapDrop"`
		NetworkMode    string   `json:"NetworkMode"`
		PidMode        string   `json:"PidMode"`
		IpcMode        string   `json:"IpcMode"`
		UsernsMode     string   `json:"UsernsMode"`
		ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
		SecurityOpt    []string `json:"SecurityOpt"`
		Devices        []struct {
			PathOnHost string `json:"PathOnHost"`
		} `json:"Devices"`
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		Memory    int64  `json:"Memory"`
		PidsLimit *int64 `json:"PidsLimit"`
		NanoCpus  int64  `json:"NanoCpus"`
		CpuQuota  int64  `json:"CpuQuota"`
		CpuShares int64  `json:"CpuShares"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
		Networks map[string]json.RawMessage `json:"Networks"`
	} `json:"NetworkSettings"`
	GraphDriver struct {
		Data map[string]string `json:"Data"`
	} `json:"GraphDriver"`
}

func containerFromInspect(c inspectDoc) Container {
	h := c.HostConfig
	out := Container{
		ID: clip(c.ID, 12), Name: clip(strings.TrimPrefix(c.Name, "/"), 128), Image: clip(c.Config.Image, 255),
		ImageID: clip(c.Image, 80), State: clip(c.State.Status, 16), Privileged: h.Privileged,
		NetworkMode: clip(h.NetworkMode, 64), PidMode: clip(h.PidMode, 64), IpcMode: clip(h.IpcMode, 64),
		UsernsMode: clip(h.UsernsMode, 64), User: clip(c.Config.User, 64), ReadonlyRootfs: h.ReadonlyRootfs,
		Restart: clip(h.RestartPolicy.Name, 32), Compose: clip(c.Config.Labels["com.docker.compose.project"], 64),
		CapAdd: []string{}, CapDrop: []string{}, SecurityOpt: []string{}, Devices: []string{}, Mounts: []ContainerMount{},
		Ports: []ContainerPort{}, Networks: []ContainerNetwork{},
	}
	out.SocketProxy = socketProxyConfig(c.Config.Image, c.Args, c.Config.Env)
	out.MemoryLimit = h.Memory
	if h.PidsLimit != nil && *h.PidsLimit > 0 {
		out.PidsLimit = *h.PidsLimit
	}
	out.CPULimited = h.NanoCpus > 0 || h.CpuQuota > 0 || (h.CpuShares > 0 && h.CpuShares != 1024)
	if hc := c.Config.Healthcheck; hc != nil && len(hc.Test) > 0 && hc.Test[0] != "NONE" {
		out.Healthcheck = true
	}
	for _, cp := range h.CapAdd {
		out.CapAdd = append(out.CapAdd, clip(strings.TrimPrefix(strings.ToUpper(cp), "CAP_"), 32))
	}
	for _, cp := range h.CapDrop {
		out.CapDrop = append(out.CapDrop, clip(strings.TrimPrefix(strings.ToUpper(cp), "CAP_"), 32))
		if len(out.CapDrop) >= 50 {
			break
		}
	}
	for _, s := range h.SecurityOpt {
		out.SecurityOpt = append(out.SecurityOpt, clip(s, 100))
	}
	for name := range c.NetworkSettings.Networks {
		out.Networks = append(out.Networks, ContainerNetwork{Name: clip(name, 64)})
	}
	sort.Slice(out.Networks, func(i, j int) bool { return out.Networks[i].Name < out.Networks[j].Name })
	if len(out.Networks) > 20 {
		out.Networks = out.Networks[:20]
	}
	for _, d := range h.Devices {
		out.Devices = append(out.Devices, clip(d.PathOnHost, 100))
	}
	for _, m := range c.Mounts {
		out.Mounts = append(out.Mounts, ContainerMount{Type: clip(m.Type, 16), Source: clip(m.Source, 300),
			Destination: clip(m.Destination, 300), RW: m.RW})
		if len(out.Mounts) >= 50 {
			break
		}
	}
	for key, binds := range c.NetworkSettings.Ports {
		portStr, proto, _ := strings.Cut(key, "/")
		cport, _ := strconv.Atoi(portStr)
		for _, b := range binds {
			hp, _ := strconv.Atoi(b.HostPort)
			out.Ports = append(out.Ports, ContainerPort{HostIP: clip(b.HostIP, 64), HostPort: hp, ContainerPort: cport,
				Proto: clip(proto, 8)})
		}
	}
	sort.Slice(out.Ports, func(i, j int) bool {
		if out.Ports[i].HostPort != out.Ports[j].HostPort {
			return out.Ports[i].HostPort < out.Ports[j].HostPort
		}
		return out.Ports[i].HostIP < out.Ports[j].HostIP
	})
	return out
}

// rootfsOf - каталог файловой системы работающего контейнера на хосте.
// overlay2 отдает MergedDir, хранилище containerd (Docker 29 по умолчанию)
// монтирует rootfs в каталоге задачи shim. /proc/PID/root не годится: это
// «волшебная» ссылка, и обход по ней ушел бы в корень хоста.
func rootfsOf(c inspectDoc) string {
	cands := []string{}
	if m := c.GraphDriver.Data["MergedDir"]; m != "" {
		cands = append(cands, m)
	}
	cands = append(cands,
		// Docker 29 с хранилищем containerd
		"/var/lib/docker/rootfs/overlayfs/"+c.ID,
		"/run/containerd/io.containerd.runtime.v2.task/moby/"+c.ID+"/rootfs",
		"/run/docker/containerd/daemon/io.containerd.runtime.v2.task/moby/"+c.ID+"/rootfs",
	)
	if data, err := readSmall("proc/self/mountinfo", 8<<20); err == nil {
		cands = append(cands, mountsWithID(data, c.ID)...)
	}
	for _, p := range cands {
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			continue
		}
		if entries, err := os.ReadDir(hostPath(strings.TrimPrefix(p, "/"))); err == nil && len(entries) > 0 {
			return filepath.Clean(hostPath(strings.TrimPrefix(p, "/")))
		}
	}
	return ""
}

// mountsWithID - точки монтирования overlay, в пути которых есть id контейнера.
func mountsWithID(mountinfo []byte, id string) []string {
	var out []string
	if len(id) < 32 {
		return out
	}
	for _, line := range strings.Split(string(mountinfo), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || !strings.Contains(f[4], id) {
			continue
		}
		for i, x := range f {
			if x == "-" && i+1 < len(f) && f[i+1] == "overlay" {
				out = append(out, strings.ReplaceAll(f[4], `\040`, " "))
			}
		}
	}
	return out
}

type imageRoot struct {
	img    ImageSBOM
	root   string
	cached bool // SBOM есть в панели: не строим, файловая система не нужна
	// deferred - SBOM в этот сбор не строится: уже набрано maxImageSBOMs (limitBuilds)
	deferred bool
}

// uncachedImages - сколько SBOM надо построить в этот сбор.
func uncachedImages(images []imageRoot) int {
	n := 0
	for _, ir := range images {
		if !ir.cached && !ir.deferred {
			n++
		}
	}
	return n
}

// limitBuilds - SBOM строится не больше чем у max образов без кэша, по порядку списка;
// остальные идут в отчет с пометкой «в очереди» и строятся в следующие сборы.
func limitBuilds(images []imageRoot, limit int) {
	n := 0
	for i := range images {
		if images[i].cached {
			continue
		}
		if images[i].root == "" {
			images[i].deferred = true // без файловой системы SBOM не построить
			continue
		}
		if n++; n > limit {
			images[i].deferred = true
		}
	}
}

// collectDocker - контейнеры и образы работающих контейнеров (не больше maxImageSBOMs).
// known - образы со свежим SBOM в панели: идут в отчет без SBOM и без поиска rootfs.
func collectDocker(ctx context.Context, r *Report, known map[string]bool) []imageRoot {
	return collectDockerImages(ctx, r, known, maxImageSBOMs)
}

// collectDockerImages - collectDocker с пределом образов limit.
func collectDockerImages(ctx context.Context, r *Report, known map[string]bool, limit int) []imageRoot {
	sock := hostPath("var/run/docker.sock")
	if _, err := os.Stat(sock); err != nil {
		if _, err := findTool("docker"); err == nil {
			r.Docker.Present = true
		}
		return nil
	}
	r.Docker.Present = true
	api := newDockerAPI(sock)
	defer api.close()
	var info infoDoc
	if err := api.get(ctx, "/info", &info); err != nil {
		r.addErr("docker", err)
		return nil
	}
	r.Docker.Version = clip(info.ServerVersion, 64)
	daemon := daemonFromInfo(info)
	if data, err := readSmall("etc/docker/daemon.json", 1<<20); err == nil {
		applyDaemonJSON(&daemon, data)
	}
	for _, unit := range []string{"lib/systemd/system/docker.service", "usr/lib/systemd/system/docker.service",
		"etc/systemd/system/docker.service"} {
		if data, err := readSmall(unit, 1<<20); err == nil {
			for _, h := range unitTCPHosts(data) {
				if h == "tlsverify" {
					daemon.TLSVerify = true
				} else {
					daemon.TCPHosts = append(daemon.TCPHosts, h)
				}
			}
		}
	}
	if entries, err := os.ReadDir(hostPath("etc/systemd/system/docker.service.d")); err == nil {
		for _, e := range entries {
			if data, err := readSmall("etc/systemd/system/docker.service.d/"+e.Name(), 1<<20); err == nil {
				daemon.TCPHosts = append(daemon.TCPHosts, unitTCPHosts(data)...)
			}
		}
	}
	daemon.TCPHosts = uniqueSorted(daemon.TCPHosts, 20)
	r.Docker.Daemon = &daemon

	var list []struct {
		ID string `json:"Id"`
	}
	if err := api.get(ctx, "/containers/json?all=1", &list); err != nil {
		r.addErr("docker", err)
		return nil
	}
	images := map[string]*imageRoot{}
	var order []string
	withRoot := 0 // образов без кэша с найденной rootfs: сверх maxImageSBOMs SBOM в этот сбор не строится
	for i, c := range list {
		if i >= maxContainers {
			break
		}
		var doc inspectDoc
		if err := api.get(ctx, "/containers/"+url.PathEscape(c.ID)+"/json", &doc); err != nil {
			r.addErr("docker inspect", err)
			continue
		}
		ct := containerFromInspect(doc)
		r.Docker.Containers = append(r.Docker.Containers, ct)
		if !doc.State.Running || doc.Image == "" {
			continue
		}
		if ir, ok := images[doc.Image]; ok {
			// не больше, чем принимает панель (ImageIn.containers): иначе она отвергла бы отчет целиком
			if len(ir.img.Containers) < maxImageContainers {
				ir.img.Containers = append(ir.img.Containers, ct.Name)
			}
			continue
		}
		if len(images) >= limit {
			continue
		}
		if known[doc.Image] {
			images[doc.Image] = &imageRoot{img: ImageSBOM{ImageID: ct.ImageID, Image: ct.Image, Containers: []string{ct.Name},
				SBOMCached: true}, cached: true}
			order = append(order, doc.Image)
			continue
		}
		if withRoot >= maxImageSBOMs {
			// SBOM этого образа ждет следующих сборов (limitBuilds): rootfs не ищем, это чтение
			// mountinfo на каждый контейнер
			images[doc.Image] = &imageRoot{img: ImageSBOM{ImageID: ct.ImageID, Image: ct.Image, Containers: []string{ct.Name}}}
			order = append(order, doc.Image)
			continue
		}
		root := rootfsOf(doc)
		if root == "" {
			continue
		}
		withRoot++
		images[doc.Image] = &imageRoot{img: ImageSBOM{ImageID: ct.ImageID, Image: ct.Image, Containers: []string{ct.Name}}, root: root}
		order = append(order, doc.Image)
	}
	markInternalNetworks(ctx, api, r)
	out := make([]imageRoot, 0, len(order))
	for _, id := range order {
		out = append(out, *images[id])
	}
	return out
}

// markInternalNetworks отмечает внутренние сети (--internal) у прокси сокета: такой прокси
// доступен только контейнерам своей сети. Один GET /networks и только если прокси есть.
func markInternalNetworks(ctx context.Context, api *dockerAPI, r *Report) {
	need := false
	for _, c := range r.Docker.Containers {
		need = need || c.SocketProxy != nil
	}
	if !need {
		return
	}
	var nets []networkDoc
	if err := api.get(ctx, "/networks", &nets); err != nil {
		r.addErr("docker networks", err)
		return
	}
	applyInternalNetworks(r.Docker.Containers, nets)
}

type networkDoc struct {
	Name     string `json:"Name"`
	Internal bool   `json:"Internal"`
}

func applyInternalNetworks(cs []Container, nets []networkDoc) {
	internal := map[string]bool{}
	for _, n := range nets {
		internal[n.Name] = n.Internal
	}
	for i := range cs {
		if cs[i].SocketProxy == nil {
			continue
		}
		for j := range cs[i].Networks {
			cs[i].Networks[j].Internal = internal[cs[i].Networks[j].Name]
		}
	}
}

// collectImageSBOMs строит SBOM образов по файловым системам контейнеров,
// деля оставшееся время поровну. Образы со SBOM в панели (cached) идут в отчет
// как есть, без прохода Syft.
func collectImageSBOMs(ctx context.Context, r *Report, roots []imageRoot) {
	pending := uncachedImages(roots)
	var stop error // нет времени или прошлый проход Syft еще идет: остальные без SBOM
	var stopAt string
	skipped, overBudget := 0, 0
	used := len(r.SBOM)
	for _, img := range r.Docker.Images {
		used += len(img.SBOM)
	}
	for _, ir := range roots {
		if ir.cached {
			r.Docker.Images = append(r.Docker.Images, ir.img)
			continue
		}
		if ir.deferred {
			// предел SBOM за сбор: образ в отчете без SBOM, панель его не знает и в следующий раз
			// не назовет в known_images - SBOM построится тогда. В ошибки сбора не идет: это не сбой
			img := ir.img
			img.Stats = &SBOMStats{Format: "CycloneDX", ByType: map[string]int{}, Queued: true,
				Error: fmt.Sprintf("%v: up to %d image SBOMs per collection, this one comes later", errSBOMQueued, maxImageSBOMs)}
			r.Docker.Images = append(r.Docker.Images, img)
			continue
		}
		if stop != nil {
			skipped++
			continue
		}
		room := reportSBOMBudget - used
		if room < minImageSBOMRoom {
			// бюджет отчета исчерпан: Syft не запускается, образ в отчете с причиной
			pending--
			overBudget++
			img := ir.img
			img.Stats = &SBOMStats{Format: "CycloneDX", ByType: map[string]int{},
				Error: fmt.Sprintf("%v: SBOMs of this report already take %d MiB", errReportSBOMBudget, used>>20)}
			r.Docker.Images = append(r.Docker.Images, img)
			continue
		}
		left := time.Until(deadlineMinus(ctx, 15*time.Second))
		if left < 10*time.Second {
			stop, skipped = errNoTimeLeft, 1
			continue
		}
		share := left / time.Duration(pending)
		pending--
		if share > 3*time.Minute {
			share = 3 * time.Minute
		}
		ictx, cancel := context.WithTimeout(ctx, share)
		img := ir.img
		stats := &SBOMStats{Format: "CycloneDX", ByType: map[string]int{}}
		start := time.Now()
		// тот же бюджет файлов, что у хоста: образ с сотнями тысяч файлов не должен съесть
		// память агента; пропущенные каталоги видны в отчете
		excludes := []string{"./proc", "./sys", "./dev"}
		extra, skippedDirs, err := sbomBudget(ictx, ir.root, excludes, sbomFileBudget)
		stats.Skipped = skippedDirs
		var doc []byte
		var count map[string]int
		if err == nil {
			doc, count, err = sbomWithTimeout(ictx, ir.root, append(excludes, extra...))
		}
		cancel()
		if errors.Is(err, errSBOMBusy) {
			// прошлый проход еще держит память: остальные образы в этот раз без SBOM
			stop, stopAt, skipped = err, ir.img.Image, 1
			continue
		}
		stats.DurationMs = time.Since(start).Milliseconds()
		if err == nil && len(doc) > room {
			overBudget++
			err = fmt.Errorf("%v: SBOM of %d MiB does not fit, %d MiB left", errReportSBOMBudget, len(doc)>>20, room>>20)
			doc = nil
		}
		if err != nil {
			stats.Error = clip(err.Error(), 300)
		} else {
			used += len(doc)
			img.SBOM = doc
			for k, v := range count {
				stats.ByType[k] = v
				stats.Components += v
			}
		}
		img.Stats = stats
		r.Docker.Images = append(r.Docker.Images, img)
		// индекс Syft прошлого образа - мусор: вернуть память системе до следующего
		runtime.GC()
		debug.FreeOSMemory()
	}
	switch {
	case errors.Is(stop, errSBOMBusy):
		r.addErr("image sbom", fmt.Errorf("%s and %d more images: %v", stopAt, skipped-1, stop))
	case stop != nil:
		r.addErr("image sbom", fmt.Errorf("no time left for %d images", skipped))
	}
	if overBudget > 0 {
		r.addErr("image sbom", fmt.Errorf("%v (%d MiB for SBOMs): %d images without SBOM", errReportSBOMBudget,
			reportSBOMBudget>>20, overBudget))
	}
}

var errNoTimeLeft = errors.New("no time left")

var errSBOMQueued = errors.New("queued")
