//go:build linux

package main

// Режим cluster: помощник внутри кластера Kubernetes сам читает API и сам
// присылает снимок в панель исходящим запросом. Панели не нужен доступ в
// кластер, а кластеру - ничего, кроме выхода к панели по HTTPS.
//
// Только чтение: GET со списками под учеткой службы своего пода с ролью
// kaskan-readonly (без Secrets и ConfigMaps). Пути, поля и обрезка - ровно те
// же, что у сканера панели (scanner/kaskan_scanner/k8s.py), поэтому снимок от
// помощника и от сканера на одних данных совпадает (testdata/k8s-parity.json).
// Из env берутся только имена переменных с секретом в открытом виде; значения
// не покидают функцию plainSecretEnv.

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"sort"
	"strings"
	"time"
)

// clusterLists - те же пути и в том же порядке, что LISTS сканера
var clusterLists = []struct{ Kind, Path string }{
	{"nodes", "/api/v1/nodes"},
	{"namespaces", "/api/v1/namespaces"},
	{"pods", "/api/v1/pods"},
	{"network_policies", "/apis/networking.k8s.io/v1/networkpolicies"},
	{"cluster_role_bindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
	{"role_bindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"},
	{"cluster_roles", "/apis/rbac.authorization.k8s.io/v1/clusterroles"},
	{"service_accounts", "/api/v1/serviceaccounts"},
	// маршруты приложений: только имена хостов, по ним панель предлагает объекты-сайты
	{"ingresses", "/apis/networking.k8s.io/v1/ingresses"},
	{"http_routes", "/apis/gateway.networking.k8s.io/v1/httproutes"},
}

// clusterOptional - виды, которых в кластере может не быть (Gateway API ставится отдельно):
// 404 на них - пустой список без ошибки, а не сбой всего сбора (OPTIONAL сканера)
var clusterOptional = map[string]bool{"ingresses": true, "http_routes": true}

// маршрут: не больше стольких имен хостов
const routeMaxHosts = 50

// Пределы. Тесты уменьшают их.
var (
	clusterPage     = 500
	clusterMaxItems = 20000     // как MAX_ITEMS сканера и LIMITS панели
	clusterMaxBody  = 64 << 20  // одна страница ответа API
	clusterMaxRaw   = 128 << 20 // весь снимок без сжатия (MAX_RAW панели)
	clusterMaxGz    = 64 << 20  // сжатый снимок (MAX_COMPRESSED панели)
	saDir           = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// ---------------------------------------------------------------- строки как у сканера

// isPySpace - пробельные символы str.strip() в Python
func isPySpace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0, 0x1680, 0x2028, 0x2029,
		0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func pyStrip(s string) string { return strings.TrimFunc(s, isPySpace) }

// cleanText - text.clean сканера: без управляющих символов, перевод строки -
// пробел, без пробелов по краям, не длиннее limit символов
func cleanText(s string, limit int) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(s, "�") {
		switch {
		case r <= 0x08, r >= 0x0b && r <= 0x1f, r >= 0x7f && r <= 0x9f:
			continue
		case r == '\n':
			r = ' '
		}
		b.WriteRune(r)
	}
	out := pyStrip(b.String())
	n := 0
	for i := range out {
		if n == limit {
			return out[:i]
		}
		n++
	}
	return out
}

// pyStr - значение, которое сканер превращает в строку str(v); null - пусто.
// Любой тип JSON принимается: разбор страницы не падает на странном поле.
type pyStr struct {
	v  string
	ok bool
}

func (p *pyStr) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*p = pyStr{}
	case b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*p = pyStr{s, true}
	case string(b) == "true":
		*p = pyStr{"True", true}
	case string(b) == "false":
		*p = pyStr{"False", true}
	default:
		*p = pyStr{string(b), true}
	}
	return nil
}

func (p pyStr) s(limit int) string {
	if !p.ok {
		return ""
	}
	return cleanText(p.v, limit)
}

// truthy - bool(v) в Python: null, false, 0, пустые строка, список и объект - ложь
func truthy(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 {
		return false
	}
	switch s[0] {
	case 'n', 'f':
		return false
	case 't':
		return true
	case '"':
		var str string
		_ = json.Unmarshal(s, &str)
		return str != ""
	case '[':
		var a []json.RawMessage
		_ = json.Unmarshal(s, &a)
		return len(a) > 0
	case '{':
		var m map[string]json.RawMessage
		_ = json.Unmarshal(s, &m)
		return len(m) > 0
	}
	var f float64
	if json.Unmarshal(s, &f) != nil {
		return true
	}
	return f != 0
}

// strictBool - isinstance(v, bool): только true и false, иначе null
func strictBool(raw json.RawMessage) *bool {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		t := true
		return &t
	case "false":
		f := false
		return &f
	}
	return nil
}

var jsonIntRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// intLike - isinstance(v, int): целое число или bool (в Python bool - тоже int), иначе null
func intLike(raw json.RawMessage) json.RawMessage {
	s := bytes.TrimSpace(raw)
	if string(s) == "true" || string(s) == "false" || jsonIntRe.Match(s) {
		return json.RawMessage(s)
	}
	return json.RawMessage("null")
}

// passRaw - значение как есть (allow_privilege_escalation сканер не трогает), нет поля - null
func passRaw(raw json.RawMessage) json.RawMessage {
	s := bytes.TrimSpace(raw)
	if len(s) == 0 {
		return json.RawMessage("null")
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, s); err != nil {
		return json.RawMessage("null")
	}
	return buf.Bytes()
}

// ---------------------------------------------------------------- секреты в env

var (
	// имя переменной, в которой обычно лежит секрет (_SECRET_NAME сканера;
	// $ в Python без MULTILINE совпадает и перед последним переводом строки)
	secretNameRe = regexp.MustCompile(`(?i)PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|CREDENTIAL|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY` +
		`|AUTH_?KEY|(^|_)(PASS|PWD|KEY)\n?$`)
	// имя указывает на файл, адрес, имя объекта или настройку (_NOT_SECRET)
	notSecretRe = regexp.MustCompile(`(?i)PUBLIC|_(FILE|PATH|DIR|URL|URI|NAME|ID|ENDPOINT|HEADER|TTL|EXPIRY|EXPIRES|LENGTH|TYPE` +
		`|REF|ENABLED|ENABLE|MODE|POLICY)\n?$|^(OLD)?PWD\n?$`)
	// пароль в адресе: scheme://user:password@host (\s Python - и юникодные пробелы)
	urlPasswordRe = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}:@]+:` +
		`[^/\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}@]+@`)
	envFlags = map[string]bool{"": true, "true": true, "false": true, "yes": true, "no": true, "on": true, "off": true,
		"0": true, "1": true}
)

// plainSecretEnv - имена переменных, где секрет записан прямо в спецификацию
// (env[].value). Значение не покидает эту функцию: наружу идут только имена.
// valueFrom (secretKeyRef) и envFrom - правильный способ, их не трогаем.
func plainSecretEnv(env []json.RawMessage) []string {
	names := map[string]bool{}
	for _, raw := range env {
		var e map[string]json.RawMessage
		if json.Unmarshal(raw, &e) != nil || e == nil {
			continue
		}
		var name, value string
		if json.Unmarshal(e["name"], &name) != nil || !isJSONString(e["name"]) {
			continue
		}
		if json.Unmarshal(e["value"], &value) != nil || !isJSONString(e["value"]) {
			continue
		}
		v := pyStrip(value)
		if envFlags[strings.ToLower(v)] || (strings.HasPrefix(v, "$(") && strings.HasSuffix(v, ")")) {
			continue
		}
		if (secretNameRe.MatchString(name) && !notSecretRe.MatchString(name)) || urlPasswordRe.MatchString(v) {
			names[cleanText(name, 128)] = true
		}
	}
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	sort.Strings(out)
	if len(out) > 20 {
		out = out[:20]
	}
	return out
}

// readFileLimit - файл целиком, но не больше limit байт (больше - ошибка)
func readFileLimit(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", p, limit)
	}
	return data, nil
}

func isJSONString(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '"'
}

// ---------------------------------------------------------------- объекты API (только нужные поля)

type k8sOwner struct {
	Kind pyStr `json:"kind"`
	Name pyStr `json:"name"`
}

type k8sMeta struct {
	Namespace       pyStr            `json:"namespace"`
	Name            pyStr            `json:"name"`
	UID             pyStr            `json:"uid"`
	Labels          map[string]pyStr `json:"labels"`
	OwnerReferences []k8sOwner       `json:"ownerReferences"`
}

type k8sSecurityContext struct {
	Privileged               json.RawMessage            `json:"privileged"`
	Capabilities             struct{ Add []pyStr }      `json:"capabilities"`
	RunAsUser                json.RawMessage            `json:"runAsUser"`
	RunAsNonRoot             json.RawMessage            `json:"runAsNonRoot"`
	AllowPrivilegeEscalation json.RawMessage            `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   json.RawMessage            `json:"readOnlyRootFilesystem"`
	SeccompProfile           map[string]json.RawMessage `json:"seccompProfile"`
}

type k8sContainer struct {
	Name            pyStr              `json:"name"`
	Image           pyStr              `json:"image"`
	SecurityContext k8sSecurityContext `json:"securityContext"`
	Resources       struct {
		Limits map[string]json.RawMessage `json:"limits"`
	} `json:"resources"`
	// env разбирается поштучно: значение переменной не попадает ни в одну структуру
	Env          []json.RawMessage `json:"env"`
	VolumeMounts []struct {
		Name     pyStr           `json:"name"`
		ReadOnly json.RawMessage `json:"readOnly"`
	} `json:"volumeMounts"`
}

type k8sPod struct {
	Metadata k8sMeta `json:"metadata"`
	Spec     struct {
		SecurityContext              k8sSecurityContext `json:"securityContext"`
		InitContainers               []k8sContainer     `json:"initContainers"`
		Containers                   []k8sContainer     `json:"containers"`
		ServiceAccountName           pyStr              `json:"serviceAccountName"`
		NodeName                     pyStr              `json:"nodeName"`
		HostNetwork                  json.RawMessage    `json:"hostNetwork"`
		HostPID                      json.RawMessage    `json:"hostPID"`
		HostIPC                      json.RawMessage    `json:"hostIPC"`
		AutomountServiceAccountToken json.RawMessage    `json:"automountServiceAccountToken"`
		Volumes                      []struct {
			Name     pyStr                      `json:"name"`
			HostPath map[string]json.RawMessage `json:"hostPath"`
		} `json:"volumes"`
	} `json:"spec"`
	Status struct {
		Phase pyStr `json:"phase"`
	} `json:"status"`
}

type outContainer struct {
	Name                     string          `json:"name"`
	Image                    string          `json:"image"`
	Privileged               bool            `json:"privileged"`
	CapsAdd                  []string        `json:"caps_add"`
	RunAsUser                json.RawMessage `json:"run_as_user"`
	RunAsNonRoot             *bool           `json:"run_as_non_root"`
	AllowPrivilegeEscalation json.RawMessage `json:"allow_privilege_escalation"`
	ReadOnlyRoot             bool            `json:"read_only_root"`
	Limits                   []string        `json:"limits"`
	Seccomp                  string          `json:"seccomp"`
	SecretEnv                []string        `json:"secret_env"`
}

type outVolume struct {
	Name     string `json:"name"`
	HostPath string `json:"host_path"`
	ReadOnly bool   `json:"read_only"`
}

type outPod struct {
	Namespace      string         `json:"namespace"`
	Name           string         `json:"name"`
	Owner          string         `json:"owner"`
	ServiceAccount string         `json:"service_account"`
	Node           string         `json:"node"`
	Phase          string         `json:"phase"`
	HostNetwork    bool           `json:"host_network"`
	HostPID        bool           `json:"host_pid"`
	HostIPC        bool           `json:"host_ipc"`
	RunAsNonRoot   *bool          `json:"run_as_non_root"`
	AutomountToken *bool          `json:"automount_token"`
	Containers     []outContainer `json:"containers"`
	Volumes        []outVolume    `json:"volumes"`
}

func seccompType(m map[string]json.RawMessage) string {
	var p pyStr
	_ = json.Unmarshal(m["type"], &p)
	return p.s(32)
}

// mountKey - имя тома для сопоставления с volumeMounts (null - отдельный ключ, как None в Python)
func mountKey(p pyStr) string {
	if !p.ok {
		return "\x00"
	}
	return "s" + p.v
}

// compactPod - compact_pod сканера
func compactPod(p k8sPod) outPod {
	spec := p.Spec
	psc := spec.SecurityContext
	containers := []outContainer{}
	mountsRO := map[string][]bool{}
	for _, c := range append(append([]k8sContainer{}, spec.InitContainers...), spec.Containers...) {
		sc := c.SecurityContext
		caps := []string{}
		for _, x := range sc.Capabilities.Add {
			caps = append(caps, strings.TrimPrefix(strings.ToUpper(x.s(32)), "CAP_"))
		}
		if len(caps) > 20 {
			caps = caps[:20]
		}
		limits := []string{}
		for k := range c.Resources.Limits {
			if k == "cpu" || k == "memory" {
				limits = append(limits, k)
			}
		}
		sort.Strings(limits)
		seccomp := ""
		switch {
		case len(sc.SeccompProfile) > 0:
			seccomp = seccompType(sc.SeccompProfile)
		case len(psc.SeccompProfile) > 0:
			seccomp = seccompType(psc.SeccompProfile)
		}
		containers = append(containers, outContainer{
			Name: c.Name.s(128), Image: c.Image.s(255), Privileged: truthy(sc.Privileged), CapsAdd: caps,
			RunAsUser: intLike(sc.RunAsUser), RunAsNonRoot: strictBool(sc.RunAsNonRoot),
			AllowPrivilegeEscalation: passRaw(sc.AllowPrivilegeEscalation),
			ReadOnlyRoot:             truthy(sc.ReadOnlyRootFilesystem), Limits: limits, Seccomp: seccomp,
			SecretEnv: plainSecretEnv(c.Env),
		})
		for _, vm := range c.VolumeMounts {
			k := mountKey(vm.Name)
			mountsRO[k] = append(mountsRO[k], truthy(vm.ReadOnly))
		}
	}
	volumes := []outVolume{}
	for _, v := range spec.Volumes {
		if len(v.HostPath) == 0 {
			continue
		}
		ro := mountsRO[mountKey(v.Name)]
		all := len(ro) > 0
		for _, x := range ro {
			all = all && x
		}
		var path pyStr
		_ = json.Unmarshal(v.HostPath["path"], &path)
		volumes = append(volumes, outVolume{Name: v.Name.s(128), HostPath: path.s(300), ReadOnly: all})
	}
	owner := ""
	if o := p.Metadata.OwnerReferences; len(o) > 0 {
		owner = o[0].Kind.s(32) + "/" + o[0].Name.s(255)
	}
	if len(containers) > 50 {
		containers = containers[:50]
	}
	if len(volumes) > 50 {
		volumes = volumes[:50]
	}
	return outPod{
		Namespace: p.Metadata.Namespace.s(128), Name: p.Metadata.Name.s(255), Owner: owner,
		ServiceAccount: spec.ServiceAccountName.s(128), Node: spec.NodeName.s(255), Phase: p.Status.Phase.s(32),
		HostNetwork: truthy(spec.HostNetwork), HostPID: truthy(spec.HostPID), HostIPC: truthy(spec.HostIPC),
		RunAsNonRoot: strictBool(psc.RunAsNonRoot), AutomountToken: strictBool(spec.AutomountServiceAccountToken),
		Containers: containers, Volumes: volumes,
	}
}

type outSubject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type outRule struct {
	Verbs     []string `json:"verbs"`
	Resources []string `json:"resources"`
	APIGroups []string `json:"api_groups"`
}

func cleanList(in []pyStr, n, limit int) []string {
	out := []string{}
	for i, v := range in {
		if i == n {
			break
		}
		out = append(out, v.s(limit))
	}
	return out
}

// routeHosts - очищенные имена хостов без пустых и повторов, по порядку строк, не больше routeMaxHosts
// (hosts сканера: sorted(set(...))[:50])
func routeHosts(in []pyStr) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		h := v.s(255)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	if len(out) > routeMaxHosts {
		out = out[:routeMaxHosts]
	}
	return out
}

// compactItem - compact сканера для одного объекта списка kind
func compactItem(kind string, raw json.RawMessage) (any, error) {
	switch kind {
	case "pods":
		var p k8sPod
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		return compactPod(p), nil
	case "service_accounts":
		var o struct {
			Metadata  k8sMeta         `json:"metadata"`
			Automount json.RawMessage `json:"automountServiceAccountToken"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		return map[string]any{"namespace": o.Metadata.Namespace.s(128), "name": o.Metadata.Name.s(255),
			"automount": string(bytes.TrimSpace(o.Automount)) != "false"}, nil
	case "nodes":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
			Status   struct {
				NodeInfo struct {
					KubeletVersion          pyStr `json:"kubeletVersion"`
					OSImage                 pyStr `json:"osImage"`
					KernelVersion           pyStr `json:"kernelVersion"`
					ContainerRuntimeVersion pyStr `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		roles := []string{}
		for k := range o.Metadata.Labels {
			if rest, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok {
				roles = append(roles, rest)
			}
		}
		sort.Strings(roles)
		if len(roles) > 10 {
			roles = roles[:10]
		}
		info := o.Status.NodeInfo
		return map[string]any{"name": o.Metadata.Name.s(255), "kubelet_version": info.KubeletVersion.s(64),
			"os_image": info.OSImage.s(128), "kernel": info.KernelVersion.s(64),
			"runtime": info.ContainerRuntimeVersion.s(64), "roles": roles}, nil
	case "namespaces":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		// только метки Pod Security Admission, остальные не нужны
		psa := map[string]string{}
		for k, v := range o.Metadata.Labels {
			if !strings.HasPrefix(k, "pod-security.kubernetes.io/") {
				continue
			}
			if last := k[strings.LastIndex(k, "/")+1:]; last == "enforce" || last == "warn" || last == "audit" {
				psa[last] = v.s(32)
			}
		}
		return map[string]any{"name": o.Metadata.Name.s(128), "psa": psa}, nil
	case "network_policies":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		return map[string]any{"namespace": o.Metadata.Namespace.s(128), "name": o.Metadata.Name.s(255)}, nil
	case "cluster_role_bindings", "role_bindings":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
			RoleRef  struct {
				Kind pyStr `json:"kind"`
				Name pyStr `json:"name"`
			} `json:"roleRef"`
			Subjects []struct {
				Kind      pyStr `json:"kind"`
				Name      pyStr `json:"name"`
				Namespace pyStr `json:"namespace"`
			} `json:"subjects"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		subs := []outSubject{}
		for i, x := range o.Subjects {
			if i == 50 {
				break
			}
			subs = append(subs, outSubject{Kind: x.Kind.s(32), Name: x.Name.s(255), Namespace: x.Namespace.s(128)})
		}
		return map[string]any{"namespace": o.Metadata.Namespace.s(128), "name": o.Metadata.Name.s(255),
			"role": o.RoleRef.Name.s(255), "role_kind": o.RoleRef.Kind.s(32), "subjects": subs}, nil
	case "cluster_roles":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
			Rules    []struct {
				Verbs     []pyStr `json:"verbs"`
				Resources []pyStr `json:"resources"`
				APIGroups []pyStr `json:"apiGroups"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		rules := []outRule{}
		for i, r := range o.Rules {
			if i == 50 {
				break
			}
			rules = append(rules, outRule{Verbs: cleanList(r.Verbs, 20, 32), Resources: cleanList(r.Resources, 50, 64),
				APIGroups: cleanList(r.APIGroups, 20, 64)})
		}
		return map[string]any{"name": o.Metadata.Name.s(255), "rules": rules}, nil
	case "ingresses":
		// только имена хостов из правил и TLS: ни сервисов, ни путей, ни секретов сертификатов
		var o struct {
			Metadata k8sMeta `json:"metadata"`
			Spec     struct {
				Rules []struct {
					Host pyStr `json:"host"`
				} `json:"rules"`
				TLS []struct {
					Hosts []pyStr `json:"hosts"`
				} `json:"tls"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		names := []pyStr{}
		for i, r := range o.Spec.Rules {
			if i == 200 {
				break
			}
			names = append(names, r.Host)
		}
		for i, t := range o.Spec.TLS {
			if i == 50 {
				break
			}
			if len(t.Hosts) > routeMaxHosts {
				t.Hosts = t.Hosts[:routeMaxHosts]
			}
			names = append(names, t.Hosts...)
		}
		return map[string]any{"namespace": o.Metadata.Namespace.s(128), "name": o.Metadata.Name.s(255),
			"hosts": routeHosts(names)}, nil
	case "http_routes":
		var o struct {
			Metadata k8sMeta `json:"metadata"`
			Spec     struct {
				Hostnames []pyStr `json:"hostnames"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(raw, &o); err != nil {
			return nil, err
		}
		names := o.Spec.Hostnames
		if len(names) > 200 {
			names = names[:200]
		}
		return map[string]any{"namespace": o.Metadata.Namespace.s(128), "name": o.Metadata.Name.s(255),
			"hosts": routeHosts(names)}, nil
	}
	return map[string]any{}, nil
}

// ---------------------------------------------------------------- клиент API

// k8sClient - запросы к API своего кластера изнутри пода
type k8sClient struct {
	base      string
	tokenPath string
	http      *http.Client
}

// newInClusterClient - адрес из KUBERNETES_SERVICE_HOST/PORT, CA и токен учетки
// службы из каталога, который kubelet монтирует в под. Токен читается перед
// каждым сбором: проецируемые токены kubelet обновляет сам.
func newInClusterClient() (*k8sClient, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST/PORT are not set: run this mode inside a pod")
	}
	ca, err := readFileLimit(filepath.Join(saDir, "ca.crt"), 1<<20)
	if err != nil {
		return nil, fmt.Errorf("service account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("service account CA: no certificates")
	}
	tr := &http.Transport{
		// прокси из окружения сюда не идет: API кластера - внутренний адрес
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		TLSHandshakeTimeout: 15 * time.Second,
		IdleConnTimeout:     30 * time.Second,
	}
	return &k8sClient{
		base:      "https://" + net.JoinHostPort(host, port),
		tokenPath: filepath.Join(saDir, "token"),
		http: &http.Client{Transport: tr, Timeout: 2 * time.Minute,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

type apiStatusError struct{ Code int }

func (e apiStatusError) Error() string { return fmt.Sprintf("HTTP %d", e.Code) }

// get - GET пути API с ограничением размера ответа; только чтение
func (k *k8sClient) get(ctx context.Context, path string, query url.Values, token string) ([]byte, error) {
	u := k.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kaskan-agent/"+version)
	resp, err := k.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, apiStatusError{resp.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(clusterMaxBody)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > clusterMaxBody {
		return nil, fmt.Errorf("answer larger than %d MB", clusterMaxBody>>20)
	}
	return data, nil
}

func (k *k8sClient) token() (string, error) {
	b, err := readFileLimit(k.tokenPath, 64<<10)
	if err != nil {
		return "", fmt.Errorf("service account token: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("service account token is empty")
	}
	return t, nil
}

// clusterUID - UID пространства имен kube-system: постоянен, пока жив кластер.
// Панель по нему узнает тот же кластер при повторной регистрации пода.
func (k *k8sClient) clusterUID(ctx context.Context) (string, error) {
	tok, err := k.token()
	if err != nil {
		return "", err
	}
	data, err := k.get(ctx, "/api/v1/namespaces/kube-system", nil, tok)
	if err != nil {
		return "", fmt.Errorf("namespace kube-system: %w", err)
	}
	var ns struct {
		Metadata k8sMeta `json:"metadata"`
	}
	if err := json.Unmarshal(data, &ns); err != nil {
		return "", err
	}
	uid := cleanText(ns.Metadata.UID.v, 64)
	if uid == "" {
		return "", errors.New("namespace kube-system has no uid")
	}
	return uid, nil
}

type clusterVersion struct {
	GitVersion string `json:"git_version"`
	Platform   string `json:"platform"`
}

// collectCluster - снимок того же вида, что делает сканер: version, errors и списки.
// 403 на списке - строка в errors и пустой (или неполный) список; другая ошибка -
// сбор не удался целиком, неполный снимок закрыл бы находки по пропавшим данным.
func collectCluster(ctx context.Context, k *k8sClient) (map[string]any, error) {
	tok, err := k.token()
	if err != nil {
		return nil, err
	}
	data, err := k.get(ctx, "/version", nil, tok)
	if err != nil {
		return nil, fmt.Errorf("/version: %w", err)
	}
	var ver struct {
		GitVersion pyStr `json:"gitVersion"`
		Platform   pyStr `json:"platform"`
	}
	if err := json.Unmarshal(data, &ver); err != nil {
		return nil, fmt.Errorf("/version: %w", err)
	}
	errs := []string{}
	out := map[string]any{"version": clusterVersion{GitVersion: ver.GitVersion.s(64), Platform: ver.Platform.s(64)}}
	for _, l := range clusterLists {
		items := []any{}
		cont := ""
		for len(items) < clusterMaxItems {
			q := url.Values{"limit": {fmt.Sprint(clusterPage)}}
			if cont != "" {
				q.Set("continue", cont)
			}
			data, err := k.get(ctx, l.Path, q, tok)
			var se apiStatusError
			if errors.As(err, &se) && se.Code == http.StatusForbidden {
				errs = append(errs, l.Kind+": forbidden")
				break
			}
			if errors.As(err, &se) && se.Code == http.StatusNotFound && clusterOptional[l.Kind] && cont == "" {
				break // вида нет в кластере (не установлен Gateway API): пустой список, не ошибка
			}
			if err != nil {
				return nil, fmt.Errorf("list %s: %w", l.Kind, err)
			}
			var page struct {
				Metadata struct {
					Continue string `json:"continue"`
				} `json:"metadata"`
				Items []json.RawMessage `json:"items"`
			}
			if err := json.Unmarshal(data, &page); err != nil {
				return nil, fmt.Errorf("list %s: %w", l.Kind, err)
			}
			for _, raw := range page.Items {
				item, err := compactItem(l.Kind, raw)
				if err != nil {
					// объект странной формы пропускаем, а не теряем весь снимок
					if len(errs) < 50 {
						errs = append(errs, clip(l.Kind+": bad item: "+err.Error(), 300))
					}
					continue
				}
				items = append(items, item)
			}
			cont = page.Metadata.Continue
			if cont == "" {
				break
			}
		}
		if len(items) > clusterMaxItems {
			items = items[:clusterMaxItems]
		}
		out[l.Kind] = items
	}
	out["errors"] = errs
	return out, nil
}

// encodeCluster - JSON снимка, сжатый gzip, в пределах панели
func encodeCluster(doc map[string]any) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if raw.Len() > clusterMaxRaw {
		return nil, fmt.Errorf("snapshot is %d MB, the panel accepts up to %d MB", raw.Len()>>20, clusterMaxRaw>>20)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw.Bytes()); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if buf.Len() > clusterMaxGz {
		return nil, fmt.Errorf("compressed snapshot is %d MB, the panel accepts up to %d MB", buf.Len()>>20, clusterMaxGz>>20)
	}
	return buf.Bytes(), nil
}
