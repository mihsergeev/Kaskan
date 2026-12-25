"""Kubernetes: доступ только на чтение, разбор собранного и проверки.

Панель ходит в API кластера под отдельной сервисной учеткой с ролью
kaskan-readonly: get/list на поды, узлы, пространства имен, рабочие нагрузки,
сетевые политики, RBAC и маршруты приложений (Ingress, HTTPRoute - только имена хостов).
watch не нужен: сканер только читает списки. Secrets
и ConfigMaps роль не читает: компрометация панели не должна выдавать секреты
кластера. Но спецификации подов RBAC целиком не скрывает: открытые env[].value
видит любой, кто читает поды, поэтому такие переменные - находка
k8s.plain_secret_env (только имя переменной, значение не хранится).
"""

import base64
import binascii
import hashlib
import json
import re
from datetime import date

from cryptography import x509
from cryptography.hazmat.primitives import hashes

SOURCE = "k8s"
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF", "PERFMON",
                  "NET_ADMIN"}
SENSITIVE_HOSTPATHS = ("/", "/etc", "/root", "/var/run/docker.sock", "/run/containerd", "/var/lib/kubelet",
                       "/proc", "/sys", "/var/lib/docker", "/home", "/boot")
# сокеты рантайма контейнеров: доступ к ним - root на узле, и readOnly это не меняет (подключиться к сокету
# unix на смонтированном только на чтение томе можно)
RUNTIME_SOCKET_DIRS = ("/var/run/docker", "/run/docker", "/var/run/containerd", "/run/containerd", "/var/run/crio",
                       "/run/crio", "/var/run/podman", "/run/podman", "/run/k3s/containerd", "/var/run/cri-dockerd",
                       "/run/cri-dockerd")
# привязки по умолчанию, которые не являются ошибкой настройки
DEFAULT_PUBLIC_ROLES = {"system:public-info-viewer", "system:basic-user", "system:discovery"}
# группы, в которые входят все: анонимные запросы, любая учетка кластера, любая служебная учетка
# (system:serviceaccounts:<ns> - любая учетка пространства имен, туда может попасть каждый, кто создает поды)
ANONYMOUS_SUBJECTS = ("system:anonymous", "system:unauthenticated")
EVERYONE_GROUPS = ("system:authenticated", "system:serviceaccounts")

# Права роли только на чтение: те же у учетки, под которой ходит панель (RBAC_YAML),
# и у помощника в кластере (app/k8s_push.py). Secrets и ConfigMaps в них нет.
READ_RULES = """  - apiGroups: [""]
    resources: ["pods", "nodes", "namespaces", "services", "serviceaccounts"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "daemonsets", "statefulsets", "replicasets"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs", "cronjobs"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["networkpolicies", "ingresses"]
    verbs: ["get", "list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles", "clusterrolebindings", "roles", "rolebindings"]
    verbs: ["get", "list"]
  - apiGroups: ["gateway.networking.k8s.io"]
    resources: ["httproutes"]
    verbs: ["get", "list"]
"""
# маршруты приложений: "<вид>: forbidden" в снимке значит, что роль в кластере старше этих правил
# (httproutes добавлены позже) или урезана вручную - страница кластера предлагает обновить роль
NEWER_RULE_KINDS = ("ingresses", "http_routes")
API_ROLE = "kaskan-readonly"


def role_yaml(name: str, labels: str = "") -> str:
    """Только ClusterRole с текущими правами: обновить роль в кластере, ничего больше не трогая."""
    extra = f"\n  labels: {labels}" if labels else ""
    return f"""apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {name}{extra}
rules:
""" + READ_RULES


RBAC_YAML = """# Kaskan: доступ только на чтение. Secrets и ConfigMaps не читаются.
apiVersion: v1
kind: Namespace
metadata:
  name: kaskan
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: kaskan-reader
  namespace: kaskan
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: """ + API_ROLE + """
rules:
""" + READ_RULES + """---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kaskan-readonly
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kaskan-readonly
subjects:
  - kind: ServiceAccount
    name: kaskan-reader
    namespace: kaskan
---
apiVersion: v1
kind: Secret
metadata:
  name: kaskan-reader-token
  namespace: kaskan
  annotations:
    kubernetes.io/service-account.name: kaskan-reader
type: kubernetes.io/service-account-token
"""

TOKEN_COMMANDS = [
    "kubectl apply -f kaskan-rbac.yaml",
    "kubectl -n kaskan get secret kaskan-reader-token -o jsonpath='{.data.token}' | base64 -d",
    "kubectl -n kaskan get secret kaskan-reader-token -o jsonpath='{.data.ca\\.crt}' | base64 -d",
]


class AccessError(ValueError):
    pass


_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")


def token_subject(token: str) -> str:
    """sub из токена сервисной учетки (подпись не проверяется: это делает API-сервер)."""
    token = token.strip()
    if len(token) > 8192 or not _JWT.match(token):
        raise AccessError("bad_token")
    payload = token.split(".")[1]
    try:
        doc = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (binascii.Error, ValueError):
        raise AccessError("bad_token") from None
    sub = doc.get("sub") if isinstance(doc, dict) else None
    return str(sub)[:255] if sub else ""


def token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.strip().encode()).hexdigest()[:16]


def ca_summary(ca_pem: str) -> str:
    """Проверяет PEM сертификата CA, возвращает субъект и отпечаток."""
    if not ca_pem.strip():
        return ""
    if len(ca_pem) > 20000:
        raise AccessError("bad_ca")
    try:
        certs = x509.load_pem_x509_certificates(ca_pem.encode())
    except ValueError:
        raise AccessError("bad_ca") from None
    c = certs[0]
    fp = c.fingerprint(hashes.SHA256()).hex()[:16]
    return f"{c.subject.rfc4514_string()[:150]} ({fp})"


# ---------------------------------------------------------------- проверки
def _floating(image) -> bool:
    """Образ без закрепленной версии: :latest или без тега, и не по дайджесту."""
    if not image or "@sha256:" in str(image):
        return False
    s = str(image)
    return s.endswith(":latest") or ":" not in s.split("/")[-1]


def _f(rule_id: str, title: str, severity: str, location: str, *, evidence: str = "", remediation: str = "",
       references: list[str] | None = None) -> dict:
    return {"source": SOURCE, "rule_id": rule_id, "title": title, "severity": severity, "location": location[:300],
            "evidence": evidence[:2000], "remediation": remediation[:4000], "references": references or []}


def _system_subject(s: dict) -> bool:
    name = str(s.get("name") or "")
    return name.startswith("system:") or (s.get("kind") == "Group" and name == "system:masters")


def public_subject(s: dict) -> str:
    """Чем субъект привязки открыт для всех: anonymous (без входа), everyone (любая учетка) или ""."""
    name = str(s.get("name") or "")
    if name in ANONYMOUS_SUBJECTS:
        return "anonymous"
    if s.get("kind") == "Group" and (name in EVERYONE_GROUPS or name.startswith("system:serviceaccounts:")):
        return "everyone"
    return ""


def _hostpath(path: str) -> str:
    """hostPath: socket (сокет рантайма или любой *.sock), sensitive (системный путь или внутри него) или ""."""
    p = "/" + path.strip().strip("/")
    # весь /run (/var/run) - это и сокеты рантайма в нем
    if p.endswith(".sock") or p in ("/run", "/var/run") \
            or any(p == d or p.startswith(d + "/") for d in RUNTIME_SOCKET_DIRS):
        return "socket"
    if p == "/" or any(p == d or p.startswith(d + "/") for d in SENSITIVE_HOSTPATHS if d != "/"):
        return "sensitive"
    return ""


def _minor(git_version: str) -> str:
    m = re.match(r"^v?(\d+)\.(\d+)", git_version or "")
    return f"{m.group(1)}.{m.group(2)}" if m else ""


def findings(report: dict, eol_releases: list | None, today: date) -> list[dict]:  # noqa: C901
    out: list[dict] = []
    for pod in report.get("pods") or []:
        ns, name = pod.get("namespace", ""), pod.get("name", "")
        if ns in SYSTEM_NAMESPACES:
            continue  # поды платформы (CNI, DNS, хранилище) проверяем отдельно, не здесь
        loc = f"pod:{ns}/{name}"
        owner = pod.get("owner") or ""
        label = f"{ns}/{name}" + (f" ({owner})" if owner else "")
        for c in pod.get("containers") or []:
            if c.get("privileged"):
                out.append(_f("k8s.privileged", "Privileged container in a pod", "critical", f"{loc}/{c.get('name')}",
                              evidence=f"{label}: container {c.get('name')} ({c.get('image')}) privileged: true",
                              remediation="Remove securityContext.privileged; grant only the needed capabilities. "
                                          "Enforce the restricted Pod Security Standard on the namespace."))
            secret_env = [str(n) for n in c.get("secret_env") or []][:20]
            if secret_env:
                out.append(_f("k8s.plain_secret_env", "Secret in a plain environment variable", "medium",
                              f"{loc}/{c.get('name')}",
                              evidence=f"{label}: container {c.get('name')}: " + ", ".join(secret_env)
                              + " (value written in the pod spec)",
                              remediation="Move the value to a Secret and reference it with valueFrom.secretKeyRef "
                                          "or envFrom.secretRef, then rotate it: anyone who can read pods, "
                                          "including the built-in view role, has seen it."))
            caps = sorted(set(c.get("caps_add") or []) & DANGEROUS_CAPS)
            if caps:
                out.append(_f("k8s.dangerous_caps", "Container adds dangerous capabilities", "high",
                              f"{loc}/{c.get('name')}", evidence=f"{label}: {c.get('name')}: " + ", ".join(caps),
                              remediation="Drop the added capabilities (capabilities.drop: [ALL])."))
        host_paths = [v for v in pod.get("volumes") or [] if v.get("host_path")]
        if host_paths:
            rw = [v for v in host_paths if not v.get("read_only")]
            kinds = {_hostpath(str(v["host_path"])) for v in host_paths}
            # сокет рантайма - critical и с readOnly; системный путь (и путь внутри него) - high и с readOnly
            sev = "critical" if "socket" in kinds else "high" if rw or "sensitive" in kinds else "medium"
            out.append(_f("k8s.hostpath", "Pod mounts a hostPath volume", sev, loc,
                          evidence=f"{label}: " + "; ".join(f"{v['host_path']} ({'ro' if v.get('read_only') else 'rw'})"
                                                          for v in host_paths[:10]),
                          remediation="Use PersistentVolumes or emptyDir instead of hostPath: a hostPath "
                                      "mount gives the pod direct access to the node file system."))
        ns_flags = [f for f, k in (("hostNetwork", "host_network"), ("hostPID", "host_pid"), ("hostIPC", "host_ipc"))
                    if pod.get(k)]
        if ns_flags:
            out.append(_f("k8s.host_namespaces", "Pod shares host namespaces", "high", loc,
                          evidence=f"{label}: " + ", ".join(ns_flags),
                          remediation="Remove hostNetwork/hostPID/hostIPC unless the workload is a node agent."))
        latest = [c.get("image") for c in pod.get("containers") or [] if _floating(c.get("image"))]
        if latest:
            out.append(_f("k8s.image_latest", "Pod runs images without a fixed version", "low", loc,
                          evidence=f"{label}: " + ", ".join(latest[:5]),
                          remediation="Pin images to a version tag or digest."))

    # пространства имен с подами, но без NetworkPolicy
    with_pods = {p.get("namespace") for p in report.get("pods") or []} - SYSTEM_NAMESPACES
    with_netpol = {n.get("namespace") for n in report.get("network_policies") or []}
    for ns in sorted(with_pods - with_netpol):
        out.append(_f("k8s.no_network_policy", "Namespace has no NetworkPolicy", "medium", f"namespace:{ns}",
                      evidence=f"namespace {ns}: pods run without any NetworkPolicy, all traffic is allowed",
                      remediation="Add a default-deny NetworkPolicy and allow only the needed traffic."))

    # RBAC: роль, выданная всем (анонимным, любой учетке, любой служебной учетке), - и в ClusterRoleBinding,
    # и в RoleBinding пространства имен
    for kind, b in ([("crb", b) for b in report.get("cluster_role_bindings") or []]
                    + [("rb", b) for b in report.get("role_bindings") or []]):
        role = b.get("role")
        if role in DEFAULT_PUBLIC_ROLES:
            continue
        public = [(s, w) for s in b.get("subjects") or [] if (w := public_subject(s))]
        if not public:
            continue
        anon = any(w == "anonymous" for _, w in public)
        where = "Cluster role" if kind == "crb" else f"Role in namespace {b.get('namespace') or '?'}"
        whom = "anonymous users" if anon else "every authenticated user or service account"
        loc = f"crb:{b.get('name')}" if kind == "crb" else f"rb:{b.get('namespace')}/{b.get('name')}"
        out.append(_f("k8s.anonymous_access", f"{where} granted to {whom}", "critical", loc,
                      evidence=f"{b.get('name')}: {b.get('role_kind') or 'ClusterRole'} {role} -> "
                      + ", ".join(f"{s.get('kind')} {s.get('name')}" for s, _ in public),
                      remediation="Remove the binding for system:anonymous, system:unauthenticated, "
                                  "system:authenticated and system:serviceaccounts groups; bind the role to the "
                                  "exact accounts that need it."))
    for b in report.get("cluster_role_bindings") or []:
        subjects = [s for s in b.get("subjects") or [] if not _system_subject(s)]
        role = b.get("role")
        if role == "cluster-admin" and subjects:
            platform = all(s.get("namespace") in SYSTEM_NAMESPACES for s in subjects)
            out.append(_f("k8s.cluster_admin", "cluster-admin granted to an account", "low" if platform else "high",
                          f"crb:{b.get('name')}",
                          evidence=f"{b.get('name')}: cluster-admin -> " + ", ".join(
                              f"{s.get('kind')} {s.get('namespace') + '/' if s.get('namespace') else ''}{s.get('name')}"
                              for s in subjects) + (" (platform service account)" if platform else ""),
                          remediation="Grant the minimal role for the task instead of cluster-admin; "
                                      "cluster-admin can read all secrets and change everything."))
    wildcard = {r.get("name") for r in report.get("cluster_roles") or []
                if r.get("name") != "cluster-admin" and not str(r.get("name", "")).startswith("system:")
                and any("*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or [])
                        for rule in r.get("rules") or [])}
    bound = {}
    for b in (report.get("cluster_role_bindings") or []) + (report.get("role_bindings") or []):
        if b.get("role_kind", "ClusterRole") == "ClusterRole" and b.get("role") in wildcard:
            bound.setdefault(b.get("role"), []).append(b.get("name"))
    for role, names in sorted(bound.items()):
        out.append(_f("k8s.wildcard_role", "Role allows every verb on every resource", "medium", f"role:{role}",
                      evidence=f"ClusterRole {role} (verbs *, resources *) bound by: " + ", ".join(names[:10]),
                      remediation="List the exact resources and verbs the role needs."))

    # версия
    version = (report.get("version") or {}).get("git_version", "")
    minor = _minor(version)
    if eol_releases and minor:
        rel = next((r for r in eol_releases if str(r.get("name")) == minor), None)
        eol_from = (rel or {}).get("eolFrom")
        if eol_from:
            try:
                if date.fromisoformat(eol_from) <= today:
                    out.append(_f("k8s.version_eol", "Kubernetes version is end-of-life", "high", "cluster:version",
                                  evidence=f"{version}: end of support {eol_from}",
                                  remediation="Upgrade the cluster to a supported Kubernetes release.",
                                  references=["https://endoflife.date/kubernetes"]))
            except ValueError:
                pass
    return out
