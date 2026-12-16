"""Сбор из API Kubernetes.

Только GET-запросы со списками под учеткой с ролью kaskan-readonly. Адрес -
из задачи (сторож проверяет каждое соединение), сертификат API проверяется по
CA из настройки кластера, имя - по SNI. Отчет ужимается до полей, которые
нужны проверкам: ни секретов, ни значений переменных окружения, ни аннотаций.
Из env берутся только имена переменных, где секрет записан прямо в
спецификацию (env[].value), - для находки «секрет в открытом виде в env».
"""

import gzip
import ipaddress
import json
import re
import ssl

import httpx

from kaskan_scanner.guard import Guard
from kaskan_scanner.panel_errors import TargetError
from kaskan_scanner.text import clean

PAGE = 500
MAX_ITEMS = 20000
# API кластера - недоверенный ответ: страница не больше MAX_PAGE_BYTES (500 подов с полными спеками - единицы МБ),
# страниц на вид не больше MAX_PAGES (сервер, который отдает continue без конца, не держит задачу до срока)
MAX_PAGE_BYTES = 32 * 1024 * 1024
MAX_PAGES = MAX_ITEMS // PAGE + 10


class TooLarge(ValueError):
    pass


async def get_json(client: httpx.AsyncClient, url: str, *, limit: int | None = None, **kw) -> tuple[int, object]:
    """(статус, JSON) с пределом размера тела (по умолчанию MAX_PAGE_BYTES); тело читается потоком и обрывается
    на пределе."""
    limit = limit or MAX_PAGE_BYTES
    async with client.stream("GET", url, **kw) as r:
        if r.status_code >= 400:
            return r.status_code, None
        buf = bytearray()
        async for chunk in r.aiter_bytes():
            buf += chunk
            if len(buf) > limit:
                raise TooLarge(f"{url.split('?', 1)[0]}: response is larger than {limit // (1024 * 1024)} MB")
    try:
        return r.status_code, json.loads(bytes(buf))
    except RecursionError:
        raise ValueError("JSON nesting is too deep") from None

LISTS = {
    "nodes": "/api/v1/nodes",
    "namespaces": "/api/v1/namespaces",
    "pods": "/api/v1/pods",
    "network_policies": "/apis/networking.k8s.io/v1/networkpolicies",
    "cluster_role_bindings": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    "role_bindings": "/apis/rbac.authorization.k8s.io/v1/rolebindings",
    "cluster_roles": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "service_accounts": "/api/v1/serviceaccounts",
    # маршруты приложений: только имена хостов, по ним панель предлагает объекты-сайты
    "ingresses": "/apis/networking.k8s.io/v1/ingresses",
    "http_routes": "/apis/gateway.networking.k8s.io/v1/httproutes",
}
# виды, которых в кластере может не быть (Gateway API ставится отдельно): 404 - пустой список, не ошибка
OPTIONAL = {"ingresses", "http_routes"}
ROUTE_MAX_HOSTS = 50


def _s(v, n: int = 255) -> str:
    return clean(str(v), n) if v is not None else ""


# имя переменной, в которой обычно лежит секрет
_SECRET_NAME = re.compile(r"PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|CREDENTIAL|PRIVATE_?KEY|API_?KEY|ACCESS_?KEY"
                          r"|AUTH_?KEY|(^|_)(PASS|PWD|KEY)$", re.I)
# имя указывает на файл, адрес, имя объекта или настройку, а не на сам секрет
_NOT_SECRET = re.compile(r"PUBLIC|_(FILE|PATH|DIR|URL|URI|NAME|ID|ENDPOINT|HEADER|TTL|EXPIRY|EXPIRES|LENGTH|TYPE"
                         r"|REF|ENABLED|ENABLE|MODE|POLICY)$|^(OLD)?PWD$", re.I)
# пароль в адресе: scheme://user:password@host
_URL_PASSWORD = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I)
_FLAGS = {"", "true", "false", "yes", "no", "on", "off", "0", "1"}


def plain_secret_env(c: dict) -> list[str]:
    """Имена переменных, где секрет записан прямо в спецификацию (env[].value).

    Значение не покидает эту функцию: в отчет идут только имена. Ссылки
    valueFrom (secretKeyRef) и envFrom - правильный способ, их не трогаем."""
    names: set[str] = set()
    for e in c.get("env") or []:
        if not isinstance(e, dict):
            continue
        name, value = e.get("name"), e.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        v = value.strip()
        if v.lower() in _FLAGS or (v.startswith("$(") and v.endswith(")")):
            continue
        if (_SECRET_NAME.search(name) and not _NOT_SECRET.search(name)) or _URL_PASSWORD.search(v):
            names.add(_s(name, 128))
    return sorted(names)[:20]


def compact_pod(p: dict) -> dict:
    meta, spec = p.get("metadata") or {}, p.get("spec") or {}
    psc = spec.get("securityContext") or {}
    owners = meta.get("ownerReferences") or []
    containers = []
    mounts_ro: dict[str, list[bool]] = {}
    for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
        sc = c.get("securityContext") or {}
        caps = (sc.get("capabilities") or {}).get("add") or []
        containers.append({
            "name": _s(c.get("name"), 128), "image": _s(c.get("image")), "privileged": bool(sc.get("privileged")),
            "caps_add": [_s(x, 32).upper().removeprefix("CAP_") for x in caps][:20],
            "run_as_user": sc.get("runAsUser") if isinstance(sc.get("runAsUser"), int) else None,
            "run_as_non_root": sc.get("runAsNonRoot") if isinstance(sc.get("runAsNonRoot"), bool) else None,
            "allow_privilege_escalation": sc.get("allowPrivilegeEscalation"),
            "read_only_root": bool(sc.get("readOnlyRootFilesystem")),
            "limits": sorted(k for k in ((c.get("resources") or {}).get("limits") or {}) if k in ("cpu", "memory")),
            "seccomp": _s((sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type"), 32),
            "secret_env": plain_secret_env(c),
        })
        for vm in c.get("volumeMounts") or []:
            mounts_ro.setdefault(vm.get("name"), []).append(bool(vm.get("readOnly")))
    volumes = []
    for v in spec.get("volumes") or []:
        hp = v.get("hostPath")
        if hp:
            ro = mounts_ro.get(v.get("name")) or [False]
            volumes.append({"name": _s(v.get("name"), 128), "host_path": _s(hp.get("path"), 300),
                            "read_only": all(ro)})
    return {
        "namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name")),
        "owner": f"{_s(owners[0].get('kind'), 32)}/{_s(owners[0].get('name'))}" if owners else "",
        "service_account": _s(spec.get("serviceAccountName"), 128), "node": _s(spec.get("nodeName")),
        "phase": _s((p.get("status") or {}).get("phase"), 32),
        "host_network": bool(spec.get("hostNetwork")), "host_pid": bool(spec.get("hostPID")),
        "host_ipc": bool(spec.get("hostIPC")),
        "run_as_non_root": psc.get("runAsNonRoot") if isinstance(psc.get("runAsNonRoot"), bool) else None,
        "automount_token": spec.get("automountServiceAccountToken")
        if isinstance(spec.get("automountServiceAccountToken"), bool) else None,
        "containers": containers[:50], "volumes": volumes[:50],
    }


def _list(v) -> list:
    return v if isinstance(v, list) else []


def route_hosts(names: list) -> list[str]:
    """Имена хостов маршрута: очищенные, без пустых и повторов, по порядку строк, не больше 50."""
    return sorted({h for h in (_s(n) for n in names) if h})[:ROUTE_MAX_HOSTS]


def compact(kind: str, item: dict) -> dict:
    meta = item.get("metadata") or {}
    if kind == "pods":
        return compact_pod(item)
    if kind == "service_accounts":
        return {"namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name")),
                "automount": item.get("automountServiceAccountToken") is not False}
    if kind == "nodes":
        info = (item.get("status") or {}).get("nodeInfo") or {}
        labels = meta.get("labels") or {}
        return {"name": _s(meta.get("name")), "kubelet_version": _s(info.get("kubeletVersion"), 64),
                "os_image": _s(info.get("osImage"), 128), "kernel": _s(info.get("kernelVersion"), 64),
                "runtime": _s(info.get("containerRuntimeVersion"), 64),
                "roles": sorted(k.split("/", 1)[1] for k in labels if k.startswith("node-role.kubernetes.io/"))[:10]}
    if kind == "namespaces":
        # только метки Pod Security Admission, остальные не нужны
        psa = {k.rsplit("/", 1)[1]: _s(v, 32) for k, v in (meta.get("labels") or {}).items()
               if k.startswith("pod-security.kubernetes.io/") and k.rsplit("/", 1)[1] in ("enforce", "warn", "audit")}
        return {"name": _s(meta.get("name"), 128), "psa": psa}
    if kind == "network_policies":
        return {"namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name"))}
    if kind in ("cluster_role_bindings", "role_bindings"):
        ref = item.get("roleRef") or {}
        return {"namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name")),
                "role": _s(ref.get("name")), "role_kind": _s(ref.get("kind"), 32),
                "subjects": [{"kind": _s(x.get("kind"), 32), "name": _s(x.get("name")),
                              "namespace": _s(x.get("namespace"), 128)} for x in (item.get("subjects") or [])[:50]]}
    if kind == "cluster_roles":
        return {"name": _s(meta.get("name")),
                "rules": [{"verbs": [_s(v, 32) for v in (r.get("verbs") or [])[:20]],
                           "resources": [_s(v, 64) for v in (r.get("resources") or [])[:50]],
                           "api_groups": [_s(v, 64) for v in (r.get("apiGroups") or [])[:20]]}
                          for r in (item.get("rules") or [])[:50]]}
    if kind == "ingresses":
        # только имена хостов из правил и TLS: ни сервисов, ни путей, ни секретов сертификатов
        spec = item.get("spec") or {}
        names = [r.get("host") for r in _list(spec.get("rules"))[:200] if isinstance(r, dict)]
        for t in _list(spec.get("tls"))[:50]:
            if isinstance(t, dict):
                names += _list(t.get("hosts"))[:ROUTE_MAX_HOSTS]
        return {"namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name")),
                "hosts": route_hosts(names)}
    if kind == "http_routes":
        spec = item.get("spec") or {}
        return {"namespace": _s(meta.get("namespace"), 128), "name": _s(meta.get("name")),
                "hosts": route_hosts(_list(spec.get("hostnames"))[:200])}
    return {}


def _ssl_context(ca_pem: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cadata=ca_pem) if ca_pem.strip() else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


async def run(spec: dict, guard: Guard, report) -> dict:
    k = spec["k8s"]
    asset = spec["asset"]
    host = asset.get("host") or ""
    port = int(asset.get("port") or 443)
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        sni = host
    errors: list[str] = []
    last_exc = ""
    for ip in spec["targets"]["ips"]:
        addr = guard.check(ip)
        hostpart = f"[{addr}]" if addr.version == 6 else str(addr)
        base = f"https://{hostpart}:{port}"
        headers = {"Authorization": f"Bearer {k['token']}", "Accept": "application/json"}
        if sni:
            headers["Host"] = f"{sni}:{port}"
        ext = {"sni_hostname": sni} if sni else {}
        try:
            async with httpx.AsyncClient(verify=_ssl_context(k.get("ca_pem") or ""), timeout=30,
                                         follow_redirects=False, headers=headers) as client:
                await report(5, f"API {hostpart}:{port}")
                code, ver = await get_json(client, base + "/version", limit=1024 * 1024, extensions=ext)
                if code >= 400 or not isinstance(ver, dict):
                    raise ValueError(f"/version answered {code}")
                out: dict = {"version": {"git_version": _s(ver.get("gitVersion"), 64),
                                         "platform": _s(ver.get("platform"), 64)}, "errors": errors}
                for n, (kind, path) in enumerate(LISTS.items()):
                    await report(10 + n * 85 // len(LISTS), f"list {kind}")
                    items: list[dict] = []
                    cont = ""
                    for page in range(MAX_PAGES):
                        if len(items) >= MAX_ITEMS:
                            break
                        params = {"limit": PAGE, **({"continue": cont} if cont else {})}
                        code, doc = await get_json(client, base + path, params=params, extensions=ext)
                        if code == 403:
                            errors.append(f"{kind}: forbidden")
                            break
                        if code == 404 and kind in OPTIONAL and not cont:
                            break  # вида нет в кластере: пустой список
                        if code >= 400 or not isinstance(doc, dict):
                            raise ValueError(f"{path} answered {code}")
                        got = doc.get("items") or []
                        items += [compact(kind, i) for i in (got if isinstance(got, list) else [])
                                  if isinstance(i, dict)]
                        meta = doc.get("metadata")
                        cont = str((meta.get("continue") if isinstance(meta, dict) else "") or "")[:4096]
                        if not cont:
                            break
                        if page == MAX_PAGES - 1:
                            errors.append(f"{kind}: more than {MAX_PAGES} pages, the rest is skipped")
                    out[kind] = items[:MAX_ITEMS]
                body = gzip.compress(json.dumps(out, separators=(",", ":")).encode())
                return {"k8s_gz": body, "ip": str(addr), "counts": {kk: len(out.get(kk) or []) for kk in LISTS}}
        except (httpx.HTTPError, ssl.SSLError, ValueError, TypeError, AttributeError) as exc:
            # ответ API не того вида (кривые поля в объектах) - итог проверки, не сбой сканера
            last_exc = clean(f"{type(exc).__name__}: {exc}", 300)
    # API кластера недоступен или ответил не то: итог проверки, не сбой сканера
    raise TargetError(last_exc or "no address")
