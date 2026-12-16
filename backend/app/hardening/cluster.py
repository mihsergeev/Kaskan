"""Проверки защищенности кластера Kubernetes по снимку из API.

Поды платформы (kube-system и т.п.) в проверки подов не входят: их
настраивает дистрибутив, а не владелец кластера.
"""

from collections.abc import Callable
from datetime import date

from app.k8s import DANGEROUS_CAPS, DEFAULT_PUBLIC_ROLES, SYSTEM_NAMESPACES, _floating, _minor, _system_subject

PASS, FAIL, NA, UNKNOWN = "pass", "fail", "na", "unknown"

EVALUATORS: dict[str, Callable] = {}


def check(cid: str):
    def deco(fn):
        EVALUATORS[cid] = fn
        return fn
    return deco


def _join(items, n: int = 6) -> str:
    items = list(items)
    more = f" (+{len(items) - n})" if len(items) > n else ""
    return ", ".join(str(i) for i in items[:n]) + more


def _app_pods(doc: dict) -> list[dict]:
    return [p for p in doc.get("pods") or [] if p.get("namespace") not in SYSTEM_NAMESPACES]


def pod_check(fn, *, field: str | None = None):
    """fn(pod) -> True, если под проходит. field - поле, которого нет в снимках старого сканера."""
    def wrapper(doc, ctx):
        pods = _app_pods(doc)
        if not pods:
            return NA, "no application pods"
        if field and not any(field in c for p in pods for c in p.get("containers") or []) \
                and not any(field in p for p in pods):
            return UNKNOWN, "needs a newer scanner snapshot"
        bad = [f"{p.get('namespace')}/{p.get('name')}" for p in pods if not fn(p)]
        return (FAIL, _join(bad)) if bad else (PASS, f"{len(pods)} pods ok")
    return wrapper


def _containers(p: dict) -> list[dict]:
    return p.get("containers") or []


@check("k8s.version")
def _(doc, ctx):
    version = (doc.get("version") or {}).get("git_version", "")
    minor = _minor(version)
    rel = next((r for r in ctx["eol"] or [] if str(r.get("name")) == minor), None) if minor else None
    eol_from = (rel or {}).get("eolFrom")
    if not eol_from:
        return UNKNOWN, f"{version or 'version unknown'}: support period unknown"
    try:
        day = date.fromisoformat(eol_from)
    except ValueError:
        return UNKNOWN, f"{version}: bad support date"
    if day <= ctx["today"]:
        return FAIL, f"{version}: end of support {eol_from}"
    return PASS, f"{version}: supported until {eol_from}"


def _run_as_non_root(p: dict) -> bool:
    if p.get("run_as_non_root") is True:
        return all(c.get("run_as_non_root") is not False for c in _containers(p))
    return all(c.get("run_as_non_root") is True or (c.get("run_as_user") or 0) > 0 for c in _containers(p))


EVALUATORS.update({
    "k8s.privileged": pod_check(lambda p: not any(c.get("privileged") for c in _containers(p))),
    "k8s.capabilities": pod_check(lambda p: not any(set(c.get("caps_add") or []) & DANGEROUS_CAPS
                                                    for c in _containers(p))),
    "k8s.hostpath": pod_check(lambda p: not any(v.get("host_path") for v in p.get("volumes") or [])),
    "k8s.host_namespaces": pod_check(lambda p: not (p.get("host_network") or p.get("host_pid") or p.get("host_ipc"))),
    "k8s.non_root": pod_check(_run_as_non_root),
    "k8s.privilege_escalation": pod_check(lambda p: all(c.get("allow_privilege_escalation") is False
                                                        for c in _containers(p))),
    "k8s.readonly_root": pod_check(lambda p: all(c.get("read_only_root") for c in _containers(p))),
    "k8s.limits": pod_check(lambda p: all({"cpu", "memory"} <= set(c.get("limits") or []) for c in _containers(p)),
                            field="limits"),
    "k8s.seccomp": pod_check(lambda p: all(c.get("seccomp") in ("RuntimeDefault", "Localhost")
                                           for c in _containers(p)), field="seccomp"),
    "k8s.image_pinned": pod_check(lambda p: not any(_floating(c.get("image")) for c in _containers(p))),
})


@check("k8s.network_policy")
def _(doc, ctx):
    with_pods = {p.get("namespace") for p in _app_pods(doc)}
    if not with_pods:
        return NA, "no application pods"
    covered = {n.get("namespace") for n in doc.get("network_policies") or []}
    bad = sorted(with_pods - covered)
    return (FAIL, _join(bad)) if bad else (PASS, f"{len(with_pods)} namespaces covered")


@check("k8s.pod_security")
def _(doc, ctx):
    with_pods = {p.get("namespace") for p in _app_pods(doc)}
    if not with_pods:
        return NA, "no application pods"
    ns = {n.get("name"): n for n in doc.get("namespaces") or []}
    if not any("psa" in n for n in ns.values()):
        return UNKNOWN, "needs a newer scanner snapshot"
    strict = ("baseline", "restricted")
    bad = sorted(n for n in with_pods if (ns.get(n, {}).get("psa") or {}).get("enforce") not in strict)
    return (FAIL, _join(bad)) if bad else (PASS, f"{len(with_pods)} namespaces enforce baseline or restricted")


@check("k8s.sa_token")
def _(doc, ctx):
    pods = _app_pods(doc)
    if not pods:
        return NA, "no application pods"
    if not any("automount_token" in p for p in pods):
        return UNKNOWN, "needs a newer scanner snapshot"
    sa_auto = {(s.get("namespace"), s.get("name")): s.get("automount", True) for s in doc.get("service_accounts") or []}
    bad = []
    for p in pods:
        sa = p.get("service_account") or "default"
        if sa != "default":
            continue
        pod_flag = p.get("automount_token")
        mounted = pod_flag if isinstance(pod_flag, bool) else sa_auto.get((p.get("namespace"), "default"), True)
        if mounted:
            bad.append(f"{p.get('namespace')}/{p.get('name')}")
    return (FAIL, _join(bad)) if bad else (PASS, "no pod mounts the default service account token")


@check("k8s.default_namespace")
def _(doc, ctx):
    pods = _app_pods(doc)
    if not pods:
        return NA, "no application pods"
    bad = [p.get("name") for p in pods if p.get("namespace") == "default"]
    return (FAIL, _join(bad)) if bad else (PASS, "no pods in default")


@check("k8s.anonymous")
def _(doc, ctx):
    bad = []
    for b in (doc.get("cluster_role_bindings") or []) + (doc.get("role_bindings") or []):
        anon = [s for s in b.get("subjects") or [] if s.get("name") in ("system:anonymous", "system:unauthenticated")]
        if anon and b.get("role") not in DEFAULT_PUBLIC_ROLES:
            bad.append(f"{b.get('name')} ({b.get('role')})")
    return (FAIL, _join(bad)) if bad else (PASS, "only default public discovery roles")


@check("k8s.cluster_admin")
def _(doc, ctx):
    bad = []
    for b in (doc.get("cluster_role_bindings") or []) + (doc.get("role_bindings") or []):
        if b.get("role") != "cluster-admin":
            continue
        for s in b.get("subjects") or []:
            if _system_subject(s) or s.get("namespace") in SYSTEM_NAMESPACES:
                continue
            bad.append(f"{b.get('name')}: {s.get('kind')} {s.get('name')}")
    return (FAIL, _join(bad)) if bad else (PASS, "only system:masters and platform accounts")


@check("k8s.wildcard_roles")
def _(doc, ctx):
    bad = [r.get("name") for r in doc.get("cluster_roles") or []
           if r.get("name") != "cluster-admin" and not str(r.get("name", "")).startswith("system:")
           and any("*" in (rule.get("verbs") or []) and "*" in (rule.get("resources") or [])
                   for rule in r.get("rules") or [])]
    return (FAIL, _join(bad)) if bad else (PASS, "none")


def evaluate(doc: dict, eol_releases: list | None, today: date) -> list[dict]:
    ctx = {"eol": eol_releases, "today": today}
    out = []
    for cid, fn in EVALUATORS.items():
        try:
            status, evidence = fn(doc, ctx)
        except Exception as exc:  # noqa: BLE001
            status, evidence = UNKNOWN, f"error: {type(exc).__name__}"
        out.append({"id": cid, "status": status, "evidence": str(evidence)[:300]})
    return out
