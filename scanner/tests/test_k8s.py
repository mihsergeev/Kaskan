"""Сбор из API Kubernetes: ужатие объектов, только GET, сторож адресов.

Сеть не используется: httpx получает подставной транспорт.
"""

import base64
import gzip
import json

import httpx
import pytest

from kaskan_scanner import k8s
from kaskan_scanner.guard import Guard, Refused
from kaskan_scanner.panel_errors import TargetError

TOKEN = ".".join(base64.urlsafe_b64encode(x).decode().rstrip("=")
                 for x in (b'{"alg":"RS256"}', b'{"sub":"x"}', b"signature"))  # синтетический

POD = {
    "metadata": {"namespace": "default", "name": "debug", "ownerReferences": [{"kind": "ReplicaSet", "name": "rs"}],
                 "annotations": {"secret-note": "must-not-leak"}},
    "spec": {
        "serviceAccountName": "default", "nodeName": "node-1", "hostPID": True,
        "containers": [{
            "name": "app", "image": "busybox", "env": [{"name": "PASSWORD", "value": "must-not-leak"}],
            "securityContext": {"privileged": True, "capabilities": {"add": ["CAP_SYS_ADMIN", "net_raw"]}},
            "volumeMounts": [{"name": "etc", "mountPath": "/host/etc"}, {"name": "logs", "mountPath": "/l",
                                                                          "readOnly": True}],
        }],
        "volumes": [{"name": "etc", "hostPath": {"path": "/etc"}}, {"name": "logs", "hostPath": {"path": "/var/log"}},
                    {"name": "tmp", "emptyDir": {}}],
    },
    "status": {"phase": "Running"},
}


def spec(ips=("192.0.2.20",), host="192.0.2.20"):
    return {"id": 7, "kind": "k8s", "targets": {"ips": list(ips)}, "asset": {"host": host, "port": 6443},
            "k8s": {"token": TOKEN, "ca_pem": ""}}


async def _noop(progress, message):
    return None


def test_compact_pod_drops_sensitive_fields():
    out = k8s.compact("pods", POD)
    assert "must-not-leak" not in json.dumps(out)
    assert out["owner"] == "ReplicaSet/rs" and out["host_pid"] is True
    c = out["containers"][0]
    assert c["privileged"] is True and c["caps_add"] == ["SYS_ADMIN", "NET_RAW"]
    assert out["volumes"] == [{"name": "etc", "host_path": "/etc", "read_only": False},
                              {"name": "logs", "host_path": "/var/log", "read_only": True}]


def test_compact_pod_keeps_only_secret_env_names():
    env = [
        {"name": "DB_PASSWORD", "value": "must-not-leak-1"},
        {"name": "STRIPE_API_KEY", "value": "must-not-leak-2"},
        {"name": "DATABASE_URL", "value": "postgres://app:must-not-leak-3@db.example.invalid/app"},
        {"name": "JWT_SECRET", "valueFrom": {"secretKeyRef": {"name": "jwt", "key": "secret"}}},  # правильно
        {"name": "POSTGRES_PASSWORD_FILE", "value": "/run/secrets/db"},  # путь к файлу, не секрет
        {"name": "AWS_ACCESS_KEY_ID", "value": "AKIAEXAMPLE"},
        {"name": "PUBLIC_KEY", "value": "ssh-ed25519 AAAA"},
        {"name": "AUTH_TOKEN", "value": "$(OTHER_VAR)"},
        {"name": "DISABLE_PASSWORD", "value": "true"},
        {"name": "PWD", "value": "/app"},
        {"name": "LOG_LEVEL", "value": "debug"},
    ]
    p = {**POD, "spec": {**POD["spec"], "containers": [{**POD["spec"]["containers"][0], "env": env}]}}
    out = k8s.compact("pods", p)
    assert out["containers"][0]["secret_env"] == ["DATABASE_URL", "DB_PASSWORD", "STRIPE_API_KEY"]
    assert "must-not-leak" not in json.dumps(out)


def test_compact_rbac():
    crb = k8s.compact("cluster_role_bindings", {
        "metadata": {"name": "ci"}, "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "ServiceAccount", "name": "ci-deployer", "namespace": "default"}]})
    assert crb["role"] == "cluster-admin" and crb["subjects"][0]["name"] == "ci-deployer"
    role = k8s.compact("cluster_roles", {"metadata": {"name": "r"},
                                         "rules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": [""]}]})
    assert role["rules"] == [{"verbs": ["*"], "resources": ["*"], "api_groups": [""]}]


def test_compact_routes_keeps_only_host_names():
    ing = k8s.compact("ingresses", {
        "metadata": {"namespace": "shop-prod", "name": "web", "annotations": {"secret": "must-not-leak"}},
        "spec": {"ingressClassName": "traefik",
                 "rules": [{"host": "App.example.invalid", "http": {"paths": [{"path": "/admin"}]}},
                           {"http": {}}, {"host": None}, "junk", {"host": "  app.example.invalid" + chr(10)}],
                 "tls": [{"hosts": ["app.example.invalid", "tls-only.example.invalid"], "secretName": "web-tls"},
                         {"hosts": "not-a-list"}, None]}})
    assert ing == {"namespace": "shop-prod", "name": "web",
                   "hosts": ["App.example.invalid", "app.example.invalid", "tls-only.example.invalid"]}
    assert "must-not-leak" not in json.dumps(ing) and "web-tls" not in json.dumps(ing)
    route = k8s.compact("http_routes", {
        "metadata": {"namespace": "shop-rehearsal", "name": "partners"},
        "spec": {"parentRefs": [{"name": "eg"}], "hostnames": ["b.sp-rehearsal.test", "a.sp-rehearsal.test",
                                                               "b.sp-rehearsal.test", "", 7],
                 "rules": [{"backendRefs": [{"name": "svc", "port": 80}]}]}})
    assert route == {"namespace": "shop-rehearsal", "name": "partners",
                     "hosts": ["7", "a.sp-rehearsal.test", "b.sp-rehearsal.test"]}
    many = k8s.compact("http_routes", {"metadata": {}, "spec": {"hostnames": [f"h{i:03}.example.invalid"
                                                                              for i in range(300)]}})
    assert len(many["hosts"]) == 50 and many["hosts"][0] == "h000.example.invalid"
    assert k8s.compact("http_routes", {"metadata": {}, "spec": None}) == {"namespace": "", "name": "", "hosts": []}


def fake_api(monkeypatch, *, forbidden=(), missing=()):
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.path == "/version":
            return httpx.Response(200, json={"gitVersion": "v1.36.6+k3s1", "platform": "linux/amd64"})
        kind = next(k for k, p in k8s.LISTS.items() if p == req.url.path)
        if kind in forbidden:
            return httpx.Response(403, json={"kind": "Status"})
        if kind in missing:
            return httpx.Response(404, json={"kind": "Status", "code": 404})
        if kind == "pods":
            # две страницы, чтобы проверить continue
            if req.url.params.get("continue") == "next":
                return httpx.Response(200, json={"items": [POD], "metadata": {}})
            return httpx.Response(200, json={"items": [POD], "metadata": {"continue": "next"}})
        return httpx.Response(200, json={"items": [], "metadata": {}})

    real = httpx.AsyncClient

    def client(**kw):
        return real(transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(k8s.httpx, "AsyncClient", client)
    return seen


async def test_run_collects_with_get_only(monkeypatch):
    seen = fake_api(monkeypatch, forbidden={"cluster_roles"})
    out = await k8s.run(spec(), Guard(["192.0.2.20"]), _noop)
    assert {r.method for r in seen} == {"GET"}
    assert all(r.headers["authorization"] == f"Bearer {TOKEN}" for r in seen)
    assert all(r.url.host == "192.0.2.20" and r.url.port == 6443 for r in seen)
    doc = json.loads(gzip.decompress(out["k8s_gz"]))
    assert doc["version"]["git_version"] == "v1.36.6+k3s1"
    assert len(doc["pods"]) == 2 and out["counts"]["pods"] == 2
    assert doc["errors"] == ["cluster_roles: forbidden"]
    assert TOKEN not in json.dumps(doc)


async def test_run_treats_missing_route_kinds_as_empty(monkeypatch):
    """Gateway API не установлен (404 на httproutes) - пустой список без ошибки."""
    fake_api(monkeypatch, missing={"http_routes", "ingresses"})
    out = await k8s.run(spec(), Guard(["192.0.2.20"]), _noop)
    doc = json.loads(gzip.decompress(out["k8s_gz"]))
    assert doc["http_routes"] == [] and doc["ingresses"] == [] and doc["errors"] == []
    assert out["counts"]["http_routes"] == 0


async def test_run_fails_when_required_kind_is_missing(monkeypatch):
    """404 на обязательном виде - сбой сбора, а не неполный снимок."""
    fake_api(monkeypatch, missing={"pods"})
    with pytest.raises(TargetError):
        await k8s.run(spec(), Guard(["192.0.2.20"]), _noop)


async def test_run_sends_name_for_dns_target(monkeypatch):
    seen = fake_api(monkeypatch)
    await k8s.run(spec(host="k8s.example.invalid"), Guard(["192.0.2.20"]), _noop)
    assert seen[0].headers["host"] == "k8s.example.invalid:6443"
    assert seen[0].extensions.get("sni_hostname") == "k8s.example.invalid"


async def test_run_refuses_foreign_address(monkeypatch):
    fake_api(monkeypatch)
    with pytest.raises(Refused):
        await k8s.run(spec(ips=("198.51.100.9",)), Guard(["192.0.2.20"]), _noop)


def test_compact_hardening_fields():
    pod = {"metadata": {"namespace": "apps", "name": "web"},
           "spec": {"automountServiceAccountToken": False,
                    "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "app", "image": "web:1",
                                    "resources": {"limits": {"cpu": "1", "memory": "256Mi", "nvidia.com/gpu": 1}}}]}}
    out = k8s.compact("pods", pod)
    assert out["automount_token"] is False
    assert out["containers"][0]["limits"] == ["cpu", "memory"] and out["containers"][0]["seccomp"] == "RuntimeDefault"
    assert k8s.compact("pods", {"metadata": {}, "spec": {}})["automount_token"] is None
    ns = k8s.compact("namespaces", {"metadata": {"name": "apps", "labels": {
        "pod-security.kubernetes.io/enforce": "restricted", "team": "secret-team-name",
        "pod-security.kubernetes.io/enforce-version": "latest"}}})
    assert ns == {"name": "apps", "psa": {"enforce": "restricted"}}
    sa = k8s.compact("service_accounts", {"metadata": {"namespace": "apps", "name": "default"},
                                          "automountServiceAccountToken": False})
    assert sa == {"namespace": "apps", "name": "default", "automount": False}


async def test_run_matches_shared_parity_fixture(monkeypatch):
    """Общий набор данных со сборщиком в кластере (collector/testdata/k8s-parity.json, копия здесь):
    снимок сканера и помощника в кластере из одних ответов API должен совпадать."""
    from pathlib import Path

    fx = json.loads((Path(__file__).parent / "k8s_parity.json").read_text(encoding="utf-8"))

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/version":
            return httpx.Response(200, json=fx["version"])
        kind = next(k for k, p in k8s.LISTS.items() if p == req.url.path)
        if kind in fx["forbidden"]:
            return httpx.Response(403, json={"kind": "Status"})
        cont = req.url.params.get("continue") or ""
        return httpx.Response(200, json=fx["pages"][kind][int(cont[1:]) if cont else 0])

    real = httpx.AsyncClient
    monkeypatch.setattr(k8s.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    out = await k8s.run(spec(), Guard(["192.0.2.20"]), _noop)
    assert json.loads(gzip.decompress(out["k8s_gz"])) == fx["expected"]
