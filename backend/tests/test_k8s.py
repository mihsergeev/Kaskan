"""Этап 6: Kubernetes - доступ, сбор через сканер, проверки подов и RBAC.

Токены, сертификаты и объекты кластера синтетические.
"""

import base64
import datetime as dt
import gzip
import json

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import k8s
from app.api import k8s as k8s_api
from tests.conftest import add_rule, elevate, make_asset, scanner_client

API = "https://192.0.2.20:6443"


def jwt(sub: str = "system:serviceaccount:kaskan:kaskan-reader") -> str:
    def b(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{b({'alg': 'RS256'})}.{b({'sub': sub, 'iss': 'kubernetes/serviceaccount'})}.c2lnbmF0dXJl"


def ca_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "k3s-server-ca")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def pod(ns, name, *, privileged=False, host_path=None, ro=False, host_network=False, image="nginx:1.27"):
    return {"namespace": ns, "name": name, "owner": "ReplicaSet/x", "host_network": host_network,
            "containers": [{"name": "app", "image": image, "privileged": privileged, "caps_add": []}],
            "volumes": [{"name": "h", "host_path": host_path, "read_only": ro}] if host_path else []}


CLUSTER = {
    "version": {"git_version": "v1.36.6+k3s1"},
    "nodes": [{"name": "node-1", "kubelet_version": "v1.36.6+k3s1"}],
    "namespaces": [{"name": "default"}, {"name": "kube-system"}, {"name": "apps"}],
    "pods": [
        pod("default", "debug", host_path="/etc", ro=False),
        pod("default", "agent", privileged=True, image="busybox"),
        pod("apps", "web", host_path="/var/log/app", ro=True),
        pod("kube-system", "svclb", privileged=True, host_network=True),  # платформа - не в счет
    ],
    "network_policies": [{"namespace": "apps", "name": "default-deny"}],
    "cluster_role_bindings": [
        {"name": "cluster-admin", "role": "cluster-admin", "role_kind": "ClusterRole",
         "subjects": [{"kind": "Group", "name": "system:masters"}]},
        {"name": "ci-deployer-admin", "role": "cluster-admin", "role_kind": "ClusterRole",
         "subjects": [{"kind": "ServiceAccount", "name": "ci-deployer", "namespace": "default"}]},
        {"name": "helm-kube-system-traefik", "role": "cluster-admin", "role_kind": "ClusterRole",
         "subjects": [{"kind": "ServiceAccount", "name": "helm-traefik", "namespace": "kube-system"}]},
        {"name": "system:public-info-viewer", "role": "system:public-info-viewer", "role_kind": "ClusterRole",
         "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]},
        {"name": "oops-anon", "role": "view", "role_kind": "ClusterRole",
         "subjects": [{"kind": "User", "name": "system:anonymous"}]},
        {"name": "everything", "role": "god-mode", "role_kind": "ClusterRole",
         "subjects": [{"kind": "User", "name": "dev@example.invalid"}]},
    ],
    "role_bindings": [],
    "cluster_roles": [
        {"name": "god-mode", "rules": [{"verbs": ["*"], "resources": ["*"], "api_groups": ["*"]}]},
        {"name": "cluster-admin", "rules": [{"verbs": ["*"], "resources": ["*"], "api_groups": ["*"]}]},
    ],
}


def test_checks():
    items = k8s.findings(CLUSTER, [{"name": "1.36", "eolFrom": "2099-01-01"}], dt.date(2026, 11, 23))
    got = {(f["rule_id"], f["location"], f["severity"]) for f in items}
    assert got == {
        ("k8s.hostpath", "pod:default/debug", "high"),
        ("k8s.privileged", "pod:default/agent/app", "critical"),
        ("k8s.image_latest", "pod:default/agent", "low"),
        ("k8s.hostpath", "pod:apps/web", "medium"),  # только чтение, не системный путь
        ("k8s.no_network_policy", "namespace:default", "medium"),
        ("k8s.cluster_admin", "crb:ci-deployer-admin", "high"),
        ("k8s.cluster_admin", "crb:helm-kube-system-traefik", "low"),  # учетка платформы
        ("k8s.anonymous_access", "crb:oops-anon", "critical"),
        ("k8s.wildcard_role", "role:god-mode", "medium"),
    }
    eol = k8s.findings({**CLUSTER, "pods": []}, [{"name": "1.36", "eolFrom": "2026-01-01"}], dt.date(2026, 11, 23))
    assert any(f["rule_id"] == "k8s.version_eol" for f in eol)


def test_rbac_is_read_only():
    text = k8s.RBAC_YAML
    assert "secrets" not in text.split("kind: Secret")[0]  # роль не читает секреты
    assert "configmaps" not in text
    verbs = {v.strip(' "') for line in text.splitlines() if line.strip().startswith("verbs:")
             for v in line.split("[", 1)[1].rstrip("]").split(",")}
    # watch не нужен: сканер только читает списки (GET ...?limit=)
    assert verbs == {"get", "list"} and "watch" not in text
    assert k8s.token_subject(jwt()) == "system:serviceaccount:kaskan:kaskan-reader"


SECRET = "s3cr3t-value-must-not-be-stored"
# под, который прислал бы сканер с ошибкой или взломанный: значения env прямо в отчете
LEAKY = {"namespace": "apps", "name": "api", "owner": "ReplicaSet/api-7d9", "env": {"DB_PASSWORD": SECRET},
         "annotations": {"note": SECRET},
         "containers": [{"name": "api", "image": "registry.example.invalid/api:1.4", "privileged": False,
                         "caps_add": [], "env": [{"name": "DB_PASSWORD", "value": SECRET}], "args": [SECRET],
                         "secret_env": ["DB_PASSWORD", "API_TOKEN", 'x"; rm -rf /', 42]}]}


def test_report_keeps_no_env_values():
    doc = k8s_api.normalize({**CLUSTER, "pods": [LEAKY]})
    assert SECRET not in json.dumps(doc)
    c = doc["pods"][0]["containers"][0]
    assert c["secret_env"] == ["API_TOKEN", "DB_PASSWORD"] and "env" not in c and "args" not in c
    assert set(doc["pods"][0]) <= {"namespace", "name", "owner", "service_account", "node", "phase", "host_network",
                                   "host_pid", "host_ipc", "run_as_non_root", "automount_token", "containers",
                                   "volumes"}


def test_plain_secret_env_finding():
    report = {"pods": [k8s_api.clean_pod(LEAKY),
                       {**pod("kube-system", "coredns"), "containers": [{"name": "c", "secret_env": ["TOKEN"]}]}]}
    found = [f for f in k8s.findings(report, None, dt.date(2026, 11, 23)) if f["rule_id"] == "k8s.plain_secret_env"]
    assert [(f["location"], f["severity"]) for f in found] == [("pod:apps/api/api", "medium")]
    # имя переменной, объект и namespace - есть; значения - нет
    assert "API_TOKEN, DB_PASSWORD" in found[0]["evidence"] and "ReplicaSet/api-7d9" in found[0]["evidence"]
    assert SECRET not in json.dumps(found)


async def test_cluster_flow(app, admin, factory):
    a = await make_asset(admin, kind="cluster", target=API)
    await elevate(admin)
    assert (await admin.put(f"/api/assets/{a['id']}/cluster-access",
                            json={"token": "not-a-jwt-token-at-all"})).json()["detail"] == "bad_token"
    assert (await admin.put(f"/api/assets/{a['id']}/cluster-access",
                            json={"token": jwt(), "ca_pem": "garbage"})).json()["detail"] == "bad_ca"
    r = await admin.put(f"/api/assets/{a['id']}/cluster-access", json={"token": jwt(), "ca_pem": ca_pem()})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["subject"] == "system:serviceaccount:kaskan:kaskan-reader" and "k3s-server-ca" in out["ca"]
    assert jwt() not in json.dumps(out) and jwt() not in (await admin.get(f"/api/assets/{a['id']}/cluster-access")).text
    # адрес вне области - сбор не ставится
    r = await admin.post(f"/api/assets/{a['id']}/cluster-collect")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "out_of_scope"
    await add_rule(admin, "cidr", "192.0.2.0/24")
    r = await admin.post(f"/api/assets/{a['id']}/cluster-collect")
    assert r.status_code == 200, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["kind"] == "k8s" and spec["targets"]["ips"] == ["192.0.2.20"]
        assert spec["k8s"]["token"] == jwt() and spec["asset"]["port"] == 6443
        doc = {**CLUSTER, "pods": [*CLUSTER["pods"], LEAKY]}
        r = await s.post(f"/internal/jobs/{spec['id']}/k8s", content=gzip.compress(json.dumps(doc).encode()),
                         headers={"x-kaskan-runner": "s1"})
        assert r.status_code == 200, r.text
        await s.post(f"/internal/jobs/{spec['id']}/finish",
                     json={"runner": "s1", "status": "succeeded", "result": {"ip": "192.0.2.20"}, "error": ""})
    job = (await admin.get(f"/api/jobs/{spec['id']}")).json()
    assert job["status"] == "succeeded" and job["result"]["counts"]["pods"] == 5
    assert "token" not in json.dumps(job)
    found = (await admin.get("/api/findings?source=k8s")).json()
    rules = {f["rule_id"] for f in found}
    assert {"k8s.hostpath", "k8s.privileged", "k8s.cluster_admin", "k8s.plain_secret_env"} <= rules
    assert SECRET not in json.dumps(found)
    state = (await admin.get(f"/api/assets/{a['id']}/cluster")).json()
    # значения env не попадают ни в снимок, ни в находки
    assert SECRET not in json.dumps(state)
    assert state["report"]["version"]["git_version"] == "v1.36.6+k3s1"
    access = (await admin.get(f"/api/assets/{a['id']}/cluster-access")).json()
    assert access["last_ok_at"] and not access["last_error"]

    # плановый сбор: только после интервала
    from app import jobs

    async with factory() as db:
        assert await jobs.schedule_k8s(db, dt.datetime.now(dt.UTC)) == 0
        assert await jobs.schedule_k8s(db, dt.datetime.now(dt.UTC) + dt.timedelta(hours=13)) == 1
        await db.rollback()

    # отключение доступа
    assert (await admin.delete(f"/api/assets/{a['id']}/cluster-access")).json()["configured"] is False
    r = await admin.post(f"/api/assets/{a['id']}/cluster-collect")
    assert r.status_code == 409 and r.json()["detail"] == "no_cluster_access"


async def test_generic_api_cannot_queue_k8s(app, admin):
    a = await make_asset(admin, kind="cluster", target=API)
    await add_rule(admin, "cidr", "192.0.2.0/24")
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "k8s", "profile": "standard"})
    assert r.status_code in (400, 422), r.text
