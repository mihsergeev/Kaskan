"""Помощник в кластере (push): манифест, регистрация, опрос, отчет, адреса, права.

Кластер присылает снимок сам: панели не нужен доступ в кластер. Снимок проходит те же
normalize/store и проверки, что снимок от сканера. Данные синтетические, адреса
документационные.
"""

import base64
import gzip
import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select, update

from app import k8s, k8s_push
from app.api import k8s as k8s_api
from app.collector import dist as dist_mod
from app.collector import status
from app.config import get_settings
from app.models import Alert, HostConnection
from app.sessions import utcnow
from tests.conftest import add_rule, elevate, make_asset, make_client, scanner_client
from tests.test_collector import gz, make_report, signed_dist  # noqa: F401 - фикстура
from tests.test_k8s import ca_pem, jwt

PANEL = "https://kaskan.example.invalid"
API = "https://192.0.2.20:6443"
UID = "22222222-2222-4222-8222-222222222222"
PARITY = json.loads((Path(__file__).parent / "k8s_parity.json").read_text(encoding="utf-8"))
KEY = base64.b64encode(bytes(range(32))).decode()  # синтетический открытый ключ
TOKEN = "kse_" + "A" * 43


def _docs(text: str) -> dict[str, dict]:
    return {d["kind"]: d for d in yaml.safe_load_all(text) if d}


# ---------------------------------------------------------------- манифест
def test_manifest_is_read_only_and_locked_down():
    text = k8s_push.manifest(PANEL, TOKEN, release_keys=[KEY], floor_version="0.11.0",
                             floor_released="2026-11-20T10:00:00Z", expires="2026-11-26 12:00 UTC")
    docs = _docs(text)
    assert set(docs) == {"Namespace", "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Secret", "ConfigMap",
                         "Deployment"}
    # роль та же, что у учетки панели: только get/list, без Secrets и ConfigMaps
    pull_role = next(d for d in yaml.safe_load_all(k8s.RBAC_YAML) if d and d["kind"] == "ClusterRole")
    role = docs["ClusterRole"]
    assert role["rules"] == pull_role["rules"]
    for rule in role["rules"]:
        assert set(rule["verbs"]) <= {"get", "list"}
        assert not {"secrets", "configmaps", "*"} & set(rule["resources"])
    assert docs["ClusterRoleBinding"]["roleRef"]["name"] == role["metadata"]["name"] != "kaskan-readonly"
    assert docs["ClusterRoleBinding"]["subjects"] == [{"kind": "ServiceAccount", "name": "kaskan-agent",
                                                       "namespace": "kaskan"}]
    assert docs["ServiceAccount"]["automountServiceAccountToken"] is False
    assert docs["Secret"]["stringData"] == {"panel": PANEL, "token": TOKEN}

    dep = docs["Deployment"]
    assert dep["spec"]["replicas"] == 1 and dep["spec"]["strategy"]["type"] == "Recreate"
    pod = dep["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == "kaskan-agent" and pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True and pod["securityContext"]["runAsUser"] != 0
    assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        assert not pod.get(key)
    assert not any("hostPath" in v for v in pod["volumes"])
    containers = pod["initContainers"] + pod["containers"]
    assert [c["name"] for c in containers] == ["fetch", "agent"]
    for c in containers:
        sc = c["securityContext"]
        assert sc["allowPrivilegeEscalation"] is False and sc["privileged"] is False
        assert sc["readOnlyRootFilesystem"] is True and sc["runAsNonRoot"] is True
        assert sc["capabilities"] == {"drop": ["ALL"]} and sc["seccompProfile"] == {"type": "RuntimeDefault"}
        assert set(c["resources"]["limits"]) == {"cpu", "memory"}
        assert c["image"] == k8s_push.BOOT_IMAGE and "@sha256:" in c["image"]
    init, agent = containers
    assert agent["command"] == ["/opt/kaskan/kaskan-agent", "cluster"]
    # токен учетки службы - только основному контейнеру; бинарник ему - только на чтение
    sa_path = "/var/run/secrets/kubernetes.io/serviceaccount"
    assert sa_path not in {m["mountPath"] for m in init["volumeMounts"]}
    assert {m["mountPath"]: m.get("readOnly", False) for m in agent["volumeMounts"]} == {
        "/opt/kaskan": True, "/etc/kaskan": True, sa_path: True}
    token_vol = next(v for v in pod["volumes"] if v["name"] == "api-token")
    assert token_vol["projected"]["sources"][0]["serviceAccountToken"]["expirationSeconds"] == 3600

    script = docs["ConfigMap"]["data"]["boot.sh"]
    assert f'TRUSTED_KEYS="{KEY}"' in script and 'PANEL_KEYS=""' in script
    assert 'FLOOR_VERSION="0.11.0"' in script and 'FLOOR_RELEASED="2026-11-20T10:00:00Z"' in script
    assert "@@" not in script and "openssl pkeyutl -verify" in script and "sha256sum" in script
    # ключ панели не берется из ответа панели: скрипт не скачивает signing.pub
    assert "signing.pub" not in script
    assert dist_mod.fingerprint(base64.b64decode(KEY)) in text


def test_manifest_adds_panel_key_only_when_not_a_release_key():
    other = base64.b64encode(bytes(range(1, 33))).decode()
    text = k8s_push.manifest(PANEL, TOKEN, release_keys=[KEY], panel_keys=[KEY, other], floor_version="0.11.0",
                             floor_released="")
    script = _docs(text)["ConfigMap"]["data"]["boot.sh"]
    assert f'PANEL_KEYS="{other}"' in script and "ключ этой панели" in text


@pytest.mark.parametrize("url,token", [
    ("https://kaskan.example.invalid\n  evil: 1", TOKEN),
    ('https://kaskan.example.invalid/"', TOKEN),
    ("http://kaskan.example.invalid", TOKEN),
    (PANEL, 'kse_"; rm -rf /'),
    (PANEL, "ksa_" + "A" * 43),
])
def test_manifest_refuses_unsafe_values(url, token):
    with pytest.raises(k8s_push.PushError):
        k8s_push.manifest(url, token, release_keys=[KEY], floor_version="0.11.0", floor_released="")


def test_manifest_needs_keys_and_version():
    with pytest.raises(k8s_push.PushError):
        k8s_push.manifest(PANEL, TOKEN, release_keys=[], floor_version="0.11.0", floor_released="")
    with pytest.raises(k8s_push.PushError):
        k8s_push.manifest(PANEL, TOKEN, release_keys=[KEY], floor_version="0.11.0; id", floor_released="")


# ---------------------------------------------------------------- регистрация, опрос, отчет
async def _create(admin, asset_id, **extra):
    await elevate(admin)
    r = await admin.post(f"/api/assets/{asset_id}/connections",
                         json={"mode": "cluster", "panel_url": PANEL, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def _enroll(app, token, uid=UID, ip=None):
    headers = {"authorization": f"Bearer {token}"}
    if ip:
        headers["x-forwarded-for"] = ip
    async with make_client(app) as c:
        return await c.post("/api/collector/enroll", headers=headers,
                            json={"mode": "cluster", "hostname": "kaskan-agent-7d9f", "cluster_uid": uid,
                                  "version": "0.5.0"})


def _kv(text: str) -> dict:
    return dict(line.split("=", 1) for line in text.strip().splitlines())


async def _conn(admin, asset_id) -> dict:
    return (await admin.get(f"/api/assets/{asset_id}/connections")).json()[0]


async def test_cluster_push_flow(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin, kind="cluster", target=API)
    host = await make_asset(admin)
    await elevate(admin)
    # помощник - только у кластера, агент сервера - только у сервера
    r = await admin.post(f"/api/assets/{host['id']}/connections", json={"mode": "cluster", "panel_url": PANEL})
    assert r.status_code == 400 and r.json()["detail"] == "not_a_cluster"
    r = await admin.post(f"/api/assets/{a['id']}/connections", json={"mode": "agent", "panel_url": PANEL})
    assert r.status_code == 400 and r.json()["detail"] == "not_a_host"

    created = await _create(admin, a["id"], interval_minutes=360)
    token = created["token"]
    assert created["command"].startswith("kubectl apply -f - <<'KASKAN'\n") and created["command"].endswith("KASKAN")
    docs = _docs(created["manifest"])
    assert docs["Secret"]["stringData"] == {"panel": PANEL, "token": token}
    assert 'FLOOR_VERSION="0.5.0"' in docs["ConfigMap"]["data"]["boot.sh"]
    assert created["connection"]["mode"] == "cluster" and created["connection"]["state"] == "pending"
    assert created["connection"]["source_ips"] == ""
    assert created["connection"]["uninstall_command"].startswith("kubectl -n kaskan delete")

    # без UID кластера регистрации нет
    r = await _enroll(app, token, uid="")
    assert r.status_code == 400 and r.json()["detail"] == "no_cluster_uid"
    r = await _enroll(app, token)
    assert r.status_code == 200, r.text
    agent_token = _kv(r.text)["agent_token"]
    assert agent_token.startswith("ksa_")
    hdr = {"authorization": f"Bearer {agent_token}"}

    body = gzip.compress(json.dumps(PARITY["expected"]).encode())
    async with make_client(app) as c:
        poll = (await c.post("/api/collector/agent/poll", json={"version": "0.5.0", "hostname": "kaskan-agent-7d9f"},
                             headers=hdr)).json()
        assert poll["collect"] is True
        # отчет сервера по токену кластера не принимается за снимок кластера
        r = await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)
        assert r.status_code == 400 and r.json()["detail"]["reason"] == "not_a_cluster_report"
        r = await c.post("/api/collector/report", content=body, headers=hdr)
        assert r.status_code == 200, r.text
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is False

    conn = await _conn(admin, a["id"])
    assert conn["status"] == "active" and conn["state"] == "online" and conn["last_report_at"]
    assert conn["hostname"] == "kaskan-agent-7d9f" and conn["agent_version"] == "0.5.0" and not conn["last_error"]
    assert conn["restart_command"] == "kubectl -n kaskan rollout restart deployment/kaskan-agent"
    state = (await admin.get(f"/api/assets/{a['id']}/cluster")).json()
    assert state["report"] == k8s_api.normalize(PARITY["expected"])
    assert "must-not-leak" not in json.dumps(state)
    found = (await admin.get(f"/api/findings?source=k8s&asset_id={a['id']}")).json()
    assert {"k8s.privileged", "k8s.plain_secret_env", "k8s.cluster_admin"} <= {f["rule_id"] for f in found}
    hard = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    assert hard["checks"], hard
    listed = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    assert "cluster" in listed["facts"]["collector"]
    assert listed["facts"]["collector_state"]["mode"] == "cluster"

    # сбор по кнопке
    r = await admin.post(f"/api/connections/{conn['id']}/collect")
    assert r.status_code == 200 and r.json()["collect_requested_at"]

    # под перезапущен: тот же токен установки и тот же кластер - новый токен агента, старый гаснет
    r = await _enroll(app, token)
    assert r.status_code == 200, r.text
    new_token = _kv(r.text)["agent_token"]
    assert new_token != agent_token
    async with make_client(app) as c:
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).status_code == 401
        r = await c.post("/api/collector/agent/poll", json={"error": "collect: list pods: HTTP 500\n"},
                         headers={"authorization": f"Bearer {new_token}"})
        assert r.status_code == 200 and r.json()["collect"] is True
    conn = await _conn(admin, a["id"])
    # ошибка видна в подключении; кнопка «Собрать сейчас» уже снова попросила собрать
    assert conn["last_error"] == "collect: list pods: HTTP 500 " and conn["state"] == "collecting"
    # другой кластер тем же токеном не зарегистрируется
    r = await _enroll(app, token, uid="33333333-3333-4333-8333-333333333333")
    assert r.status_code == 400 and r.json()["detail"] == "other_cluster"

    # отключение: токены отозваны
    r = await admin.delete(f"/api/connections/{conn['id']}")
    assert r.status_code == 200 and r.json()["status"] == "revoked"
    assert (await _enroll(app, token)).status_code == 401


async def test_snapshot_from_helper_equals_snapshot_from_scanner(app, admin, signed_dist):  # noqa: F811
    """Одни и те же ответы API: снимок от помощника и от сканера сохраняются одинаково."""
    pushed = await make_asset(admin, kind="cluster", target=API, name="pushed")
    pulled = await make_asset(admin, kind="cluster", target="https://192.0.2.21:6443", name="pulled")
    body = gzip.compress(json.dumps(PARITY["expected"]).encode())

    created = await _create(admin, pushed["id"])
    agent_token = _kv((await _enroll(app, created["token"])).text)["agent_token"]
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=body, headers={"authorization": f"Bearer {agent_token}"})
        assert r.status_code == 200, r.text

    r = await admin.put(f"/api/assets/{pulled['id']}/cluster-access", json={"token": jwt(), "ca_pem": ca_pem()})
    assert r.status_code == 200, r.text
    await add_rule(admin, "cidr", "192.0.2.0/24")
    assert (await admin.post(f"/api/assets/{pulled['id']}/cluster-collect")).status_code == 200
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        r = await s.post(f"/internal/jobs/{spec['id']}/k8s", content=body, headers={"x-kaskan-runner": "s1"})
        assert r.status_code == 200, r.text

    a = (await admin.get(f"/api/assets/{pushed['id']}/cluster")).json()["report"]
    b = (await admin.get(f"/api/assets/{pulled['id']}/cluster")).json()["report"]
    assert a == b

    async def rules(asset_id):
        found = (await admin.get(f"/api/findings?source=k8s&asset_id={asset_id}")).json()
        return sorted((f["rule_id"], f["location"], f["severity"]) for f in found)

    assert await rules(pushed["id"]) == await rules(pulled["id"]) != []


@pytest.fixture
def auto(monkeypatch):
    monkeypatch.setattr(get_settings(), "collector_ips", "auto")
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)


async def test_cluster_egress_address_is_pinned_at_enroll(app, admin, auto, signed_dist):  # noqa: F811
    a = await make_asset(admin, kind="cluster", target=API)
    created = await _create(admin, a["id"])
    r = await _enroll(app, created["token"], ip="198.51.100.30")
    assert r.status_code == 200, r.text
    agent_token = _kv(r.text)["agent_token"]
    conn = await _conn(admin, a["id"])
    assert conn["source_ips"] == "198.51.100.30"
    async with make_client(app) as c:
        hdr = {"authorization": f"Bearer {agent_token}", "x-forwarded-for": "198.51.100.31"}
        r = await c.post("/api/collector/agent/poll", json={}, headers=hdr)
        assert r.status_code == 403 and r.json()["detail"] == {"code": "ip_denied", "reason": "198.51.100.31"}
    # токен установки с чужого адреса тоже не принимается
    assert (await _enroll(app, created["token"], ip="198.51.100.31")).status_code == 403
    assert (await _conn(admin, a["id"]))["last_error"] == "ip_denied:198.51.100.31"
    # админ разрешает адрес - помощник снова на связи
    r = await admin.put(f"/api/connections/{conn['id']}/sources", json={"source_ips": "198.51.100.30, 198.51.100.31"})
    assert r.status_code == 200, r.text
    assert (await _enroll(app, created["token"], ip="198.51.100.31")).status_code == 200


async def test_install_token_expires_before_first_enroll(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin, kind="cluster", target=API)
    created = await _create(admin, a["id"])
    async with factory() as db:
        await db.execute(update(HostConnection).where(HostConnection.id == created["connection"]["id"])
                         .values(enroll_expires_at=utcnow() - timedelta(minutes=1)))
        await db.commit()
    assert (await _enroll(app, created["token"])).status_code == 401


async def test_cluster_needs_signed_builds(app, admin, monkeypatch):
    a = await make_asset(admin, kind="cluster", target=API)
    monkeypatch.setattr(get_settings(), "collector_dist", "/nonexistent")
    await elevate(admin)
    r = await admin.post(f"/api/assets/{a['id']}/connections", json={"mode": "cluster", "panel_url": PANEL})
    assert r.status_code == 503 and r.json()["detail"]["code"] == "collector_unavailable"


async def test_cluster_helper_silent_alert(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin, kind="cluster", target=API, name="k3s-prod")
    created = await _create(admin, a["id"])
    assert (await _enroll(app, created["token"])).status_code == 200
    now = utcnow()
    async with factory() as db:
        assert await status.watch(db, now + timedelta(hours=2), started_at=now - timedelta(days=1)) == 1
        await db.commit()
        alert = (await db.scalars(select(Alert).where(Alert.kind == "agent_silent"))).one()
    assert "помощник в кластере не выходит на связь" in alert.text_ru
    assert "kubectl -n kaskan logs deploy/kaskan-agent" in alert.text_ru


async def test_server_report_marks_kubernetes_node(app, admin):
    from tests.test_collector import _agent

    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    rep = make_report()
    rep["host"]["kubernetes"] = "k0s"
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=gz(rep), headers={"authorization": f"Bearer {token}"})
        assert r.status_code == 200, r.text
    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert state["report"]["host"]["kubernetes"] == "k0s"
    from app.models import HostSnapshot

    async with app.state.session_factory() as db:
        snap = (await db.scalars(select(HostSnapshot).where(HostSnapshot.asset_id == a["id"]))).one()
        assert snap.summary["kubernetes"] == "k0s"
