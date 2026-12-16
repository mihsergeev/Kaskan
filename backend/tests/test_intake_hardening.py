"""Прием недоверенных данных (ревью 15.12.2026, пакет 1): распаковка с пределом, кривые типы - 400 вместо 500,
порядок снимков по id, частота отчетов, лимитер, связь сайт - сервер только по подтвержденным адресам."""

import gzip
import json
import re
import tracemalloc
from datetime import timedelta

import pytest
from sqlalchemy import event, select, update

from app import k8s, ratelimit, site_links
from app.api import ci as ci_api
from app.api import k8s as k8s_api
from app.collector import report as report_mod
from app.collector import service
from app.config import get_settings
from app.hardening import cluster as cluster_checks
from app.models import Alert, CiCheck, HostConnection, HostSnapshot, Job
from app.sessions import utcnow
from tests import test_cluster_push as cluster_push
from tests import test_site_links
from tests.conftest import make_asset, make_client
from tests.test_collector import _agent, _connection, gz, make_report, signed_dist  # noqa: F401 - фикстура

API = "https://192.0.2.20:6443"


@pytest.fixture
def no_rate(monkeypatch):
    """Отчеты подряд без команды собирать: лимит частоты проверяет отдельный тест."""
    monkeypatch.setattr(service, "MIN_REPORT_MINUTES", 0)


def _hdr(token: str) -> dict:
    return {"authorization": f"Bearer {token}"}


async def _poll(c, token: str) -> dict:
    r = await c.post("/api/collector/agent/poll", json={"version": "0.5.0"}, headers=_hdr(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _report(c, token: str, doc, *, poll: bool = True):
    """Отчет агента так, как его шлет настоящий агент: сначала опрос с командой собрать."""
    if poll:
        await _poll(c, token)
    return await c.post("/api/collector/report", content=doc if isinstance(doc, bytes) else gz(doc),
                        headers=_hdr(token))


# ---------------------------------------------------------------- распаковка
def test_decompress_stops_at_limit(monkeypatch):
    monkeypatch.setattr(report_mod, "MAX_RAW", 1024 * 1024)
    bomb = gzip.compress(b"0" * (8 * 1024 * 1024))
    with pytest.raises(report_mod.ReportError, match="too_large_raw"):
        report_mod.decompress(bomb)
    assert report_mod.decompress(gzip.compress(b"x" * 1000)) == b"x" * 1000
    with pytest.raises(report_mod.ReportError, match="bad_gzip"):
        report_mod.decompress(gzip.compress(b"x" * 1000)[:-8] + b"\0" * 3)
    with pytest.raises(report_mod.ReportError, match="bad_json"):
        report_mod.load_json('{"a": NaN}')
    with pytest.raises(report_mod.ReportError, match="bad_json"):
        report_mod.load_json("[" * 100000 + "]" * 100000)
    # предел задает код, а не стек машины; скобки внутри строк не считаются
    ok = "[" * report_mod.JSON_MAX_DEPTH + "]" * report_mod.JSON_MAX_DEPTH
    assert report_mod.load_json(ok) is not None
    with pytest.raises(report_mod.ReportError, match="bad_json"):
        report_mod.load_json("[" + ok + "]")
    assert report_mod.load_json(b'{"a": "' + b"{" * 1000 + b'"}') == {"a": "{" * 1000}


def test_cluster_snapshot_gzip_bomb(monkeypatch):
    # раньше gzip.decompress без предела: 64 МБ gzip нулей - гигабайты в памяти до проверки размера
    monkeypatch.setattr(k8s_api, "MAX_RAW", 1024 * 1024)
    bomb = gzip.compress(b" " * (16 * 1024 * 1024))
    tracemalloc.start()
    try:
        with pytest.raises(k8s_api.ReportError, match="too_large_raw"):
            k8s_api.prepare(bomb)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 4 * 1024 * 1024  # распаковка остановилась у предела, а не после 16 МБ
    with pytest.raises(k8s_api.ReportError, match="bad_gzip"):
        k8s_api.prepare(b"{}")
    good = gzip.compress(json.dumps(cluster_push.PARITY["expected"]).encode())
    assert k8s_api.prepare(good)["version"]["git_version"]


# ---------------------------------------------------------------- снимок кластера: типы
def test_cluster_normalize_rejects_or_fixes_bad_types():
    for bad, code in (({"version": "1.31"}, "bad_version"), ({"errors": 5}, "bad_errors"),
                      ({"pods": {"a": 1}}, "bad_pods")):
        with pytest.raises(k8s_api.ReportError, match=code):
            k8s_api.normalize(bad)
    doc = k8s_api.normalize({
        "version": {"git_version": "v1.31.2\u0000", "platform": 7},
        "pods": [{"namespace": {"x": 1}, "name": "web\ud800", "host_network": "yes",
                  "containers": [{"name": "c", "image": ["x"], "caps_add": [{"a": 1}, "SYS_ADMIN", 3],
                                  "run_as_user": "0", "limits": 5, "privileged": 1}],
                  "volumes": [{"host_path": {"p": "/"}}, "junk"]}],
        "cluster_role_bindings": [{"name": "b", "role": "cluster-admin", "subjects": [1, "a", {"name": {}},
                                                                                     {"kind": "User", "name": "eve"}]}],
        "cluster_roles": [{"name": "r", "rules": [{"verbs": "*", "resources": ["*"]}, 3]}],
        "namespaces": [{"name": ["x"], "psa": "restricted"}],
        "network_policies": [{"namespace": {}}],
        "service_accounts": [{"namespace": "a", "name": "default", "automount": "no"}],
        "errors": ["e\u0000", {"x": 1}, 7],
    })
    assert doc["version"] == {"git_version": "v1.31.2", "platform": ""}
    pod = doc["pods"][0]
    assert "namespace" not in pod and pod["name"] == "web\ufffd" and "host_network" not in pod
    c = pod["containers"][0]
    assert c["caps_add"] == ["SYS_ADMIN"] and "image" not in c and "run_as_user" not in c and "limits" not in c
    assert "privileged" not in c and pod["volumes"] == [{}]
    assert doc["cluster_role_bindings"][0]["subjects"] == [{}, {"kind": "User", "name": "eve"}]
    assert doc["cluster_roles"][0]["rules"] == [{"resources": ["*"]}]
    assert doc["namespaces"] == [{}] and doc["service_accounts"] == [{"namespace": "a", "name": "default"}]
    assert doc["errors"] == ["e", "7"]
    # проверки и находки идут по такому снимку без исключений
    k8s.findings(doc, None, utcnow().date())
    cluster_checks.evaluate(doc, None, utcnow().date())
    json.dumps(doc, allow_nan=False)


async def test_cluster_helper_bad_snapshot_is_400(app, admin, signed_dist):  # noqa: F811
    a = await make_asset(admin, kind="cluster", target=API)
    created = await cluster_push._create(admin, a["id"])
    agent_token = cluster_push._kv((await cluster_push._enroll(app, created["token"])).text)["agent_token"]
    async with make_client(app) as c:
        await _poll(c, agent_token)
        r = await c.post("/api/collector/report", content=gzip.compress(b'{"version": "1.31", "pods": []}'),
                         headers=_hdr(agent_token))
        assert r.status_code == 400 and r.json()["detail"] == {"code": "bad_report", "reason": "bad_version"}
        doc = {**cluster_push.PARITY["expected"], "errors": ["\u0000\ud800"]}
        doc["pods"] = [{**doc["pods"][0], "name": "x\u0000"}] + doc["pods"][1:]
        r = await c.post("/api/collector/report", content=gzip.compress(json.dumps(doc).encode()),
                         headers=_hdr(agent_token))
        assert r.status_code == 200, r.text
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["last_error"] == ""
    state = (await admin.get(f"/api/assets/{a['id']}/cluster")).json()
    assert state["report"]["errors"] == ["\ufffd"] and state["report"]["pods"][0]["name"] == "x"


# ---------------------------------------------------------------- отчет сервера: кривые поля
async def test_host_report_bad_fields_are_400_or_cleaned(app, admin, no_rate):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        # SBOM с компонентами не того типа и образ с SBOM без списка компонентов: отчет принят
        rep = make_report()
        rep["sbom"]["components"][0]["properties"] = {"syft:package:type": "python"}
        rep["sbom"]["components"].append(7)
        rep["host"]["hostname"] = "web\u0000-1\u202e\x07"
        rep["packages"][0]["name"] = "openssh-server\u0000"
        rep["packages"][1]["version"] = "2.31\ud800"
        rep["docker"] = {"present": True, "images": [{"image_id": "sha256:" + "a" * 64, "image": "x:1",
                                                      "sbom": {"bomFormat": "CycloneDX", "components": 5}}]}
        r = await _report(c, token, rep)
        assert r.status_code == 200, r.text
        pkgs = {p["name"]: p for p in (await admin.get(f"/api/assets/{a['id']}/packages")).json()["items"]}
        assert "openssh-server" in pkgs and pkgs["libc6"]["version"] == "2.31\ufffd"
        rep = make_report()
        rep["sbom"]["components"] = 5
        r = await _report(c, token, rep, poll=True)
        assert r.status_code == 200, r.text
        # JSON не того вида и глубокая вложенность - bad_report с причиной в подключении, не 500
        r = await _report(c, token, gzip.compress(b"[" * 50000 + b"]" * 50000))
        assert r.status_code == 400 and r.json()["detail"]["reason"] == "bad_json"
        r = await _report(c, token, gzip.compress(b'{"schema": 1, "collected_at": "x", "n": NaN}'))
        assert r.status_code == 400 and r.json()["detail"]["reason"] == "bad_json"
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["last_error"] == "bad_json" and conn["hostname"] == "web-1"
    host = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert host["snapshot"]["hostname"] == "web-1"


async def test_enroll_bad_body_is_400(app, admin):
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "ssh")
    hdr = _hdr(created["token"])
    async with make_client(app) as c:
        r = await c.post("/api/collector/enroll", headers=hdr, content=b"[" * 30000 + b"]" * 30000)
        assert r.status_code == 400 and r.json()["detail"] == "bad_request"
        r = await c.post("/api/collector/enroll", headers=hdr,
                         json={"mode": "ssh", "hostname": "web-1", "host_keys": {"a": "ssh-ed25519 AAAA"}})
        assert r.status_code == 400 and r.json()["detail"] == "no_host_keys"


# ---------------------------------------------------------------- порядок снимков
async def test_old_collected_at_does_not_prune_new_snapshot(app, admin, no_rate):
    """Отчет со старым collected_at раньше удалялся сразу после записи, а каскадом - пакеты объекта."""
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        for _ in range(report_mod.KEEP_SNAPSHOTS):
            assert (await _report(c, token, make_report())).status_code == 200
        old = make_report(collected_at="2001-01-01T00:00:00+00:00")
        old["packages"].append({"name": "newpkg", "version": "1.0", "type": "deb"})
        r = await _report(c, token, old)
        assert r.status_code == 200, r.text
    snap_id = r.json()["snapshot_id"]
    snaps = (await admin.get(f"/api/assets/{a['id']}/snapshots")).json()
    assert len(snaps) == report_mod.KEEP_SNAPSHOTS and snaps[0]["id"] == snap_id
    assert snaps[0]["collected_at"].startswith("2001-01-01")  # для показа - как прислал агент
    host = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert host["snapshot"]["id"] == snap_id
    names = {p["name"] for p in (await admin.get(f"/api/assets/{a['id']}/packages")).json()["items"]}
    assert "newpkg" in names


async def test_snapshot_reads_skip_heavy_columns(app, admin, factory):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        assert (await _report(c, token, make_report())).status_code == 200
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        listed = await admin.get(f"/api/assets/{a['id']}/snapshots")
        host = await admin.get(f"/api/assets/{a['id']}/host")
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert listed.json()[0]["has_sbom"] is True and host.json()["snapshot"]["has_sbom"] is True
    reads = [s for s in statements if "FROM host_snapshots" in s]
    assert len(reads) == 2
    sbom_column = re.compile(r"host_snapshots\.sbom\b(?! IS)")
    assert "host_snapshots.report" not in reads[0] and not sbom_column.search(reads[0])
    assert not sbom_column.search(reads[1]) and "host_snapshots.report" in reads[1]


# ---------------------------------------------------------------- частота, лимитер, «Собрать сейчас»
async def test_unrequested_report_rate(app, admin, factory):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        assert (await _report(c, token, make_report())).status_code == 200
        # без команды собирать второй отчет сразу - отказ, тело даже не читается
        r = await _report(c, token, make_report(), poll=False)
        assert r.status_code == 429 and r.json()["detail"] == "too_frequent"
        # «Собрать сейчас»: опрос выдает команду - отчет принимается
        conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
        assert (await admin.post(f"/api/connections/{conn['id']}/collect")).status_code == 200
        assert (await _report(c, token, make_report())).status_code == 200
        async with factory() as db:
            last = utcnow() - timedelta(minutes=service.MIN_REPORT_MINUTES + 1)
            await db.execute(update(HostConnection).where(HostConnection.id == conn["id"])
                             .values(last_report_at=last, collect_started_at=last - timedelta(minutes=1)))
            await db.commit()
        assert (await _report(c, token, make_report(), poll=False)).status_code == 200


async def test_collect_now_during_collection_survives_report(app, admin, factory):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    async with make_client(app) as c:
        assert (await _poll(c, token))["collect"] is True  # первый сбор после установки
        # человек нажал «Собрать сейчас», пока агент собирает: отчет это нажатие не гасит
        async with factory() as db:
            await db.execute(update(HostConnection).where(HostConnection.id == conn["id"]).values(
                collect_started_at=utcnow() - timedelta(minutes=5)))
            await db.commit()
        assert (await admin.post(f"/api/connections/{conn['id']}/collect")).status_code == 200
        r = await c.post("/api/collector/report", content=gz(make_report()), headers=_hdr(token))
        assert r.status_code == 200
        after = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
        assert after["collect_requested_at"] is not None
        assert (await _poll(c, token))["collect"] is True
        # нажатие до начала сбора отчет гасит
        r = await c.post("/api/collector/report", content=gz(make_report()), headers=_hdr(token))
        assert r.status_code == 200
        assert (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]["collect_requested_at"] is None


async def test_ip_lock_does_not_block_valid_token(app, admin):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        for _ in range(12):
            await c.post("/api/collector/agent/poll", json={}, headers=_hdr("ksa_bad"))
        assert (await c.post("/api/collector/agent/poll", json={}, headers=_hdr("ksa_bad"))).status_code == 429
        assert ratelimit.is_locked("collector:127.0.0.1")
        # агент с верным токеном за тем же адресом работает
        assert (await _report(c, token, make_report())).status_code == 200


# ---------------------------------------------------------------- токен установки кластера
async def test_cluster_enroll_token_not_reusable_from_new_address(app, admin, factory, monkeypatch,
                                                                  signed_dist):  # noqa: F811
    monkeypatch.setattr(get_settings(), "trusted_proxy_hops", 1)
    a = await make_asset(admin, kind="cluster", target=API)
    created = await cluster_push._create(admin, a["id"])
    r = await cluster_push._enroll(app, created["token"], ip="203.0.113.7")
    assert r.status_code == 200, r.text
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["source_ips"] == "203.0.113.7"
    # тот же токен и UID с другого адреса, пока прежний под на связи, - отказ
    r = await cluster_push._enroll(app, created["token"], ip="198.51.100.9")
    assert r.status_code == 400 and r.json()["detail"] == "cluster_busy"
    assert (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]["last_error"] == \
        "cluster_busy:198.51.100.9"
    # с адреса подключения - как раньше (перезапуск пода)
    assert (await cluster_push._enroll(app, created["token"], ip="203.0.113.7")).status_code == 200
    # прежний под замолчал (перезапуск на узле с другим адресом выхода): регистрация проходит
    async with factory() as db:
        await db.execute(update(HostConnection).where(HostConnection.id == conn["id"])
                         .values(last_seen_at=utcnow() - timedelta(hours=1)))
        await db.commit()
    assert (await cluster_push._enroll(app, created["token"], ip="198.51.100.9")).status_code == 200


# ---------------------------------------------------------------- события
async def test_many_new_listeners_give_one_alert(app, admin, factory, no_rate):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        assert (await _report(c, token, make_report())).status_code == 200
        many = make_report(listening=[{"proto": "tcp", "address": "0.0.0.0", "port": 1000 + i,  # noqa: S104
                                       "process": "x"} for i in range(1500)])
        assert (await _report(c, token, many)).status_code == 200
    async with factory() as db:
        rows = (await db.scalars(select(Alert).where(Alert.kind == "listener_new", Alert.asset_id == a["id"]))).all()
    assert len(rows) == 1
    assert rows[0].details["count"] == 1500 and len(rows[0].details["ports"]) == 50
    assert "1500" in rows[0].text_en


# ---------------------------------------------------------------- связь сайт - сервер
async def test_site_link_ignores_self_reported_addresses(app, admin, factory, monkeypatch):
    """Агент пишет в listening публичный IP чужого сайта: сервером этого сайта он не становится. Адрес, с которого
    приходит агент (сайт за NAT, сервер выходит с адреса сайта), связь по-прежнему дает."""
    # документационные адреса - публичные, как в test_site_links
    monkeypatch.setattr(site_links, "_public", test_site_links._doc_public)
    liar = await make_asset(admin, "host", "liar.example.invalid", "liar")
    nat = await make_asset(admin, "host", "10.0.0.20", "nat-host")
    victim = await make_asset(admin, "site", "victim.example.invalid", "victim")
    natsite = await make_asset(admin, "site", "natsite.example.invalid", "natsite")
    now = utcnow()
    rep = make_report(listening=[{"proto": "tcp", "address": "198.51.100.77", "port": 443, "process": "nginx"}])
    async with factory() as db:
        db.add_all([
            HostSnapshot(asset_id=liar["id"], mode="agent", collected_at=now, report=rep),
            HostConnection(asset_id=liar["id"], mode="agent", status="active", remote_ip="203.0.113.80"),
            HostSnapshot(asset_id=nat["id"], mode="agent", collected_at=now, report=make_report()),
            HostConnection(asset_id=nat["id"], mode="agent", status="active", remote_ip="203.0.113.90"),
            Job(asset_id=victim["id"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["198.51.100.77"]}}),
            Job(asset_id=natsite["id"], kind="external", profile="passive", status="succeeded", finished_at=now,
                result={"hosts": [], "dns": {"A": ["203.0.113.90"]}}),
        ])
        await db.commit()
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == liar["id"]))
        assert snap.summary["addresses"] == ["198.51.100.77"]  # для показа адрес остается
    rows = {r["name"]: r for r in (await admin.get("/api/assets")).json()}
    assert rows["victim"]["facts"]["runs_on"] == []
    assert [x["name"] for x in rows["natsite"]["facts"]["runs_on"]] == ["nat-host"]


# ---------------------------------------------------------------- SBOM из CI
def test_ci_sbom_parse_limits(monkeypatch):
    monkeypatch.setattr(ci_api, "MAX_RAW", 1024 * 1024)
    with pytest.raises(ValueError, match="too_large_raw"):
        ci_api.parse_sbom(gzip.compress(b" " * (4 * 1024 * 1024)))
    with pytest.raises(ValueError, match="bad_sbom"):
        ci_api.parse_sbom(json.dumps({"bomFormat": "CycloneDX", "components": 5}).encode())
    with pytest.raises(ValueError, match="bad_sbom"):
        ci_api.parse_sbom(json.dumps({"spdxVersion": "SPDX-2.3", "packages": {"a": 1}}).encode())
    doc = {"bomFormat": "CycloneDX", "components": [{"name": "a"}]}
    sbom_gz, fmt, n = ci_api.parse_sbom(b"\xef\xbb\xbf" + json.dumps(doc).encode())
    assert (fmt, n) == ("cyclonedx", 1) and json.loads(gzip.decompress(sbom_gz)) == doc
    assert ci_api.parse_sbom(json.dumps(doc).encode("utf-16"))[2] == 1


async def test_ci_queue_limit_per_user_and_no_sbom_reads(app, admin, factory):
    async with factory() as db:
        await db.execute(CiCheck.__table__.delete())  # ci_checks между тестами не очищается
        await db.commit()
    sbom = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "a", "version": "1"}]}).encode()
    for i in range(ci_api.MAX_QUEUED_USER):
        # разные проекты больше не обходят лимит
        r = await admin.post(f"/api/ci/sbom?project=p{i}", content=sbom)
        assert r.status_code == 202, r.text
    r = await admin.post("/api/ci/sbom?project=other", content=sbom)
    assert r.status_code == 429 and r.json()["detail"] == "too_many_checks"
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        listed = await admin.get("/api/ci/checks")
        one = await admin.get(f"/api/ci/checks/{listed.json()[0]['id']}")
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert listed.status_code == 200 and one.status_code == 202
    reads = [s for s in statements if "FROM ci_checks" in s]
    assert reads and all("ci_checks.sbom" not in s for s in reads)
    async with factory() as db:
        await db.execute(CiCheck.__table__.delete())  # ci_checks между тестами не очищается
        await db.commit()
