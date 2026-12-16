"""Самопроверка: объект «эта панель», SBOM компонентов, защита объекта, права.

Данные синтетические: SBOM и ответы движков собраны вручную, адреса документационные.
"""

import base64
import gzip
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select

from app.config import get_settings
from app.match import engines
from app.match import service as match_service
from app.models import Asset, HostMatch, HostSnapshot, ImageSbom
from app.selfcheck import TARGET, gobin, sources
from app.selfcheck import service as selfcheck
from app.selfcheck.sources import Got
from tests.conftest import PW_VIEWER, SCANNER_TOKEN, elevate, login, make_asset, make_client
from tests.test_docker import GRYPE_IMG, IMAGE_SBOM

BACKEND_SBOM = json.dumps({**IMAGE_SBOM, "metadata": {"timestamp": "2026-11-20T10:00:00Z"}}).encode()
NPM_SBOM = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "react", "version": "19.2.7", "purl": "pkg:npm/react@19.2.7"}]}).encode()


@pytest.fixture
def enabled(monkeypatch, tmp_path):
    """Самопроверка включена, источники пустые: SBOM в образе нет, фронтенд не опрашивается."""
    s = get_settings()
    monkeypatch.setattr(s, "selfcheck", True)
    monkeypatch.setattr(s, "sbom_dir", str(tmp_path / "sbom"))
    monkeypatch.setattr(s, "frontend_sbom_url", "")
    monkeypatch.setattr(s, "collector_dist", str(tmp_path / "dist"))
    monkeypatch.setattr(s, "panel_url", "")
    return s


@pytest.fixture
def engines_stub(monkeypatch):
    calls: list[str] = []

    async def fake_external(sbom, binary_to_source):
        doc = json.loads(gzip.decompress(sbom))
        name = (doc.get("components") or [{}])[0].get("name")
        calls.append(name)
        if name == "libssl3":
            return {"grype": engines.parse_grype(GRYPE_IMG), "trivy": []}, {}
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(match_service, "_run_external", fake_external)
    monkeypatch.setattr(match_service, "_images_external", match_service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    return calls


async def _apply(factory, got: dict) -> dict:
    async with factory() as db:
        res = await selfcheck.apply(db, got)
        await db.commit()
    return res


async def test_panel_sbom_gives_findings(app, admin, factory, enabled, engines_stub):
    res = await _apply(factory, {"backend": Got(BACKEND_SBOM), "frontend-npm": Got(NPM_SBOM),
                                 "frontend": Got(None, "unreachable: ConnectError")})
    assert res["changed"]
    panel = (await admin.get(f"/api/assets/{res['asset_id']}")).json()
    assert panel["system"] == "panel" and panel["kind"] == "host" and panel["target"] == TARGET
    assert panel["scan_approved"] is False

    assert await match_service.tick(factory) == 1
    assert sorted(engines_stub) == ["libssl3", "react"]
    rows = (await admin.get(f"/api/findings?source=image&asset_id={panel['id']}")).json()
    assert len(rows) == 1 and rows[0]["location"] == "image:Kaskan/backend|deb:openssl"
    detail = (await admin.get(f"/api/findings/{rows[0]['id']}")).json()
    assert detail["remediation"].startswith("Update Kaskan: its component backend ships openssl")
    tasks = (await admin.get(f"/api/assets/{panel['id']}/tasks?lang=ru")).json()["tasks"]
    assert any(t["title"].startswith("Обновить Kaskan (backend)") for t in tasks)
    async with factory() as db:
        hm = await db.get(HostMatch, panel["id"])
        assert hm.error == ""  # у снимка панели нет своего SBOM, и это не ошибка движков

    st = (await admin.get("/api/selfcheck")).json()
    comps = {c["name"]: c for c in st["components"]}
    assert st["asset_id"] == panel["id"] and not st["pending"]
    assert comps["backend"]["status"] == "ok" and comps["backend"]["packages"] == 1
    assert comps["backend"]["generated_at"] == "2026-11-20T10:00:00Z"
    assert comps["frontend"]["status"] == "missing" and comps["frontend"]["error"].startswith("unreachable")
    assert comps["scanner"]["status"] == "missing" and comps["scanner"]["error"] == ""

    # тот же набор SBOM - новый снимок не пишется, matcher объект не трогает
    n = len(engines_stub)
    res2 = await _apply(factory, {"backend": Got(BACKEND_SBOM), "frontend-npm": Got(NPM_SBOM)})
    assert not res2["changed"] and res2["snapshot_id"] == res["snapshot_id"]
    assert await match_service.tick(factory) == 0 and len(engines_stub) == n

    # источник перестал отдавать SBOM - прошлый остается, ошибка видна у компонента
    res3 = await _apply(factory, {"backend": Got(None, "no_sbom")})
    assert not res3["changed"]
    comps = {c["name"]: c for c in (await admin.get("/api/selfcheck")).json()["components"]}
    assert comps["backend"]["status"] == "ok" and comps["backend"]["error"] == "no_sbom"

    # новая версия компонента без уязвимости - находка закрылась
    fixed = json.loads(BACKEND_SBOM)
    fixed["components"][0]["name"] = "libssl3-fixed"
    res4 = await _apply(factory, {"backend": Got(json.dumps(fixed).encode())})
    assert res4["changed"]
    assert await match_service.tick(factory) == 1
    assert (await admin.get(f"/api/findings?source=image&asset_id={panel['id']}")).json() == []
    async with factory() as db:
        # снимок панели один, SBOM - только у последнего
        assert await db.scalar(select(func.count()).select_from(HostSnapshot)
                               .where(HostSnapshot.asset_id == panel["id"])) == 1
        assert await db.scalar(select(func.count()).select_from(ImageSbom)
                               .where(ImageSbom.asset_id == panel["id"])) == 2


async def test_no_sbom_no_errors(app, admin, factory, enabled, engines_stub):
    """Лабораторная сборка без SBOM: объект есть, у компонентов «нет данных», ошибок нет."""
    assert await selfcheck.run(factory) is False
    st = (await admin.get("/api/selfcheck")).json()
    assert st["enabled"] and st["asset_id"]
    comps = {c["name"]: c for c in st["components"]}
    assert all(c["status"] == "missing" for c in comps.values())
    assert comps["backend"]["error"] == "no_sbom" and comps["collector"]["error"] == "no_sbom"
    assert comps["db"]["error"]  # в тестовом PostgreSQL файла нет
    assert await match_service.tick(factory) == 1 and engines_stub == []
    async with factory() as db:
        assert (await db.get(HostMatch, st["asset_id"])).error == ""
    assert (await admin.get(f"/api/findings?asset_id={st['asset_id']}")).json() == []
    # карточка и вкладки объекта панели работают без данных
    for path in ("", "/tasks", "/updates", "/hardening", "/exposure"):
        r = await admin.get(f"/api/assets/{st['asset_id']}{path}")
        assert r.status_code == 200, (path, r.text)
    assert (await admin.get(f"/api/assets/{st['asset_id']}/hardening")).json() is None


async def test_disabled(app, admin, factory, monkeypatch):
    monkeypatch.setattr(get_settings(), "selfcheck", False)
    st = (await admin.get("/api/selfcheck")).json()
    assert st["enabled"] is False and st["asset_id"] is None
    assert (await admin.post("/api/selfcheck/run")).status_code == 409


async def test_panel_asset_protected(app, admin, factory, enabled):
    res = await _apply(factory, {})
    pid = res["asset_id"]
    other = await make_asset(admin)
    assert (await admin.delete(f"/api/assets/{pid}")).status_code == 409
    r = await admin.post("/api/assets/bulk", json={"action": "delete", "ids": [pid, other["id"]]})
    assert r.status_code == 409 and r.json()["detail"]["ids"] == [pid]
    assert (await admin.get(f"/api/assets/{other['id']}")).status_code == 200  # все или ничего
    assert (await admin.patch(f"/api/assets/{pid}", json={"target": "192.0.2.50"})).status_code == 409
    r = await admin.post(f"/api/assets/{pid}/jobs", json={"kind": "external", "profile": "passive"})
    assert r.status_code == 409
    r = await admin.post("/api/schedules", json={"asset_id": pid, "kind": "external", "profile": "passive",
                                                 "interval_minutes": 1440})
    assert r.status_code == 409
    await elevate(admin)
    assert (await admin.post(f"/api/assets/{pid}/scan-approval", json={})).status_code == 409
    r = await admin.post(f"/api/assets/{pid}/connections", json={
        "mode": "agent", "panel_url": "https://panel.example.invalid", "ttl_minutes": None, "ssh_port": 22,
        "interval_minutes": 720})
    assert r.status_code == 409
    # название, критичность и группа меняются как у обычного объекта
    r = await admin.patch(f"/api/assets/{pid}", json={"name": "Kaskan prod", "criticality": "critical",
                                                     "group_name": "infra", "target": TARGET})
    assert r.status_code == 200 and r.json()["name"] == "Kaskan prod"
    r = await admin.post("/api/assets/bulk", json={"action": "move", "ids": [pid], "group_id": None})
    assert r.status_code == 200
    # объект панели один: повторное создание его не дублирует
    async with factory() as db:
        await selfcheck.ensure_asset(db)
        await db.commit()
        assert await db.scalar(select(func.count()).select_from(Asset).where(Asset.system == "panel")) == 1


async def test_server_and_site_objects(app, admin, factory, enabled, monkeypatch):
    await _apply(factory, {})
    r = await admin.post("/api/selfcheck/host",
                         json={"url": "https://panel.example.invalid:8443", "name": "Panel host"})
    assert r.status_code == 200, r.text
    host = r.json()
    assert host["created"]
    a = (await admin.get(f"/api/assets/{host['asset_id']}")).json()
    # даже у админа - без разрешения активных проверок: сканировать себя панель начнет только по явному решению
    assert a["kind"] == "host" and a["target"] == "panel.example.invalid" and a["system"] == ""
    assert a["scan_approved"] is False
    again = (await admin.post("/api/selfcheck/host", json={"url": "https://other.example.invalid", "name": "x"})).json()
    assert again == {"asset_id": host["asset_id"], "created": False}

    # адрес из настроек важнее адреса из браузера; уже заведенный сайт просто связывается
    site = await make_asset(admin, kind="site", target="https://kaskan.example.invalid")
    monkeypatch.setattr(enabled, "panel_url", "https://kaskan.example.invalid")
    r = await admin.post("/api/selfcheck/site", json={"url": "https://wrong.example.invalid", "name": "Panel"})
    assert r.json() == {"asset_id": site["id"], "created": False}
    st = (await admin.get("/api/selfcheck")).json()
    assert st["host"]["id"] == host["asset_id"] and st["site"]["id"] == site["id"]
    assert (await admin.post("/api/selfcheck/host", json={"url": "", "name": "x"})).status_code == 200  # связан

    r = await admin.post("/api/selfcheck/site", json={"url": "not a url", "name": "x"})
    assert r.status_code == 200  # уже связан, адрес не разбирается


async def test_bad_panel_url(app, admin, factory, enabled):
    await _apply(factory, {})
    r = await admin.post("/api/selfcheck/site", json={"url": "ftp://panel.example.invalid", "name": "x"})
    assert r.status_code == 422


async def test_roles(app, admin, factory, enabled):
    await _apply(factory, {})
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get("/api/selfcheck")).status_code == 200
        assert (await v.post("/api/selfcheck/run")).status_code == 403
        assert (await v.post("/api/selfcheck/host", json={"url": "https://p.example.invalid", "name": "x"})
                ).status_code == 403


async def test_run_rate_limited(app, admin, factory, enabled):
    r = await admin.post("/api/selfcheck/run")
    assert r.status_code == 200 and r.json()["asset_id"]
    assert (await admin.post("/api/selfcheck/run")).status_code == 429


async def test_scanner_push(app, factory, enabled):
    headers = {"authorization": f"Bearer {SCANNER_TOKEN}"}
    async with make_client(app) as c:
        assert (await c.post("/internal/selfcheck/sbom", content=NPM_SBOM)).status_code == 401
        r = await c.post("/internal/selfcheck/sbom", content=NPM_SBOM, headers=headers)
        assert r.json() == {"accepted": True, "changed": True}
        # чаще раза в минуту не принимается
        assert (await c.post("/internal/selfcheck/sbom", content=b"{}", headers=headers)).json() == {"accepted": False}
        from app.api import internal

        internal.reset_limits()
        # мусор вместо SBOM: прошлый остается, у компонента ошибка
        r = await c.post("/internal/selfcheck/sbom", content=b"not json", headers=headers)
        assert r.json() == {"accepted": True, "changed": False}
    async with factory() as db:
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.mode == "self"))
        comp = next(x for x in snap.report["selfcheck"]["components"] if x["name"] == "scanner")
        assert comp["status"] == "ok" and comp["error"] == "bad_sbom"


# ---------------------------------------------------------------- сборки коллектора
def _uvarint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


SENTINEL = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")


def go_binary(go: str, modinfo: str) -> bytes:
    def s(b: bytes) -> bytes:
        return _uvarint(len(b)) + b

    header = gobin.MAGIC + bytes([8, gobin.FLAG_INLINE]) + bytes(16)
    return (b"\x7fELF" + bytes(28) + header + s(go.encode())
            + s(SENTINEL + modinfo.encode() + SENTINEL) + bytes(64))


MODINFO = ("path\texample.invalid/kaskan-agent\n"
           "mod\texample.invalid/kaskan-agent\t(devel)\t\n"
           "dep\tgolang.org/x/sys\tv0.20.0\th1:x=\n"
           "dep\texample.invalid/old\tv1.0.0\th1:y=\n"
           "=>\texample.invalid/new\tv1.2.0\th1:z=\n"
           "build\t-trimpath=true\n")


def test_go_buildinfo():
    info = gobin.parse(go_binary("go1.27.4", MODINFO))
    assert info.go == "go1.27.4" and info.path == "example.invalid/kaskan-agent"
    assert info.deps == {"golang.org/x/sys": "v0.20.0", "example.invalid/new": "v1.2.0"}
    doc = gobin.cyclonedx([info, info], "kaskan-agent", "0.5.0", "2026-11-23T10:00:00Z")
    purls = [c["purl"] for c in doc["components"]]
    assert purls == ["pkg:golang/example.invalid/new@v1.2.0", "pkg:golang/golang.org/x/sys@v0.20.0",
                     "pkg:golang/stdlib@v1.27.4"]
    assert doc["components"][2]["cpe"].startswith("cpe:2.3:a:golang:go:1.27.4:")
    with pytest.raises(ValueError):
        gobin.parse(b"\x7fELF no build info")


def test_collector_sbom_from_signed_dist(tmp_path, monkeypatch):
    path, key = tmp_path, Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(get_settings(), "collector_dist", str(path))
    monkeypatch.setattr(get_settings(), "collector_pubkey", base64.b64encode(pub).decode())
    binary = go_binary("go1.27.4", MODINFO)
    manifest = (f"kaskan-agent-manifest 1\nversion 0.5.0\nreleased 2026-11-23T10:00:00Z\n"
                f"linux-amd64 {hashlib.sha256(binary).hexdigest()} {len(binary)}\n").encode()
    (path / "manifest.txt").write_bytes(manifest)
    (path / "manifest.sig").write_text(base64.b64encode(key.sign(manifest)).decode() + "\n")
    (path / "kaskan-agent-linux-amd64.gz").write_bytes(gzip.compress(binary))
    s = get_settings()
    got = sources.collector(s.collector_dist, s.collector_pubkey)
    doc = json.loads(got.sbom)
    assert doc["metadata"]["component"]["version"] == "0.5.0" and len(doc["components"]) == 3
    # тот же каталог - тот же SBOM байт в байт: новый снимок панели не пишется
    sources._collector_cache.clear()
    assert sources.collector(s.collector_dist, s.collector_pubkey).sbom == got.sbom
    # бинарник подменили, манифест старый - SBOM не строится
    sources._collector_cache.clear()
    (path / "kaskan-agent-linux-amd64.gz").write_bytes(gzip.compress(binary + b"x"))
    assert sources.collector(s.collector_dist, s.collector_pubkey).error == "bad_artifact"
