"""Поиск по панели (Ctrl K): GET /api/search."""

from datetime import UTC, datetime

from app.api.search import LIMIT, cve_id
from app.models import Finding, Vuln
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client


async def _seed(admin, factory):
    web = await make_asset(admin, "site", "shop.example.invalid", name="Витрина", tags=["prod", "web-front"])
    db_host = await make_asset(admin, "host", "192.0.2.15", name="db-main")
    async with factory() as db:
        db.add_all([
            Vuln(id="CVE-2026-1234", title="Heap overflow in examplehttpd request parser", severity="critical",
                 cvss_score=9.8, published=datetime(2026, 3, 1, tzinfo=UTC)),
            Vuln(id="CVE-2026-1235", title="Examplehttpd 100% CPU on crafted header", severity="medium",
                 published=datetime(2026, 3, 2, tzinfo=UTC)),
            Vuln(id="CVE-2026-1236", title="Examplehttpd hidden draft", state="REJECTED"),
            Finding(asset_id=db_host["id"], fingerprint="s1", source="pkg", rule_id="CVE-2026-1234",
                    title="CVE-2026-1234", severity="critical", package="examplehttpd", package_version="1.0",
                    fix_version="1.1", cves=["CVE-2026-1234"], evidence="секрет из баннера"),
            Finding(asset_id=web["id"], fingerprint="s2", source="tls", rule_id="tls.weak_cipher",
                    title="Weak TLS cipher_suite enabled", severity="medium", location="shop.example.invalid:443"),
            Finding(asset_id=web["id"], fingerprint="s3", source="tls", rule_id="tls.old_protocol",
                    title="TLS 1.0 enabled", severity="low", status="fixed"),
        ])
        await db.commit()
    return web, db_host


def test_cve_id():
    assert cve_id("cve-2026-1234") == "CVE-2026-1234"
    assert cve_id("2026-12345") == "CVE-2026-12345"
    assert cve_id("CVE-2026") is None
    assert cve_id("CVE-2026-1234 x") is None


async def test_assets_by_name_target_and_tag(admin, factory):
    web, db_host = await _seed(admin, factory)

    r = await admin.get("/api/search", params={"q": "витр"})
    assert r.status_code == 200
    assert [a["id"] for a in r.json()["assets"]] == [web["id"]]

    body = (await admin.get("/api/search", params={"q": "192.0.2.15"})).json()
    assert body["assets"] == [{"id": db_host["id"], "name": "db-main", "kind": "host", "target": "192.0.2.15",
                               "tags": [], "paused": False, "system": ""}]

    body = (await admin.get("/api/search", params={"q": "SHOP.example"})).json()
    assert [a["id"] for a in body["assets"]] == [web["id"]]

    body = (await admin.get("/api/search", params={"q": "web-fr"})).json()
    assert [a["id"] for a in body["assets"]] == [web["id"]]


async def test_cve_by_exact_id_and_title(admin, factory):
    _, db_host = await _seed(admin, factory)

    for q in ("CVE-2026-1234", "cve-2026-1234", " 2026-1234 "):
        body = (await admin.get("/api/search", params={"q": q})).json()
        assert [v["id"] for v in body["vulns"]] == ["CVE-2026-1234"], q
        assert body["vulns"][0]["severity"] == "critical" and body["vulns"][0]["cvss_score"] == 9.8
        # находка с этой CVE - с именем объекта
        assert [(f["rule_id"], f["asset_name"]) for f in body["findings"]] == [("CVE-2026-1234", "db-main")]
        assert body["findings"][0]["asset_id"] == db_host["id"]

    # по названию: только опубликованные, новые выше
    body = (await admin.get("/api/search", params={"q": "examplehttpd"})).json()
    assert [v["id"] for v in body["vulns"]] == ["CVE-2026-1235", "CVE-2026-1234"]
    # и находка по пакету
    assert [f["package"] for f in body["findings"]] == ["examplehttpd"]

    # по названию CVE ищем только с трех символов
    body = (await admin.get("/api/search", params={"q": "ex"})).json()
    assert body["vulns"] == []


async def test_findings_only_open(admin, factory):
    await _seed(admin, factory)
    body = (await admin.get("/api/search", params={"q": "tls."})).json()
    assert [f["rule_id"] for f in body["findings"]] == ["tls.weak_cipher"]
    assert body["findings"][0]["asset_name"] == "Витрина"


async def test_short_query_is_empty(admin, factory):
    await _seed(admin, factory)
    for q in ("", " ", "d", " d "):
        body = (await admin.get("/api/search", params={"q": q})).json()
        assert body["assets"] == body["vulns"] == body["findings"] == body["more"] == []
    assert (await admin.get("/api/search", params={"q": "x" * 101})).status_code == 422


async def test_special_characters_are_literal(admin, factory):
    await _seed(admin, factory)
    # % и _ не шаблон: «100%» находит только название с этим текстом, «_» - только подчеркивание
    body = (await admin.get("/api/search", params={"q": "100%"})).json()
    assert [v["id"] for v in body["vulns"]] == ["CVE-2026-1235"]
    body = (await admin.get("/api/search", params={"q": "%%"})).json()
    assert body["assets"] == body["vulns"] == body["findings"] == []
    body = (await admin.get("/api/search", params={"q": "cipher_s"})).json()
    assert [f["rule_id"] for f in body["findings"]] == ["tls.weak_cipher"]
    body = (await admin.get("/api/search", params={"q": "__"})).json()
    assert body["assets"] == body["findings"] == []
    for q in ("'; drop table assets; --", '"x"', "\\", "a\\%", "O'Reilly", "<script>", "db\x00x", "\x00\x00"):
        r = await admin.get("/api/search", params={"q": q})
        assert r.status_code == 200, q
        assert r.json()["assets"] == []
    assert (await admin.get("/api/assets")).json()


async def test_more_flag_and_limit(admin, factory):
    async with factory() as db:
        db.add_all([Vuln(id=f"CVE-2026-{9000 + i}", title=f"Examplelib flaw {i}") for i in range(LIMIT + 2)])
        await db.commit()
    body = (await admin.get("/api/search", params={"q": "examplelib"})).json()
    assert len(body["vulns"]) == LIMIT
    assert body["more"] == ["vulns"]


async def test_viewer_sees_only_row_fields(app, admin, factory):
    web, _ = await _seed(admin, factory)
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        r = await v.get("/api/search", params={"q": "CVE-2026-1234"})
        assert r.status_code == 200
        body = r.json()
        assert set(body) == {"q", "assets", "vulns", "findings", "more"}
        assert set(body["findings"][0]) == {"id", "asset_id", "asset_name", "source", "rule_id", "title", "severity",
                                            "location", "package", "package_version", "fix_version", "muted"}
        # ни доказательств находки, ни токена подтверждения владения, ни заметок объекта
        assert "секрет из баннера" not in r.text
        body = (await v.get("/api/search", params={"q": "витрина"})).json()
        assert set(body["assets"][0]) == {"id", "name", "kind", "target", "tags", "paused", "system"}
        assert web["id"] == body["assets"][0]["id"]
    async with make_client(app) as anon:
        assert (await anon.get("/api/search", params={"q": "витрина"})).status_code == 401
