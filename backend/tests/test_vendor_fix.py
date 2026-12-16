"""«Исправлено поставщиком»: решение оператора с доказательством и пересмотром (app/vendor_fix.py).

Синтетический снимок Ubuntu 26.04: python3-jwt владеет копией PyJWT 2.10.1, у Canonical решения
нет (правило Ubuntu выключено). Решение держится на той же сборке, снимается при смене версии
владельца, при новой копии по другому пути и при смене версии пакета ОС; ссылка - только http(s).
"""

import pytest

from app import vendor_fix
from app.match import service
from tests.conftest import ADMIN_PASSWORD, PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_ubuntu_decisions import (
    JWT,
    SYS,
    HostMatch_delete,
    comp,
    deb,
    engines_return,
    events,
    findings,
    lang,
    m,
    post,
    ubuntu_report,
)

CVE1, CVE2 = "CVE-2099-201001", "CVE-2099-201002"
KEY = "python:PyJWT@2.10.1"
VENV = "/opt/app/venv/lib/python3.14/site-packages/PyJWT-2.10.1.dist-info/METADATA"
SECOND = f"{SYS}/vendored/PyJWT-2.10.1.dist-info/METADATA"
PATCH = "CVE-2099-201001.patch"
URL = "https://example.invalid/ubuntu/+source/pyjwt/+changelog"


def _report(version, extra_paths=(), owners=True):
    comps = [comp("PyJWT", "2.10.1", JWT)] + [comp("PyJWT", "2.10.1", p) for p, _o in extra_paths]
    own = {JWT: "python3-jwt", **{p: o for p, o in extra_paths if o}} if owners else None
    return ubuntu_report([deb("python3-jwt", version, "pyjwt")], comps, owners=own)


def _matches():
    return lang(CVE1, "PyJWT", "2.10.1") + lang(CVE2, "PyJWT", "2.10.1")


async def _rematch(admin, factory, asset_id, rep):
    await post(admin, asset_id, rep)
    async with factory() as db:  # тот же вход тоже сопоставляется заново
        await db.execute(HostMatch_delete(asset_id))
        await db.commit()
    assert await service.tick(factory) == 1
    return await findings(factory, asset_id)


def test_url_and_input_checks():
    ok = vendor_fix.check_input
    assert ok("patch in debian/patches", URL, "") == ""
    assert ok("patch in debian/patches", "", PATCH) == ""
    assert ok("", URL, "") == "reason_required"
    assert ok("x", "", "") == "evidence_required"
    assert ok("x", "javascript:alert(1)", "") == "bad_scheme"
    assert ok("x", "ftp://example.invalid/a.patch", "") == "bad_scheme"
    assert ok("x", "https://user:pw@example.invalid/", "") == "credentials_in_url"
    assert ok("x", "https:///nohost", "") == "bad_url"
    assert ok("x", "https://example.invalid/a b", "") == "bad_url"
    assert ok("x", "https://example.invalid/‮gnp.exe", "") == "bad_url"
    assert ok("x", "", "a​.patch") == "bad_chars"
    assert ok("line 1\nline 2", "", PATCH) == ""
    assert vendor_fix.drift({"copies": [{"path": "/a", "package": "p", "version": "1"}]},
                            [{"path": "/a", "package": "p", "version": "1"}]) == ""
    assert vendor_fix.drift({"copies": [{"path": "/a", "package": "p", "version": "1"}]},
                            [{"path": "/a", "package": "p", "version": "2"}]) == "p 1 -> p 2 at /a"


async def test_vendor_fix_holds_and_is_revised(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, _matches)
    a = await make_asset(admin)
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    f1, f2 = rows[(KEY, CVE1)], rows[(KEY, CVE2)]
    assert f1.status == f2.status == "open"
    card = (await admin.get(f"/api/findings/{f1.id}")).json()
    assert card["decision"] is None and card["same_package_open"] == 1

    # ввод проверяется до всего остального
    url = f"/api/findings/{f1.id}/vendor-fix"
    for body, why in (({"reason": "x", "url": "javascript:alert(1)"}, "bad_scheme"),
                      ({"reason": "x"}, "evidence_required"),
                      ({"reason": "  ", "artifact": PATCH}, "reason_required"),
                      ({"reason": "x", "url": "https://u:p@example.invalid/"}, "credentials_in_url")):
        r = await admin.post(url, json=body)
        assert r.status_code == 400 and r.json()["detail"] == {"code": "bad_evidence", "reason": why}, r.text
    assert (await admin.post(url, json={"reason": "x", "url": "h" * 501})).status_code == 422

    # решение с доказательством сразу по обеим CVE пакета
    r = await admin.post(url, json={"reason": "patch is in debian/patches of 2.10.1-4ubuntu1.5", "url": URL,
                                    "artifact": PATCH, "same_package": True})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["applied"] == 2
    d = out["finding"]["decision"]
    assert out["finding"]["status"] == "not_affected" and out["finding"]["status_by"] == "admin"
    assert (d["kind"], d["url"], d["artifact"], d["by"]) == ("vendor_fix", URL, PATCH, "admin")
    assert d["copies"] == [{"path": JWT, "package": "python3-jwt", "version": "2.10.1-4ubuntu1.5"}]
    assert out["finding"]["events"][0]["kind"] == "status:open->not_affected"
    assert PATCH in out["finding"]["events"][0]["note"]
    rows = await findings(factory, a["id"])
    assert rows[(KEY, CVE2)].status == "not_affected" and rows[(KEY, CVE2)].decision["artifact"] == PATCH
    before = await events(factory, f1.id)

    # та же сборка, новый снимок: решение держится, событий не прибавилось
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    assert rows[(KEY, CVE1)].status == "not_affected" and rows[(KEY, CVE1)].decision is not None
    assert await events(factory, f1.id) == before

    # другая версия владельца: решение снято, находка снова открыта, причина в истории
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.6"))
    for cve in (CVE1, CVE2):
        f = rows[(KEY, cve)]
        assert (f.status, f.status_by, f.decision) == ("open", "", None)
        kind, user, note = (await events(factory, f.id))[-1]
        assert (kind, user) == ("status:not_affected->open", "")  # снял скан, не оператор
        assert "python3-jwt 2.10.1-4ubuntu1.5 -> python3-jwt 2.10.1-4ubuntu1.6" in note

    # решение на новой сборке; затем появилась вторая копия по другому пути - решение снято
    r = await admin.post(url, json={"reason": "same patch in 1.6", "artifact": PATCH})
    assert r.status_code == 200 and r.json()["applied"] == 1
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.6"))
    assert rows[(KEY, CVE1)].status == "not_affected"
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.6", [(SECOND, "python3-jwt")]))
    f = rows[(KEY, CVE1)]
    assert f.status == "open" and f.decision is None
    assert f"new copy: python3-jwt 2.10.1-4ubuntu1.6 at {SECOND}" in (await events(factory, f.id))[-1][2]

    # копия не из deb-пакета (venv): привязать решение не к чему
    await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.6", [(VENV, "")]))
    r = await admin.post(url, json={"reason": "x", "artifact": PATCH})
    assert r.status_code == 409 and r.json()["detail"]["reason"] == "no_owner"


async def test_copy_gone_and_cancel(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, _matches)
    a = await make_asset(admin)
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5", [(SECOND, "python3-jwt")]))
    fid = rows[(KEY, CVE1)].id
    r = await admin.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "patched", "url": URL})
    assert r.status_code == 200 and len(r.json()["finding"]["decision"]["copies"]) == 2
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    f = rows[(KEY, CVE1)]
    assert f.status == "open" and f"copy gone: python3-jwt 2.10.1-4ubuntu1.5 at {SECOND}" in \
        (await events(factory, fid))[-1][2]

    # отмена решения - обычное «снова открыть»
    assert (await admin.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "p", "artifact": PATCH})).status_code \
        == 200
    r = await admin.post(f"/api/findings/{fid}/status", json={"status": "open"})
    assert r.status_code == 200 and r.json()["status"] == "open" and r.json()["decision"] is None
    # решение по закрытой сканом находке не принимается
    async with factory() as db:
        from app.models import Finding

        row = await db.get(Finding, fid)
        row.status = "fixed"
        await db.commit()
    r = await admin.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "p", "artifact": PATCH})
    assert r.status_code == 409 and r.json()["detail"]["reason"] == "bad_status"


async def test_os_package_version_change(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: [m(e, CVE1, "deb:pyjwt", "pyjwt", "2.10.1-4ubuntu1.5", "deb", "2.10.2")
                                         for e in ("grype", "trivy")])
    a = await make_asset(admin)
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    f = rows[("deb:pyjwt", CVE1)]
    r = await admin.post(f"/api/findings/{f.id}/vendor-fix", json={"reason": "backported", "artifact": PATCH})
    assert r.status_code == 200, r.text
    assert r.json()["finding"]["decision"]["copies"] == [{"package": "python3-jwt", "version": "2.10.1-4ubuntu1.5"}]
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    assert rows[("deb:pyjwt", CVE1)].status == "not_affected"
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.7"))
    assert rows[("deb:pyjwt", CVE1)].status == "open"
    assert "python3-jwt 2.10.1-4ubuntu1.5 -> python3-jwt 2.10.1-4ubuntu1.7" in (await events(factory, f.id))[-1][2]


async def test_rights_export_and_report(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, _matches)
    a = await make_asset(admin)
    rows = await _rematch(admin, factory, a["id"], _report("2.10.1-4ubuntu1.5"))
    fid = rows[(KEY, CVE1)].id

    await elevate(admin, ADMIN_PASSWORD)
    r = await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    assert r.status_code in (200, 201), r.text
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        r = await v.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "x", "artifact": PATCH})
        assert r.status_code == 403
    assert (await admin.post("/api/findings/999999/vendor-fix", json={"reason": "x", "artifact": PATCH})).status_code \
        == 404

    evil = 'https://example.invalid/"><script>alert(1)</script>'
    assert (await admin.post(f"/api/findings/{fid}/vendor-fix",
                             json={"reason": "<b>patched</b>", "url": evil})).status_code == 400
    r = await admin.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "<b>patched</b>", "url": URL,
                                                                  "artifact": PATCH})
    assert r.status_code == 200

    body = (await admin.get(f"/api/exports/findings?format=csv&scope=asset&id={a['id']}&status=not_affected")).text
    assert "vendor_fix" in body and URL in body and PATCH in body and "python3-jwt 2.10.1-4ubuntu1.5" in body
    sarif = (await admin.get(f"/api/exports/findings?format=sarif&scope=asset&id={a['id']}&status=all")).json()
    props = [x["properties"] for x in sarif["runs"][0]["results"] if x["properties"].get("decision")]
    assert len(props) == 1 and props[0]["decision"]["url"] == URL

    html = (await admin.get(f"/api/reports/html?scope=asset&id={a['id']}&lang=ru&audience=audit"
                            "&sections=accepted")).text
    assert "исправлено поставщиком" in html
    assert f'<a href="{URL}" rel="noopener noreferrer"' in html
    assert "<b>patched</b>" not in html and "&lt;b&gt;patched&lt;/b&gt;" in html


@pytest.mark.parametrize("url", ["https://example.invalid/a?b=1#c", "http://192.0.2.5:8080/p.patch"])
def test_good_urls(url):
    assert vendor_fix.check_url(url) == ""
