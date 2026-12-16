"""Раздел «События»: новые для учетки события и блок «Горячее».

CVE, продукты и адреса синтетические (CVE-2099-*, 192.0.2.0/24).
"""

import datetime as dt

from sqlalchemy import update

from app.alerts import hot
from app.models import Alert, Finding, User, Vuln
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client

EXPLOIT = [{"source": "exploit-db", "id": "99999", "name": "synthetic", "url": ""}]


def _vuln(cve: str, *, days: int = 2, score: float | None = 9.8, product=("F5", "nginx"), title: str = "",
          exploits=None, epss: float | None = 0.01, kev_days: int | None = None, now=None) -> Vuln:
    now = now or utcnow()
    sev = "" if score is None else "critical" if score >= 9 else "high" if score >= 7 else "medium"
    return Vuln(id=cve, state="PUBLISHED", published=now - dt.timedelta(days=days), title=title,
                description=f"synthetic description of {cve}", cvss_score=score, severity=sev,
                affected=[{"vendor": product[0], "product": product[1], "versions": ["1.0"]}] if product else [],
                exploits=exploits or [], epss=epss, kev=kev_days is not None,
                kev_added=now - dt.timedelta(days=kev_days) if kev_days is not None else None,
                kev_name=title if kev_days is not None else "")


def _finding(asset_id: int, cve: str, status: str = "open") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=f"{cve}-{asset_id}-{status}", source="pkg", rule_id=cve,
                   title=f"{cve} in examplelib", severity="critical", status=status, cves=[cve],
                   location=f"deb:examplelib|{cve}")


def test_popular_match():
    assert hot.popular_match([{"vendor": "F5", "product": "NGINX Open Source"}], "")[0] == "nginx"
    assert hot.popular_match([{"vendor": "PHP Group", "product": "PHP"}], "") == ("PHP", "PHP Group PHP")
    assert hot.popular_match([{"vendor": "Linux", "product": "Linux"}], "")[0] == "Linux kernel"
    assert hot.popular_match([{"vendor": "Microsoft", "product": "Windows Server 2025"}], "")[0] == "Windows"
    assert hot.popular_match([], "Fortinet FortiOS Heap Overflow")[0] == "Fortinet"
    assert hot.popular_match([], "OpenSSH regreSSHion race")[0] == "OpenSSH"
    # PHP в названии - мимоходом (уязвимость плагина), а не сам PHP
    assert hot.popular_match([{"vendor": "examplevendor", "product": "Example Plugin"}],
                             "Example Plugin <= 1.2 - PHP Object Injection") == ("", "")
    assert hot.popular_match([{"vendor": "phpMyExample", "product": "phpexample"}], "") == ("", "")
    assert hot.popular_match([{"vendor": "ExampleSoft", "product": "Widget"}], "Widget RCE") == ("", "")


async def test_hot_selection(app, admin, factory):
    now = utcnow()
    a1 = await make_asset(admin, "host", "192.0.2.21", "srv-1")
    a2 = await make_asset(admin, "host", "192.0.2.22", "srv-2")
    async with factory() as db:
        db.add_all([
            # свежая критичная nginx с эксплойтом - попадает
            _vuln("CVE-2099-1001", exploits=EXPLOIT, now=now),
            # та же, но старая - нет
            _vuln("CVE-2099-1002", days=60, exploits=EXPLOIT, now=now),
            # критичная nginx без эксплойта, KEV и с низким EPSS - нет
            _vuln("CVE-2099-1003", now=now),
            # критичная, с эксплойтом, но не массовое ПО и нет у нас - нет
            _vuln("CVE-2099-1004", product=("ExampleSoft", "Widget"), title="Widget RCE", exploits=EXPLOIT, now=now),
            # не массовое ПО, но есть в открытых находках двух объектов и EPSS высокий - попадает первой
            _vuln("CVE-2099-1005", product=("ExampleSoft", "examplelib"), epss=0.6, now=now),
            # старая CVE, недавно добавленная в KEV, Windows, CVSS 7.5 - попадает
            _vuln("CVE-2099-1006", days=700, score=7.5, product=("Microsoft", "Windows Server 2025"),
                  title="Microsoft Windows SMB Example", kev_days=1, now=now),
            # «PHP Object Injection» в плагине - не PHP
            _vuln("CVE-2099-1007", product=("examplevendor", "Example Plugin"),
                  title="Example Plugin - PHP Object Injection", exploits=EXPLOIT, now=now),
            # в находках, но находка исправлена - нет
            _vuln("CVE-2099-1008", product=("ExampleSoft", "otherlib"), epss=0.9, now=now),
            # высокая (не критичная) nginx с эксплойтом, не в KEV - нет
            _vuln("CVE-2099-1009", score=8.1, exploits=EXPLOIT, now=now),
            # отозванная - нет
            Vuln(id="CVE-2099-1010", state="REJECTED", published=now, cvss_score=9.8, severity="critical",
                 affected=[{"vendor": "F5", "product": "nginx"}], exploits=EXPLOIT),
        ])
        db.add_all([_finding(a1["id"], "CVE-2099-1005"), _finding(a2["id"], "CVE-2099-1005"),
                    _finding(a1["id"], "CVE-2099-1001"),
                    _finding(a1["id"], "CVE-2099-1008", status="fixed")])
        await db.commit()

    r = await admin.get("/api/alerts/hot")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["window_days"] == 14 and body["hidden"] == 0
    ids = [x["id"] for x in body["items"]]
    # сначала то, что есть у нас (больше объектов не важно: потом KEV/эксплойт и CVSS)
    assert ids == ["CVE-2099-1001", "CVE-2099-1005", "CVE-2099-1006"], ids
    by_id = {x["id"]: x for x in body["items"]}
    assert by_id["CVE-2099-1005"]["assets"] == 2 and by_id["CVE-2099-1005"]["software"] == ""
    assert by_id["CVE-2099-1005"]["reasons"] == ["in_panel", "epss"]
    assert by_id["CVE-2099-1001"]["assets"] == 1 and by_id["CVE-2099-1001"]["software"] == "nginx"
    assert by_id["CVE-2099-1001"]["product"] == "F5 nginx" and by_id["CVE-2099-1001"]["exploit_count"] == 1
    assert by_id["CVE-2099-1006"]["kev"] and by_id["CVE-2099-1006"]["software"] == "Windows"
    assert by_id["CVE-2099-1006"]["assets"] == 0 and by_id["CVE-2099-1006"]["reasons"] == ["kev"]


async def test_hot_limit_hide_and_unhide(app, admin, factory):
    now = utcnow()
    async with factory() as db:
        db.add_all([_vuln(f"CVE-2099-20{i:02d}", score=9.0 + i / 10, exploits=EXPLOIT, now=now) for i in range(8)])
        await db.commit()
    items = (await admin.get("/api/alerts/hot")).json()["items"]
    assert [x["id"] for x in items] == [f"CVE-2099-20{i:02d}" for i in range(7, 1, -1)]

    assert (await admin.post("/api/alerts/hot/cve-2099-2007/hide")).status_code == 204
    assert (await admin.post("/api/alerts/hot/CVE-2099-2007/hide")).status_code == 204  # повтор - без дублей
    body = (await admin.get("/api/alerts/hot")).json()
    assert body["hidden"] == 1 and body["items"][0]["id"] == "CVE-2099-2006" and len(body["items"]) == 6
    assert (await admin.post("/api/alerts/hot/x/hide")).status_code == 422

    # скрытое - только для своей учетки, зритель видит карточку и может скрыть у себя
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get("/api/alerts/hot")).json()["items"][0]["id"] == "CVE-2099-2007"
        assert (await v.post("/api/alerts/hot/CVE-2099-2005/hide")).status_code == 204
        assert (await v.get("/api/alerts/hot")).json()["hidden"] == 1
    assert (await admin.get("/api/alerts/hot")).json()["hidden"] == 1

    assert (await admin.post("/api/alerts/hot/unhide")).status_code == 204
    assert (await admin.get("/api/alerts/hot")).json()["items"][0]["id"] == "CVE-2099-2007"

    # горячего нет - пустой список (блок в интерфейсе не показывается)
    async with factory() as db:
        await db.execute(update(Vuln).values(published=now - dt.timedelta(days=30)))
        await db.commit()
    assert (await admin.get("/api/alerts/hot")).json() == {"items": [], "hidden": 0, "window_days": 14}


async def test_hidden_list_is_capped(app, admin, factory):
    async with factory() as db:
        await db.execute(update(User).values(hot_hidden=[f"CVE-2098-{i:04d}" for i in range(hot.HIDDEN_MAX)]))
        await db.commit()
    assert (await admin.post("/api/alerts/hot/CVE-2099-0001/hide")).status_code == 204
    async with factory() as db:
        hidden = (await db.get(User, 1)).hot_hidden
    assert len(hidden) == hot.HIDDEN_MAX and hidden[-1] == "CVE-2099-0001" and "CVE-2098-0000" not in hidden


async def _add_alert(factory, text: str, created_at=None) -> Alert:
    async with factory() as db:
        a = Alert(kind="cve_radar", severity="high", text_ru=text, text_en=text)
        if created_at is not None:
            a.created_at = created_at
        db.add(a)
        await db.commit()
        return a


async def test_unseen_and_mark_seen(app, admin, factory):
    r = await admin.get("/api/alerts/unseen-count")
    assert r.status_code == 200 and r.json()["count"] == 0
    assert dt.datetime.fromisoformat(r.json()["seen_at"]) <= dt.datetime.fromisoformat(r.json()["now"])
    seen0 = utcnow() - dt.timedelta(hours=1)
    async with factory() as db:
        await db.execute(update(User).values(alerts_seen_at=seen0))
        await db.commit()

    # события до отметки (у новой учетки - время ее создания) не новые
    await _add_alert(factory, "old", created_at=seen0 - dt.timedelta(hours=1))
    first = await _add_alert(factory, "e1", created_at=seen0 + dt.timedelta(minutes=1))
    await _add_alert(factory, "e2", created_at=seen0 + dt.timedelta(minutes=2))
    assert (await admin.get("/api/alerts/unseen-count")).json()["count"] == 2

    # зритель тоже видит события; его отметка своя
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with factory() as db:
        await db.execute(update(User).where(User.username == "view").values(alerts_seen_at=seen0))
        await db.commit()

    # прочитано до момента загрузки страницы: позже пришедшее остается новым
    r = await admin.post("/api/alerts/seen", json={"until": first.created_at.isoformat()})
    assert r.status_code == 200 and r.json()["count"] == 1
    # отметка не идет назад
    r = await admin.post("/api/alerts/seen", json={"until": seen0.isoformat()})
    assert r.json()["count"] == 1
    # время из будущего не принимается: не больше «сейчас»
    r = await admin.post("/api/alerts/seen", json={"until": (utcnow() + dt.timedelta(days=1)).isoformat()})
    assert r.json()["count"] == 0
    assert dt.datetime.fromisoformat(r.json()["seen_at"]) <= dt.datetime.fromisoformat(r.json()["now"])

    await _add_alert(factory, "e3")
    assert (await admin.get("/api/alerts/unseen-count")).json()["count"] == 1
    r = await admin.post("/api/alerts/seen")  # «Отметить все прочитанными»
    assert r.status_code == 200 and r.json()["count"] == 0

    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get("/api/alerts/unseen-count")).json()["count"] == 3
        assert (await v.post("/api/alerts/seen")).json()["count"] == 0
        assert len((await v.get("/api/alerts")).json()) == 4

    async with make_client(app) as anon:
        assert (await anon.get("/api/alerts/unseen-count")).status_code == 401
        assert (await anon.post("/api/alerts/seen")).status_code == 401
        assert (await anon.get("/api/alerts/hot")).status_code == 401
