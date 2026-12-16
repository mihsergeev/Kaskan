"""Одна проблема общей службы (app/shared_place.py).

- сайты на одном IP и порту: у находки службы в списке - другие объекты с той же открытой находкой,
  общий ключ строк; адрес сайта, пакет и частный адрес общим местом не считаются;
- счетчики сводки по-прежнему по находкам каждого объекта;
- скрытые порогом или паузой объекты в пометку не входят (кроме списка с muted=true);
- карточка: та же находка на других объектах с их статусом и та же CVE на сервере, где работает сайт
  (и обратно - на сайтах сервера);
- условие места в Python и в индексе одно, запрос идет по частичному индексу.

Адреса синтетические: 192.0.2.0/24 и 198.51.100.0/24 здесь публичные (подмена site_links._public, как в
test_site_links), 10.0.0.0/8 - частные; имена в example.invalid.
"""

import ipaddress

import pytest
from sqlalchemy import text

from app import findings as findings_mod
from app import shared_place, site_links
from app.models import SHARED_PLACE_WHERE, Finding, HostConnection, Job
from app.sessions import utcnow

from .conftest import make_asset

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24")]
_real_public = site_links._public
PLACE = "192.0.2.10:443"
CVE = "CVE-2026-0001"


def _doc_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in DOC_NETS if net.version == addr.version) or _real_public(ip)


@pytest.fixture(autouse=True)
def doc_public(monkeypatch):
    monkeypatch.setattr(site_links, "_public", _doc_public)


def _finding(asset_id: int, source: str, rule_id: str, location: str, *, status: str = "open",
             severity: str = "low", cves: list[str] | None = None, title: str = "") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=findings_mod.fingerprint(source, rule_id, location), source=source,
                   rule_id=rule_id, title=title or rule_id, severity=severity, status=status, location=location,
                   cves=cves or [])


async def _setup(admin, factory) -> dict[str, int]:
    """Сервер srv и три сайта на его 192.0.2.10:443 (alpha, beta, gamma), сайт delta на другом адресе."""
    ids = {
        "srv": (await make_asset(admin, "host", "192.0.2.10", "srv"))["id"],
        "alpha": (await make_asset(admin, "site", "alpha.example.invalid", "alpha"))["id"],
        "beta": (await make_asset(admin, "site", "beta.example.invalid", "beta"))["id"],
        "gamma": (await make_asset(admin, "site", "gamma.example.invalid", "gamma"))["id"],
        "delta": (await make_asset(admin, "site", "delta.example.invalid", "delta"))["id"],
    }
    now = utcnow()
    async with factory() as db:
        db.add(HostConnection(asset_id=ids["srv"], mode="agent", status="active", remote_ip="192.0.2.10"))
        for name in ("alpha", "beta", "gamma"):
            db.add(Job(asset_id=ids[name], kind="external", profile="passive", status="succeeded", finished_at=now,
                       result={"hosts": [], "dns": {"A": ["192.0.2.10"]}}))
        db.add(Job(asset_id=ids["delta"], kind="external", profile="passive", status="succeeded", finished_at=now,
                   result={"hosts": [], "dns": {"A": ["198.51.100.7"]}}))
        db.add_all([
            # TLS одной службы на трех сайтах; у gamma риск принят
            _finding(ids["alpha"], "testssl", "testssl.LUCKY13", PLACE),
            _finding(ids["beta"], "testssl", "testssl.LUCKY13", PLACE),
            _finding(ids["gamma"], "testssl", "testssl.LUCKY13", PLACE, status="accepted"),
            # версия службы с CVE на двух сайтах; та же CVE в образе на сервере уже исправлена
            _finding(ids["alpha"], "svc", f"svc.{CVE}", PLACE, severity="medium", cves=[CVE]),
            _finding(ids["beta"], "svc", f"svc.{CVE}", PLACE, severity="medium", cves=[CVE]),
            _finding(ids["srv"], "image", CVE, "image:nginx:1.31.9|deb:nginx@1.31.9", severity="medium",
                     status="fixed", cves=[CVE]),
            # та же служба на другом адресе - другая служба
            _finding(ids["delta"], "testssl", "testssl.LUCKY13", "198.51.100.7:443"),
            # заголовки у каждого имени свои: место - адрес сайта
            _finding(ids["alpha"], "http", "http.hsts_missing", "https://alpha.example.invalid:443"),
            _finding(ids["beta"], "http", "http.hsts_missing", "https://beta.example.invalid:443"),
            # одинаковый частный адрес в разных сетях ничего не значит
            _finding(ids["alpha"], "ports", "exposure.public_port.22", "10.0.0.5:22", severity="medium"),
            _finding(ids["delta"], "ports", "exposure.public_port.22", "10.0.0.5:22", severity="medium"),
        ])
        await db.commit()
    return ids


def _rows(items: list[dict]) -> dict[tuple[str, str], dict]:
    return {(f["asset_name"], f["rule_id"]): f for f in items}


async def test_list_marks_shared_service(app, admin, factory):
    ids = await _setup(admin, factory)
    rows = _rows((await admin.get("/api/findings?kind=findings")).json())

    lucky_a, lucky_b = rows[("alpha", "testssl.LUCKY13")], rows[("beta", "testssl.LUCKY13")]
    # у gamma риск принят: в пометке «та же открытая находка» ее нет
    assert lucky_a["shared_count"] == 1 and lucky_a["shared_assets"] == [{"id": ids["beta"], "name": "beta"}]
    assert lucky_b["shared_assets"] == [{"id": ids["alpha"], "name": "alpha"}]
    assert lucky_a["shared_key"] and lucky_a["shared_key"] == lucky_b["shared_key"]
    assert rows[("alpha", f"svc.{CVE}")]["shared_count"] == 1
    assert rows[("alpha", f"svc.{CVE}")]["shared_key"] != lucky_a["shared_key"]
    # другой адрес, адрес сайта, частный адрес - без пометки
    for key in (("delta", "testssl.LUCKY13"), ("alpha", "http.hsts_missing"), ("alpha", "exposure.public_port.22"),
                ("delta", "exposure.public_port.22")):
        assert rows[key]["shared_count"] == 0 and rows[key]["shared_key"] == "" and rows[key]["shared_assets"] == []

    # вкладка «Риск принят»: у gamma та же служба открыта на alpha и beta
    accepted = (await admin.get("/api/findings?status=accepted")).json()
    assert [(f["asset_name"], f["shared_count"]) for f in accepted] == [("gamma", 2)]

    # список одного объекта: пометка та же, другие объекты названы
    own = _rows((await admin.get(f"/api/findings?asset_id={ids['beta']}")).json())
    assert own[("beta", "testssl.LUCKY13")]["shared_assets"] == [{"id": ids["alpha"], "name": "alpha"}]

    # счетчики не сведены: каждая копия - своя находка своего объекта
    s = (await admin.get("/api/findings/summary")).json()
    assert s["open"]["low"] == 5 and s["open"]["medium"] == 4 and s["accepted"] == 1


async def test_hidden_assets_not_named(app, admin, factory):
    """Объект на паузе в пометку не входит, пока список не просят со скрытыми."""
    ids = await _setup(admin, factory)
    r = await admin.put(f"/api/assets/{ids['beta']}/show", json={"level": "pause", "reason": "test"})
    assert r.status_code == 200, r.text
    rows = _rows((await admin.get("/api/findings")).json())
    assert rows[("alpha", "testssl.LUCKY13")]["shared_count"] == 0
    rows = _rows((await admin.get("/api/findings?muted=true")).json())
    assert rows[("alpha", "testssl.LUCKY13")]["shared_assets"] == [{"id": ids["beta"], "name": "beta"}]


async def test_detail_related(app, admin, factory):
    ids = await _setup(admin, factory)
    rows = _rows((await admin.get("/api/findings?status=all")).json())

    d = (await admin.get(f"/api/findings/{rows[('alpha', 'testssl.LUCKY13')]['id']}")).json()
    assert [(x["asset_name"], x["status"], x["why"]) for x in d["related"]] == [
        ("beta", "open", "place"), ("gamma", "accepted", "place")]
    assert d["related"][0]["asset_kind"] == "site" and d["related"][0]["location"] == PLACE

    # версия службы сайта: та же находка на beta и та же CVE в образе сервера, где работает сайт
    d = (await admin.get(f"/api/findings/{rows[('alpha', f'svc.{CVE}')]['id']}")).json()
    assert [(x["asset_name"], x["status"], x["why"]) for x in d["related"]] == [
        ("beta", "open", "place"), ("srv", "fixed", "host")]

    # обратно: CVE образа сервера - на сайтах этого сервера; delta на другом адресе не связана
    srv = (await admin.get(f"/api/findings?asset_id={ids['srv']}&status=all")).json()
    d = (await admin.get(f"/api/findings/{srv[0]['id']}")).json()
    assert [(x["asset_name"], x["why"]) for x in d["related"]] == [("alpha", "site"), ("beta", "site")]

    # находка без общего места и без CVE - без связанных
    d = (await admin.get(f"/api/findings/{rows[('alpha', 'http.hsts_missing')]['id']}")).json()
    assert d["related"] == []
    d = (await admin.get(f"/api/findings/{rows[('alpha', 'exposure.public_port.22')]['id']}")).json()
    assert d["related"] == []


@pytest.mark.parametrize("location", [
    "192.0.2.10:443", "[2001:db8::1]:443", "192.0.2.10", "https://alpha.example.invalid:443", "alpha:443",
    "deb:openssl@3.0.2", "image:nginx:1.31.9|deb:nginx@1.31.9", "192.0.2.10:443/path", "1.2.3.4.5:80", "",
])
async def test_place_sql_matches_python(app, factory, location):
    """Условие индекса в SQL и разбор места в Python согласны (кроме публичности адреса - она в Python)."""
    async with factory() as db:
        # условие - константа модели, значение идет параметром
        in_sql = await db.scalar(text(f"SELECT {SHARED_PLACE_WHERE} FROM (SELECT :loc AS location) AS f"),  # noqa: S608
                                 {"loc": location})
    assert bool(in_sql) == bool(shared_place._PLACE.match(location))


def test_place_ip():
    assert shared_place.place_ip(PLACE) == "192.0.2.10"
    assert shared_place.place_ip("10.0.0.5:22") == ""
    assert shared_place.place_ip("https://alpha.example.invalid:443") == ""
    assert shared_place.place_ip("999.0.2.10:443") == ""
    assert shared_place.place_ip("") == ""


async def test_sibling_query_uses_partial_index(app, admin, factory):
    await _setup(admin, factory)
    async with factory() as db:
        await db.execute(text("SET LOCAL enable_seqscan = off"))
        sql = "EXPLAIN SELECT asset_id FROM findings WHERE findings." + SHARED_PLACE_WHERE  # noqa: S608
        plan = "\n".join((await db.execute(text(sql + " AND fingerprint = ANY(:fps)"), {"fps": ["x"]})).scalars())
    assert "ix_findings_shared_place" in plan, plan
