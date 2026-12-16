"""Поверхность атаки сайта: куда резолвятся имена из журналов сертификатов и добавление их объектами.

DNS подменен (conftest.fake_dns и свои подмены verify.lookup), сетевых запросов нет. Адреса -
документационные: 198.51.100.0/24 тесты считают публичной сетью (scope.ip_class подменен),
192.0.2.0/24 остается частной, служебный адрес - loopback.
"""

import datetime as dt
import ipaddress
from contextlib import asynccontextmanager

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import httpx
import pytest
from sqlalchemy import select, update

from app import jobs, scope, surface, verify
from app.models import AppSetting, Asset, Job, SurfaceName
from app.notify import watch
from app.sessions import utcnow

from .conftest import elevate, login, make_asset, make_client

REAL_LOOKUP = verify.lookup  # до подмены в conftest.fake_dns
PW_OPERATOR = "Operator-pass-000790"
PARENT = "shop.example.invalid"
PUBLIC_NET = ipaddress.ip_network("198.51.100.0/24")


@pytest.fixture(autouse=True)
def public_testnet(monkeypatch):
    real = scope.ip_class

    def ip_class(ip):
        return "public" if ip in PUBLIC_NET else real(ip)

    monkeypatch.setattr(scope, "ip_class", ip_class)


@asynccontextmanager
async def _operator(app, admin):
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "oper2", "role": "operator", "password": PW_OPERATOR})
    assert r.status_code == 201, r.text
    async with make_client(app) as c:
        assert (await login(c, "oper2", PW_OPERATOR)).status_code == 200
        yield c


async def _parent(admin, fake_dns, **extra):
    fake_dns[PARENT] = ["198.51.100.10"]
    return await make_asset(admin, "site", f"https://{PARENT}", "shop", **extra)


async def _names(factory, asset_id, *names, **dns_cols):
    now = utcnow()
    async with factory() as db:
        for n in names:
            db.add(SurfaceName(asset_id=asset_id, name=n, first_seen_at=now, last_seen_at=now, **dns_cols))
        await db.commit()


async def _audit(admin, action):
    return (await admin.get("/api/audit", params={"action": action})).json()


# ---------------------------------------------------------------- GET
async def test_get_shows_dns_without_private_addresses_and_existing_assets(app, admin, factory, fake_dns):
    p = await _parent(admin, fake_dns)
    now = utcnow()
    await _names(factory, p["id"], "pub.shop.example.invalid", dns_state="public",
                 addresses=["198.51.100.1", "198.51.100.2"], cname="edge.cdn.example.invalid", resolved_at=now)
    # адреса частного имени в базе быть не должно, но и записанные раньше наружу не уходят
    await _names(factory, p["id"], "intra.shop.example.invalid", dns_state="private", addresses=["192.0.2.5"],
                 resolved_at=now)
    await _names(factory, p["id"], "new.shop.example.invalid")
    await _names(factory, p["id"], "api.shop.example.invalid", dns_state="none", addresses=[], resolved_at=now)
    api = await make_asset(admin, "site", "http://api.shop.example.invalid:8080", "api")

    r = await admin.get(f"/api/assets/{p['id']}/surface")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["can_add"] is True
    by = {n["name"]: n for n in body["names"]}
    pub = by["pub.shop.example.invalid"]
    assert pub["dns"] == {"state": "public", "addresses": ["198.51.100.1", "198.51.100.2"],
                          "cname": "edge.cdn.example.invalid"}
    assert pub["resolved_at"] and pub["last_seen_at"] and pub["asset"] is None
    assert by["intra.shop.example.invalid"]["dns"] == {"state": "private", "addresses": [], "cname": ""}
    assert "192.0.2.5" not in r.text
    assert by["new.shop.example.invalid"]["dns"] is None and by["new.shop.example.invalid"]["resolved_at"] is None
    assert by["api.shop.example.invalid"]["asset"] == {"id": api["id"], "name": "api"}  # по хосту, не по цели

    async with _operator(app, admin) as op:
        r = await op.get(f"/api/assets/{p['id']}/surface")
        assert r.status_code == 200 and r.json()["can_add"] is False


# ---------------------------------------------------------------- resolve
async def test_operator_resolves_once_a_minute(app, admin, factory, fake_dns, monkeypatch):
    p = await _parent(admin, fake_dns)
    other = await make_asset(admin, "site", "https://other.example.invalid", "other")
    names = ["pub", "intra", "loop", "gone", "slow", "alias", "many"]
    await _names(factory, p["id"], *(f"{n}.{PARENT}" for n in names))
    fake = {
        f"pub.{PARENT}": verify.Lookup([ipaddress.ip_address("198.51.100.20")]),
        f"intra.{PARENT}": verify.Lookup([ipaddress.ip_address("198.51.100.21"), ipaddress.ip_address("192.0.2.21")]),
        f"loop.{PARENT}": verify.Lookup([ipaddress.ip_address("192.0.2.22"), ipaddress.ip_address("127.0.0.1")]),
        f"gone.{PARENT}": verify.Lookup([], cname="Dangling.Example.Invalid."),
        f"slow.{PARENT}": verify.Lookup([], error=True),
        f"alias.{PARENT}": verify.Lookup([ipaddress.ip_address("198.51.100.23")], cname="bad name\n<x>"),
        f"many.{PARENT}": verify.Lookup([ipaddress.ip_address(f"198.51.100.{i}") for i in range(30, 36)]),
    }
    asked: list[str] = []

    async def lookup(host):
        asked.append(host)
        return fake[host]

    monkeypatch.setattr(verify, "lookup", lookup)
    async with _operator(app, admin) as op:
        r = await op.post(f"/api/assets/{p['id']}/surface/resolve")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["can_add"] is False
        by = {n["name"].split(".")[0]: n["dns"] for n in body["names"]}
        assert by["pub"] == {"state": "public", "addresses": ["198.51.100.20"], "cname": ""}
        assert by["intra"] == {"state": "private", "addresses": [], "cname": ""}
        assert by["loop"] == {"state": "forbidden", "addresses": [], "cname": ""}  # служебный адрес важнее
        assert by["gone"] == {"state": "none", "addresses": [], "cname": "dangling.example.invalid"}
        assert by["slow"]["state"] == "error"
        assert by["alias"] == {"state": "public", "addresses": ["198.51.100.23"], "cname": ""}  # мусор не хранится
        assert len(by["many"]["addresses"]) == surface.MAX_ADDRESSES
        assert "192.0.2.21" not in r.text and "127.0.0.1" not in r.text
        assert sorted(asked) == sorted(f"{n}.{PARENT}" for n in names)
        async with factory() as db:
            row = await db.get(SurfaceName, (p["id"], f"intra.{PARENT}"))
            assert row.dns_state == "private" and row.addresses == [] and row.resolved_at is not None

        r = await op.post(f"/api/assets/{p['id']}/surface/resolve")
        assert r.status_code == 429 and r.json()["detail"] == "rate_limited" and r.headers["retry-after"] == "60"
        # лимит - на объект
        assert (await op.post(f"/api/assets/{other['id']}/surface/resolve")).status_code == 200
        assert (await op.post("/api/assets/999999/surface/resolve")).status_code == 404

        # прошла минута
        async with factory() as db:
            await db.execute(update(AppSetting).where(AppSetting.key == f"surface_resolve:{p['id']}")
                             .values(value=(utcnow() - dt.timedelta(seconds=61)).isoformat()))
            await db.commit()
        assert (await op.post(f"/api/assets/{p['id']}/surface/resolve")).status_code == 200


async def test_resolve_all_respects_total_deadline(monkeypatch):
    import asyncio

    async def lookup(host):
        if host.startswith("hang"):
            await asyncio.sleep(10)
        return verify.Lookup([ipaddress.ip_address("198.51.100.40")])

    monkeypatch.setattr(verify, "lookup", lookup)
    monkeypatch.setattr(surface, "NAME_TIMEOUT", 0.05)
    got = await surface.resolve_all(["hang.example.invalid", "ok.example.invalid", "ok.example.invalid"])
    assert got["ok.example.invalid"].state == "public" and got["hang.example.invalid"].state == "error"
    # общий срок вышел: имени нет в ответе, его состояние не трогается
    monkeypatch.setattr(surface, "TOTAL_TIMEOUT", 0.05)
    monkeypatch.setattr(surface, "NAME_TIMEOUT", 5.0)
    got = await surface.resolve_all(["hang.example.invalid", "ok.example.invalid"])
    assert "hang.example.invalid" not in got and got["ok.example.invalid"].state == "public"


async def test_lookup_reads_cname_and_tells_nxdomain_from_failure(monkeypatch):
    def msg(name, rtype, lines):
        return dns.message.from_text(
            f"id 1\nopcode QUERY\nrcode NOERROR\nflags QR RD RA\n;QUESTION\n{name}. IN {rtype}\n;ANSWER\n"
            + "\n".join(lines) + "\n")

    cname = "www.example.invalid. 300 IN CNAME Edge.CDN.example.invalid."

    class Resolver:
        lifetime = None

        async def resolve(self, qname, rtype):
            n = qname.to_text(omit_final_dot=True)
            if n == "www.example.invalid":
                if rtype == "A":
                    m = msg(n, "A", [cname, "edge.cdn.example.invalid. 300 IN A 198.51.100.50"])
                    return dns.resolver.Answer(qname, dns.rdatatype.A, dns.rdataclass.IN, m)
                raise dns.resolver.NoAnswer(response=msg(n, "AAAA", [cname]))
            if n == "gone.example.invalid":
                m = msg(n, "A", ["gone.example.invalid. 300 IN CNAME old.example.invalid."])
                raise dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: m})
            raise dns.exception.Timeout()

    monkeypatch.setattr(dns.asyncresolver, "Resolver", Resolver)
    lk = await REAL_LOOKUP("www.example.invalid")
    assert lk.addresses == [ipaddress.ip_address("198.51.100.50")] and not lk.error
    assert surface.classify(lk) == surface.Dns("public", ("198.51.100.50",), "edge.cdn.example.invalid")
    lk = await REAL_LOOKUP("gone.example.invalid")
    assert surface.classify(lk) == surface.Dns("none", (), "old.example.invalid")
    assert surface.classify(await REAL_LOOKUP("slow.example.invalid")).state == "error"
    assert surface.classify(await REAL_LOOKUP("bad..name")).state == "error"


# ---------------------------------------------------------------- add
async def test_operator_cannot_add_and_limits(app, admin, factory, fake_dns):
    p = await _parent(admin, fake_dns)
    await _names(factory, p["id"], f"new.{PARENT}")
    async with _operator(app, admin) as op:
        r = await op.post(f"/api/assets/{p['id']}/surface/add", json={"names": [f"new.{PARENT}"]})
        assert r.status_code == 403
    url = f"/api/assets/{p['id']}/surface/add"
    assert (await admin.post(url, json={"names": []})).status_code == 422
    assert (await admin.post(url, json={"names": [f"n{i}.{PARENT}" for i in range(51)]})).status_code == 422
    assert (await admin.post(url, json={"names": ["x" * 256]})).status_code == 422
    r = await admin.post("/api/assets/999999/surface/add", json={"names": ["a.example.invalid"]})
    assert r.status_code == 404
    async with factory() as db:
        assert await db.scalar(select(Asset.id).where(Asset.target == f"https://new.{PARENT}")) is None


async def test_add_skips_with_reasons_and_inherits_parent(admin, factory, fake_dns):
    g = (await admin.post("/api/groups", json={"name": "Shop"})).json()
    p = await _parent(admin, fake_dns, group_id=g["id"], criticality="high", owner="team-web", tags=["web", "pci"])
    names = ["new", "intra", "loop", "gone", "api", "stale"]
    # сохраненное состояние не важно: адрес проверяется по свежему DNS
    await _names(factory, p["id"], *(f"{n}.{PARENT}" for n in names), dns_state="public",
                 addresses=["198.51.100.60"], resolved_at=utcnow())
    fake_dns.update({f"new.{PARENT}": ["198.51.100.61"], f"intra.{PARENT}": ["198.51.100.62", "192.0.2.62"],
                     f"loop.{PARENT}": ["127.0.0.1"], f"api.{PARENT}": ["198.51.100.63"],
                     f"stale.{PARENT}": ["192.0.2.64"]})
    await make_asset(admin, "site", f"https://api.{PARENT}", "api")

    r = await admin.post(f"/api/assets/{p['id']}/surface/add", json={"scan": False, "names": [
        f"new.{PARENT}", f"NEW.{PARENT}.", f"intra.{PARENT}", f"loop.{PARENT}", f"gone.{PARENT}", f"api.{PARENT}",
        f"stale.{PARENT}", "other.example.invalid", f"https://new.{PARENT}/", f"new.{PARENT}:8443", "bad name",
    ]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert [(c["name"], c["scan"]) for c in body["created"]] == [(f"new.{PARENT}", None)]
    reasons = {(s["name"], s["reason"]) for s in body["skipped"]}
    assert reasons == {
        (f"intra.{PARENT}", "internal"), (f"loop.{PARENT}", "forbidden"), (f"gone.{PARENT}", "no_address"),
        (f"api.{PARENT}", "exists"), (f"stale.{PARENT}", "internal"), ("other.example.invalid", "not_in_surface"),
        (f"https://new.{PARENT}/", "invalid"), (f"new.{PARENT}:8443", "invalid"), ("bad name", "invalid"),
    }
    new_id = body["created"][0]["id"]
    a = (await admin.get(f"/api/assets/{new_id}")).json()
    assert a["kind"] == "site" and a["target"] == f"https://new.{PARENT}" and a["name"] == f"new.{PARENT}"
    assert a["group_id"] == g["id"] and a["criticality"] == "high" and a["owner"] == "team-web"
    assert sorted(a["tags"]) == ["pci", "web"] and "shop" in a["notes"]
    assert a["scan_approved"] is True and a["scan_approved_by"] == "admin" and a["allow_internal"] is False
    created = await _audit(admin, "asset_create")
    assert [x["detail"] for x in created if x["target"] == f"site:https://new.{PARENT}"] == [
        f"certificate logs of site:https://{PARENT}"]
    approved = await _audit(admin, "asset_scan_approve")
    assert [x["detail"] for x in approved if x["target"] == f"site:https://new.{PARENT}"] == ["create"]
    async with factory() as db:
        assert await db.scalar(select(Job.id).where(Job.asset_id == new_id)) is None
    # повтор: объект уже есть, в списке имен он отмечен
    r = await admin.post(f"/api/assets/{p['id']}/surface/add", json={"names": [f"new.{PARENT}"]})
    assert r.json() == {"created": [], "skipped": [{"name": f"new.{PARENT}", "reason": "exists"}]}
    surf = (await admin.get(f"/api/assets/{p['id']}/surface")).json()
    assert {n["name"]: n["asset"] for n in surf["names"]}[f"new.{PARENT}"] == {"id": new_id, "name": f"new.{PARENT}"}


async def test_add_queues_standard_scan_or_explains(admin, factory, fake_dns):
    p = await _parent(admin, fake_dns)
    await _names(factory, p["id"], f"one.{PARENT}", f"two.{PARENT}")
    fake_dns.update({f"one.{PARENT}": ["198.51.100.71"], f"two.{PARENT}": ["198.51.100.72"]})
    r = await admin.post(f"/api/assets/{p['id']}/surface/add", json={"names": [f"one.{PARENT}"]})
    assert r.status_code == 200, r.text
    one = r.json()["created"][0]
    assert one["scan"] == "queued"
    async with factory() as db:
        job = await db.scalar(select(Job).where(Job.asset_id == one["id"]))
        assert (job.kind, job.profile, job.status, job.requested_by) == ("external", "standard", "queued", "admin")
    assert any(x["target"] == f"site:https://one.{PARENT}" for x in await _audit(admin, "job_create"))

    # сканы на паузе: объект создан, скан не поставлен - с причиной
    async with factory() as db:
        await jobs.set_paused(db, True)
        await db.commit()
    r = await admin.post(f"/api/assets/{p['id']}/surface/add", json={"names": [f"two.{PARENT}"]})
    two = r.json()["created"][0]
    assert two["scan"] == "skipped:scans_paused"
    assert (await admin.get(f"/api/assets/{two['id']}")).status_code == 200
    async with factory() as db:
        assert await db.scalar(select(Job.id).where(Job.asset_id == two["id"])) is None


# ---------------------------------------------------------------- фоновый проход
async def test_background_pass_resolves_new_and_stale_names(admin, factory, fake_dns, monkeypatch):
    # .invalid - зарезервированный домен, проход его пропускает; здесь он «настоящий»
    monkeypatch.setattr(watch, "RESERVED_TLDS", watch.RESERVED_TLDS - {"invalid"})
    p = await _parent(admin, fake_dns)
    crt = {"v": [PARENT, f"www.{PARENT}", f"intra.{PARENT}"]}
    fake_dns.update({f"www.{PARENT}": ["198.51.100.81"], f"intra.{PARENT}": ["192.0.2.81"]})
    asked: list[str] = []
    fake_lookup = verify.lookup

    async def lookup(host):
        asked.append(host)
        return await fake_lookup(host)

    monkeypatch.setattr(verify, "lookup", lookup)

    def handler(req):
        # к самим именам - ни одного запроса: только crt.sh и RDAP
        assert req.url.host in ("crt.sh", "rdap.org"), req.url
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": n} for n in crt["v"]])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        now = utcnow()
        async with factory() as db:
            asset = await db.get(Asset, p["id"])
            res = await watch.surface_asset(db, http, asset, now)
            await db.commit()
        assert res["dns"] == {"resolved": 3, "pending": 0}
        async with factory() as db:
            rows = {r.name: r for r in (await db.scalars(select(SurfaceName))).all()}
        assert (rows[PARENT].dns_state, rows[PARENT].addresses) == ("public", ["198.51.100.10"])
        assert (rows[f"www.{PARENT}"].dns_state, rows[f"intra.{PARENT}"].dns_state) == ("public", "private")
        assert rows[f"intra.{PARENT}"].addresses == []

        # через сутки: новое имя и устаревший ответ резолвятся, свежий - нет
        asked.clear()
        crt["v"].append(f"beta.{PARENT}")
        fake_dns[f"www.{PARENT}"] = ["198.51.100.82"]
        async with factory() as db:
            await db.execute(update(SurfaceName).where(SurfaceName.name == f"www.{PARENT}")
                             .values(resolved_at=now - dt.timedelta(days=2)))
            await db.commit()
        async with factory() as db:
            asset = await db.get(Asset, p["id"])
            res = await watch.surface_asset(db, http, asset, now)
            await db.commit()
        assert sorted(asked) == sorted([f"beta.{PARENT}", f"www.{PARENT}"]) and res["dns"]["resolved"] == 2
        async with factory() as db:
            rows = {r.name: r for r in (await db.scalars(select(SurfaceName))).all()}
        assert rows[f"www.{PARENT}"].addresses == ["198.51.100.82"] and rows[f"beta.{PARENT}"].dns_state == "none"
