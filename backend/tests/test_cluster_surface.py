"""Поверхность атаки кластера: имена приложений из маршрутов Ingress и HTTPRoute снимка.

Имена сами не сканируются: админ видит их на вкладке «Поверхность атаки» объекта-кластера и добавляет
нужные объектами-сайтами. Непубличные (wildcard, IP, .test, .local, имя без точки) хранятся с причиной,
не резолвятся и не добавляются. DNS подменен, сетевых запросов нет; .invalid в этих тестах считается
публичной зоной (как в test_surface_add.py), .test - внутренней. 198.51.100.0/24 - «публичная» сеть.
"""

import datetime as dt
import gzip
import ipaddress
import json
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select

from app import scope, surface, verify
from app.api import k8s as k8s_api
from app.models import Alert, Asset, Job, SurfaceName
from app.notify import watch
from app.sessions import utcnow

from .conftest import make_asset

API = "https://192.0.2.20:6443"
PUBLIC_NET = ipaddress.ip_network("198.51.100.0/24")
PARITY = json.loads((Path(__file__).parent / "k8s_parity.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def public_testnet(monkeypatch):
    real = scope.ip_class
    monkeypatch.setattr(scope, "ip_class", lambda ip: "public" if ip in PUBLIC_NET else real(ip))
    # .invalid здесь - «настоящая» публичная зона, .test остается зарезервированной
    monkeypatch.setattr(watch, "RESERVED_TLDS", watch.RESERVED_TLDS - {"invalid"})


def snapshot(ingresses=(), routes=(), errors=()):
    return {"version": {"git_version": "v1.36.6+k3s1", "platform": "linux/amd64"}, "nodes": [], "namespaces": [],
            "pods": [], "network_policies": [], "cluster_role_bindings": [], "role_bindings": [], "cluster_roles": [],
            "service_accounts": [], "ingresses": list(ingresses), "http_routes": list(routes), "errors": list(errors)}


def route(ns, name, *hosts):
    return {"namespace": ns, "name": name, "hosts": list(hosts)}


async def _store(factory, asset_id, doc):
    async with factory() as db:
        asset = await db.get(Asset, asset_id)
        result = await k8s_api.store(db, asset, None, gzip.compress(json.dumps(doc).encode()), requested_by="t")
        await db.commit()
        return result


async def _rows(factory, asset_id) -> dict[str, SurfaceName]:
    async with factory() as db:
        return {r.name: r for r in (await db.scalars(select(SurfaceName).where(SurfaceName.asset_id == asset_id)))}


# ---------------------------------------------------------------- прием снимка
async def test_snapshot_routes_become_surface_names(admin, factory):
    c = await make_asset(admin, kind="cluster", target=API, name="prod-k0s")
    doc = snapshot(
        ingresses=[route("shop-prod", "web", "Shop.Example.Invalid", "shop.example.invalid.",
                         "www.shop.example.invalid")],
        routes=[
            route("shop-prod", "admin", "admin.shop.example.invalid", "link.shop.example.invalid"),
            # то же имя в другом пространстве имен и маршруте: одна строка, маршруты вместе
            route("apps", "admin-mirror", "admin.shop.example.invalid"),
            route("shop-rehearsal", "partners", "partners.sp-rehearsal.test", "*.wild.example.invalid",
                  "192.0.2.7", "intranet-app", "api.apps.svc.cluster.local", "web.apps.svc", "bad name", "x" * 300),
        ])
    result = await _store(factory, c["id"], doc)
    assert result["surface"] == {"names": 10, "removed": 0, "new": 0}
    rows = await _rows(factory, c["id"])
    assert set(rows) == {"shop.example.invalid", "www.shop.example.invalid", "admin.shop.example.invalid",
                         "link.shop.example.invalid", "partners.sp-rehearsal.test", "*.wild.example.invalid",
                         "192.0.2.7", "intranet-app", "api.apps.svc.cluster.local", "web.apps.svc"}
    assert all(r.source == "k8s" and r.first_seen_at == r.last_seen_at and r.dns_state is None for r in rows.values())
    shop = rows["shop.example.invalid"]
    assert (shop.namespace, shop.routes, shop.not_public) == ("shop-prod", ["Ingress shop-prod/web"], "")
    adm = rows["admin.shop.example.invalid"]
    assert adm.namespace == "apps" and adm.routes == ["HTTPRoute apps/admin-mirror", "HTTPRoute shop-prod/admin"]
    assert {n: r.not_public for n, r in rows.items() if r.not_public} == {
        "partners.sp-rehearsal.test": "internal", "*.wild.example.invalid": "wildcard", "192.0.2.7": "ip",
        "intranet-app": "internal", "api.apps.svc.cluster.local": "internal", "web.apps.svc": "internal"}
    # в снимке маршруты только с именами хостов
    state = (await admin.get(f"/api/assets/{c['id']}/cluster")).json()
    assert state["report"]["http_routes"][0] == {"namespace": "shop-prod", "name": "admin",
                                                 "hosts": ["admin.shop.example.invalid", "link.shop.example.invalid"]}

    # следующий снимок: известные имена обновляют last_seen_at, пропавшие остаются, новые добавляются
    first = rows["admin.shop.example.invalid"].first_seen_at
    doc2 = snapshot(routes=[route("shop-prod", "admin", "admin.shop.example.invalid"),
                            route("shop-prod", "new", "new.shop.example.invalid")])
    assert (await _store(factory, c["id"], doc2))["surface"] == {"names": 2, "removed": 0, "new": 1}
    rows2 = await _rows(factory, c["id"])
    assert len(rows2) == 11
    assert rows2["admin.shop.example.invalid"].first_seen_at == first
    assert rows2["admin.shop.example.invalid"].last_seen_at > first
    assert rows2["admin.shop.example.invalid"].routes == ["HTTPRoute shop-prod/admin"]
    assert rows2["link.shop.example.invalid"].last_seen_at == rows["link.shop.example.invalid"].last_seen_at


async def test_names_gone_for_a_month_are_removed_only_when_routes_were_read(admin, factory):
    c = await make_asset(admin, kind="cluster", target=API)
    now = utcnow()
    async with factory() as db:
        await surface.sync_cluster(db, c["id"], snapshot(routes=[route("a", "r", "old.example.invalid",
                                                                       "kept.example.invalid")]), now)
        await db.commit()
    later = now + surface.CLUSTER_KEEP + dt.timedelta(hours=1)
    # маршруты не прочитаны (старая роль): ничего не удаляется
    async with factory() as db:
        stats = await surface.sync_cluster(db, c["id"], snapshot(errors=["http_routes: forbidden"]), later)
        await db.commit()
    assert stats == {"names": 0, "removed": 0, "new": 0} and len(await _rows(factory, c["id"])) == 2
    async with factory() as db:
        stats = await surface.sync_cluster(db, c["id"], snapshot(routes=[route("a", "r", "kept.example.invalid")]),
                                           later)
        await db.commit()
    assert stats == {"names": 1, "removed": 1, "new": 0}
    assert set(await _rows(factory, c["id"])) == {"kept.example.invalid"}


async def test_parity_snapshot_names(admin, factory):
    """Снимок из общего набора (помощник и сканер дают его одинаково) -> имена с источником k8s."""
    c = await make_asset(admin, kind="cluster", target=API)
    await _store(factory, c["id"], PARITY["expected"])
    rows = await _rows(factory, c["id"])
    assert {n: (r.namespace, r.not_public) for n, r in rows.items()} == {
        "shop.example.invalid": ("shop-prod", ""), "www.shop.example.invalid": ("shop-prod", ""),
        "admin.shop.example.invalid": ("shop-prod", ""), "link.shop.example.invalid": ("shop-prod", ""),
        "partners.sp-rehearsal.test": ("shop-rehearsal", "internal"),
        "*.wild.example.invalid": ("shop-rehearsal", "wildcard"), "ctlname": ("shop-rehearsal", "internal")}
    assert "must-not-leak" not in json.dumps([r.routes for r in rows.values()])


async def test_ct_names_keep_source_and_are_unchanged(admin, factory, fake_dns):
    """Регрессия: имена сайта из журналов сертификатов - source=ct, без namespace, резолвятся как раньше."""
    fake_dns["shop.example.invalid"] = ["198.51.100.10"]
    site = await make_asset(admin, "site", "https://shop.example.invalid", "shop")
    async with factory() as db:
        db.add(SurfaceName(asset_id=site["id"], name="www.shop.example.invalid", first_seen_at=utcnow(),
                           last_seen_at=utcnow()))
        await db.commit()
    fake_dns["www.shop.example.invalid"] = ["198.51.100.11"]
    body = (await admin.post(f"/api/assets/{site['id']}/surface/resolve")).json()
    assert body["asset_kind"] == "site" and body["domain"] == "example.invalid"
    (n,) = body["names"]
    assert (n["source"], n["namespace"], n["routes"], n["not_public"]) == ("ct", "", [], "")
    assert n["dns"]["addresses"] == ["198.51.100.11"]


# ---------------------------------------------------------------- оповещения о новых именах
async def _app_alerts(factory, asset_id) -> list[Alert]:
    async with factory() as db:
        return list((await db.scalars(select(Alert).where(Alert.kind == "cluster_app_new", Alert.asset_id == asset_id)
                                      .order_by(Alert.id))).all())


async def _sync(factory, asset_id, doc, now):
    async with factory() as db:
        stats = await surface.sync_cluster(db, asset_id, doc, now)
        await db.commit()
        return stats


async def test_new_public_cluster_name_alerts_once_and_links_to_surface(admin, factory):
    c = await make_asset(admin, kind="cluster", target=API, name="prod-k0s")
    base = [route("shop-prod", "web", "shop.example.invalid", "www.shop.example.invalid"),
            route("shop-rehearsal", "partners", "partners.sp-rehearsal.test")]
    # первая синхронизация кластера только запоминает имена: ни одного события, а не десятки
    first = await _store(factory, c["id"], snapshot(ingresses=base))
    assert first["surface"]["new"] == 0 and await _app_alerts(factory, c["id"]) == []
    assets_before = len((await admin.get("/api/assets")).json())

    # новое публичное имя - событие; внутренние, wildcard, IP и имя без точки - нет
    doc = snapshot(ingresses=base + [route("billing", "api", "pay.example.invalid")],
                   routes=[route("shop-rehearsal", "preview", "pr-7.sp-rehearsal.test", "app.local",
                                 "*.preview.example.invalid", "192.0.2.8", "intranet-app")])
    assert (await _store(factory, c["id"], doc))["surface"]["new"] == 1
    (a,) = await _app_alerts(factory, c["id"])
    assert a.severity == "medium" and a.link == f"#/assets/{c['id']}/surface" and not a.muted
    assert a.text_ru.startswith("prod-k0s: новое приложение в кластере: pay.example.invalid")
    assert "пространство имен billing, Ingress billing/api" in a.text_ru
    assert a.details["short"]["en"]["what"] == "New application in the cluster: pay.example.invalid"
    assert a.details["names"] == [{"name": "pay.example.invalid", "namespace": "billing",
                                   "routes": ["Ingress billing/api"]}] and a.details["count"] == 1

    # тот же снимок еще раз - имена известны, второго события нет
    assert (await _store(factory, c["id"], doc))["surface"]["new"] == 0
    assert len(await _app_alerts(factory, c["id"])) == 1

    # несколько новых имен - одно сводное событие; имя, уже добавленное сайтом (любой порт), не новое
    status = await make_asset(admin, "site", "https://status.example.invalid:8443", "status")
    doc3 = snapshot(ingresses=base + [route("billing", "api", "pay.example.invalid")],
                    routes=[route("ops", "status", "status.example.invalid"),
                            route("ops", "grafana", "grafana.example.invalid"),
                            route("crm", "web", "crm.example.invalid")])
    assert (await _store(factory, c["id"], doc3))["surface"]["new"] == 2
    alerts = await _app_alerts(factory, c["id"])
    assert len(alerts) == 2
    last = alerts[-1]
    assert last.details["count"] == 2 and [n["name"] for n in last.details["names"]] == [
        "crm.example.invalid", "grafana.example.invalid"]
    assert last.text_ru.startswith("prod-k0s: новые приложения в кластере: 2")
    assert "crm.example.invalid (crm), grafana.example.invalid (ops)" in last.text_ru
    assert "status.example.invalid" not in last.text_ru
    # сами имена не сканируются и объектами не становятся: новый объект - только сайт status
    assert len((await admin.get("/api/assets")).json()) == assets_before + 1
    async with factory() as db:
        assert await db.scalar(select(Job.id).where(Job.asset_id.not_in([c["id"], status["id"]]))) is None
    feed = (await admin.get("/api/alerts", params={"kind": "cluster_app_new"})).json()
    assert len(feed) == 2 and feed[0]["link"] == f"#/assets/{c['id']}/surface"


async def test_returning_name_within_retention_is_not_new(admin, factory):
    c = await make_asset(admin, kind="cluster", target=API)
    t0 = utcnow()
    both = snapshot(routes=[route("a", "r", "app.example.invalid", "blog.example.invalid")])
    only = snapshot(routes=[route("a", "r", "app.example.invalid")])
    assert (await _sync(factory, c["id"], both, t0))["new"] == 0
    assert (await _sync(factory, c["id"], only, t0 + dt.timedelta(days=10)))["new"] == 0
    # blog пропал на 20 дней и вернулся - меньше срока хранения, не новое
    assert (await _sync(factory, c["id"], both, t0 + dt.timedelta(days=20)))["new"] == 0
    assert await _app_alerts(factory, c["id"]) == []
    # пропал дольше срока хранения: строка удалена, возвращение - новое имя. app все это время в маршрутах,
    # хотя снимков не было больше месяца (кластер молчал), - не новое
    later = t0 + dt.timedelta(days=20) + surface.CLUSTER_KEEP + dt.timedelta(days=1)
    assert await _sync(factory, c["id"], only, later) == {"names": 1, "removed": 1, "new": 0}
    assert (await _sync(factory, c["id"], both, later + dt.timedelta(hours=1)))["new"] == 1
    (a,) = await _app_alerts(factory, c["id"])
    assert a.details["names"][0]["name"] == "blog.example.invalid"


async def test_names_wait_for_first_full_read_of_routes(admin, factory):
    """Старая роль без HTTPRoute: имена Ingress запоминаются молча. Первый снимок, где маршруты прочитаны
    полностью (роль обновили), тоже молчит, хотя имен HTTPRoute раньше не было. Дальше - события."""
    c = await make_asset(admin, kind="cluster", target=API)
    t0 = utcnow()
    ing = [route("a", "web", "app.example.invalid")]
    old_role = ["http_routes: forbidden"]
    assert (await _sync(factory, c["id"], snapshot(ingresses=ing, errors=old_role), t0))["new"] == 0
    ing2 = ing + [route("a", "web2", "app2.example.invalid")]
    assert (await _sync(factory, c["id"], snapshot(ingresses=ing2, errors=old_role),
                        t0 + dt.timedelta(hours=1)))["new"] == 0
    full = snapshot(ingresses=ing2, routes=[route("b", "r", *[f"r{i}.example.invalid" for i in range(30)])])
    assert (await _sync(factory, c["id"], full, t0 + dt.timedelta(hours=2)))["new"] == 0
    assert await _app_alerts(factory, c["id"]) == []
    more = snapshot(ingresses=ing2, routes=[route("b", "r", *[f"r{i}.example.invalid" for i in range(31)])])
    assert (await _sync(factory, c["id"], more, t0 + dt.timedelta(hours=3)))["new"] == 1
    assert len(await _app_alerts(factory, c["id"])) == 1


# ---------------------------------------------------------------- API
async def test_cluster_surface_api_resolve_and_add(admin, factory, fake_dns, monkeypatch):
    g = (await admin.post("/api/groups", json={"name": "Shop"})).json()
    c = await make_asset(admin, kind="cluster", target=API, name="prod-k0s", group_id=g["id"], criticality="high",
                         owner="team-web", tags=["k8s"])
    await _store(factory, c["id"], snapshot(routes=[
        route("shop-prod", "admin", "admin.shop.example.invalid", "link.shop.example.invalid"),
        route("shop-rehearsal", "partners", "partners.sp-rehearsal.test", "*.wild.example.invalid")]))
    body = (await admin.get(f"/api/assets/{c['id']}/surface")).json()
    assert body["asset_kind"] == "cluster" and body["domain"] is None and body["can_add"] is True
    by = {n["name"]: n for n in body["names"]}
    assert by["admin.shop.example.invalid"]["source"] == "k8s"
    assert by["admin.shop.example.invalid"]["namespace"] == "shop-prod"
    assert by["admin.shop.example.invalid"]["routes"] == ["HTTPRoute shop-prod/admin"]
    assert by["partners.sp-rehearsal.test"]["not_public"] == "internal"
    assert by["*.wild.example.invalid"]["not_public"] == "wildcard"

    # DNS - только публичные имена
    asked: list[str] = []
    fake_lookup = verify.lookup

    async def lookup(host):
        asked.append(host)
        return await fake_lookup(host)

    monkeypatch.setattr(verify, "lookup", lookup)
    fake_dns.update({"admin.shop.example.invalid": ["198.51.100.30"], "link.shop.example.invalid": ["192.0.2.31"]})
    body = (await admin.post(f"/api/assets/{c['id']}/surface/resolve")).json()
    assert sorted(asked) == ["admin.shop.example.invalid", "link.shop.example.invalid"]
    by = {n["name"]: n for n in body["names"]}
    assert by["admin.shop.example.invalid"]["dns"]["state"] == "public"
    assert by["link.shop.example.invalid"]["dns"]["state"] == "private"
    assert by["partners.sp-rehearsal.test"]["dns"] is None

    r = await admin.post(f"/api/assets/{c['id']}/surface/add", json={"scan": False, "names": [
        "admin.shop.example.invalid", "link.shop.example.invalid", "partners.sp-rehearsal.test",
        "*.wild.example.invalid", "other.example.invalid"]})
    assert r.status_code == 200, r.text
    out = r.json()
    assert [x["name"] for x in out["created"]] == ["admin.shop.example.invalid"]
    assert {(x["name"], x["reason"]) for x in out["skipped"]} == {
        ("link.shop.example.invalid", "internal"), ("partners.sp-rehearsal.test", "not_public"),
        ("*.wild.example.invalid", "not_public"), ("other.example.invalid", "not_in_surface")}
    new = (await admin.get(f"/api/assets/{out['created'][0]['id']}")).json()
    assert new["kind"] == "site" and new["target"] == "https://admin.shop.example.invalid"
    assert new["name"] == "admin.shop.example.invalid" and new["group_id"] == g["id"]
    assert new["criticality"] == "high" and new["owner"] == "team-web" and new["tags"] == ["k8s"]
    assert "prod-k0s" in new["notes"] and "HTTPRoute shop-prod/admin" in new["notes"]
    assert new["scan_approved"] is True
    created = (await admin.get("/api/audit", params={"action": "asset_create"})).json()
    assert [x["detail"] for x in created if x["target"] == "site:https://admin.shop.example.invalid"] == [
        f"cluster routes of cluster:{API}"]
    async with factory() as db:
        assert await db.scalar(select(Job.id).where(Job.asset_id == new["id"])) is None
    by = {n["name"]: n for n in (await admin.get(f"/api/assets/{c['id']}/surface")).json()["names"]}
    assert by["admin.shop.example.invalid"]["asset"] == {"id": new["id"], "name": "admin.shop.example.invalid"}


async def test_background_dns_resolves_public_cluster_names(admin, factory, fake_dns, monkeypatch):
    c = await make_asset(admin, kind="cluster", target=API)
    await _store(factory, c["id"], snapshot(routes=[route("a", "r", "app.example.invalid", "app.sp.test")]))
    fake_dns["app.example.invalid"] = ["198.51.100.40"]
    asked: list[str] = []
    fake_lookup = verify.lookup

    async def lookup(host):
        asked.append(host)
        return await fake_lookup(host)

    monkeypatch.setattr(verify, "lookup", lookup)
    assert await watch.cluster_dns(factory) == 1
    assert asked == ["app.example.invalid"]
    rows = await _rows(factory, c["id"])
    assert rows["app.example.invalid"].addresses == ["198.51.100.40"] and rows["app.sp.test"].dns_state is None
    # ответ свежий: следующий проход ничего не спрашивает
    asked.clear()
    assert await watch.cluster_dns(factory) == 0 and asked == []


# ---------------------------------------------------------------- роль
async def test_rbac_reads_routes_and_offers_role_update(admin):
    r = (await admin.get("/api/k8s/rbac")).json()
    pull = next(d for d in yaml.safe_load_all(r["yaml"]) if d and d["kind"] == "ClusterRole")
    assert {"apiGroups": ["gateway.networking.k8s.io"], "resources": ["httproutes"], "verbs": ["get", "list"]} in (
        pull["rules"])
    assert r["newer_kinds"] == ["ingresses", "http_routes"]
    for key, name in (("api", "kaskan-readonly"), ("agent", "kaskan-agent-readonly")):
        cmd = r["role_update"][key]
        assert cmd.startswith("kubectl apply -f - <<'KASKAN'\n") and cmd.endswith("KASKAN")
        (role,) = [d for d in yaml.safe_load_all(cmd.split("\n", 1)[1].rsplit("KASKAN", 1)[0]) if d]
        assert role["kind"] == "ClusterRole" and role["metadata"]["name"] == name and role["rules"] == pull["rules"]
        for rule in role["rules"]:
            assert set(rule["verbs"]) <= {"get", "list"} and not {"secrets", "configmaps", "*"} & set(rule["resources"])
    agent = next(d for d in yaml.safe_load_all(r["role_update"]["agent"].split("\n", 1)[1].rsplit("KASKAN", 1)[0]) if d)
    assert agent["metadata"]["labels"]["app.kubernetes.io/part-of"] == "kaskan"
