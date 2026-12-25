"""Граница скана и прием итога сканера (ревью 15.12.2026, пакет 4).

- большой итог (много находок) сдается сжатым в /finish-gz, а не роняет задачу result_too_large;
- места, которые сканер не проверил (unchecked), не закрывают прошлые находки; после 1.1.0 - по источнику и правилам
  (unchecked_by): неполный nuclei network не держит находки своей проверки сканера на том же порту;
- подтвержденное владение дает серверу по имени только веб-порты и истекает;
- собственные адреса панели сервер и подсеть не сканируют;
- правило области на публичный суффикс не ставится, fec0::/10 - внутренняя сеть;
- адрес файла подтверждения у http://host:443 - с портом.
"""

import gzip
import ipaddress
import json
from datetime import timedelta

from sqlalchemy import update

from app import scope, targets, verify
from app.config import get_settings
from app.models import Asset
from app.sessions import utcnow

from .conftest import add_rule, elevate, make_asset, scanner_client

HSTS = {"source": "http", "rule_id": "http.hsts_missing", "title": "HSTS header is missing", "severity": "low",
        "location": "https://10.20.30.121:8443"}
CERT = {"source": "tls_cert", "rule_id": "tls.cert_expired", "title": "TLS certificate has expired",
        "severity": "high", "location": "https://10.20.30.121:8443"}


async def _claim(app, admin, asset_id: int) -> dict:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        return (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()


async def _finish(app, spec: dict, result: dict, *, packed: bool = False):
    payload = {"runner": "s1", "status": "succeeded", "result": result}
    async with scanner_client(app) as s:
        if packed:
            return await s.post(f"/internal/jobs/{spec['id']}/finish-gz",
                                content=gzip.compress(json.dumps(payload).encode()),
                                headers={"content-type": "application/gzip"})
        return await s.post(f"/internal/jobs/{spec['id']}/finish", json=payload)


def _by_rule(rows):
    return {f["rule_id"]: f for f in rows}


async def _server(admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    return await make_asset(admin, "host", "10.20.30.121", "server-2")


# ---------------------------------------------------------------- большой итог
async def test_large_result_is_accepted_gzipped(app, admin):
    """2000 находок с длинными текстами - больше 512 КБ JSON: задача не падает, находки приняты."""
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    text = "Long description repeated for every location of the rule. " * 60
    items = [{"source": "nuclei", "rule_id": "nuclei.some-rule", "title": "Some rule", "severity": "low",
              "location": f"https://10.20.30.121:8443/p{i}", "description": text, "remediation": text}
             for i in range(2000)]
    result = {"profile": "standard", "findings": items, "coverage": ["nuclei"], "hosts": []}
    assert len(json.dumps(result)) > 512 * 1024
    async with scanner_client(app) as s:
        too_big = await s.post(f"/internal/jobs/{spec['id']}/finish",
                               content=json.dumps({"runner": "s1", "status": "succeeded", "result": result}),
                               headers={"content-type": "application/json"})
    assert too_big.status_code == 413
    r = await _finish(app, spec, result, packed=True)
    assert r.status_code == 200 and r.json() == {"accepted": True}
    job = (await admin.get(f"/api/jobs/{spec['id']}")).json()
    assert job["status"] == "succeeded" and job["result"]["findings_stats"]["new"] == 2000
    # повтор того же итога (сканер не дождался ответа) - задача уже закрыта
    assert (await _finish(app, spec, result, packed=True)).json() == {"accepted": False}


async def test_finish_checks_size_before_parsing(app, admin):
    """/finish без Content-Length (chunked) больше MAX_RESULT - 413 до разбора тела; кривой JSON и глубокая
    вложенность - 400, задача остается в работе."""
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    big = json.dumps({"runner": "s1", "status": "succeeded",
                      "result": {"profile": "standard", "findings": [], "pad": "a" * (600 * 1024)}}).encode()

    async def chunks():
        for i in range(0, len(big), 64 * 1024):
            yield big[i:i + 64 * 1024]

    async with scanner_client(app) as s:
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", content=chunks(),
                         headers={"content-type": "application/json"})
        assert r.status_code == 413
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", content=b"[" * 100_000 + b"]" * 100_000,
                         headers={"content-type": "application/json"})
        assert r.status_code == 400
        r = await s.post(f"/internal/jobs/{spec['id']}/finish", content=b"not json",
                         headers={"content-type": "application/json"})
        assert r.status_code == 400
    job = (await admin.get(f"/api/jobs/{spec['id']}")).json()
    assert job["status"] == "running"


async def test_finish_gz_rejects_bomb_and_garbage(app, admin):
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    async with scanner_client(app) as s:
        bomb = gzip.compress(b'{"runner": "s1", "status": "succeeded", "result": {"x": "' + b"a" * (17 << 20) + b'"}}')
        r = await s.post(f"/internal/jobs/{spec['id']}/finish-gz", content=bomb)
        assert r.status_code == 413
        r = await s.post(f"/internal/jobs/{spec['id']}/finish-gz", content=b"not gzip")
        assert r.status_code == 400
        deep = gzip.compress(b"[" * 100_000 + b"]" * 100_000)
        r = await s.post(f"/internal/jobs/{spec['id']}/finish-gz", content=deep)
        assert r.status_code == 400
        r = await s.post(f"/internal/jobs/{spec['id']}/finish-gz",
                         content=gzip.compress(json.dumps({"runner": "s1", "status": "weird"}).encode()))
        assert r.status_code == 400
    job = (await admin.get(f"/api/jobs/{spec['id']}")).json()
    assert job["status"] == "running"


# ---------------------------------------------------------------- не проверенные места
async def test_unchecked_location_keeps_http_and_cert_findings(app, admin):
    """Ошибка HTTP на порту (сканер шлет место в unchecked): HSTS и сертификат не «исправлены» и не мигают."""
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    await _finish(app, spec, {"profile": "standard", "findings": [HSTS, CERT], "coverage": ["http", "tls_cert"],
                              "hosts": []})
    spec = await _claim(app, admin, a["id"])
    r = await _finish(app, spec, {"profile": "standard", "findings": [], "coverage": ["http", "tls_cert"],
                                  "unchecked": ["https://10.20.30.121:8443", 5, ""], "hosts": []})
    assert r.json() == {"accepted": True}
    rows = _by_rule((await admin.get("/api/findings")).json())
    assert rows["http.hsts_missing"]["status"] == "open" and rows["tls.cert_expired"]["status"] == "open"
    # порт ответил, заголовок есть - теперь закрывается
    spec = await _claim(app, admin, a["id"])
    await _finish(app, spec, {"profile": "standard", "findings": [CERT], "coverage": ["http", "tls_cert"],
                              "hosts": []})
    rows = _by_rule((await admin.get("/api/findings?status=all")).json())
    assert rows["http.hsts_missing"]["status"] == "fixed" and rows["tls.cert_expired"]["status"] == "open"


async def test_unchecked_of_wrong_type_is_ignored(app, admin):
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    await _finish(app, spec, {"profile": "standard", "findings": [HSTS], "coverage": ["http"], "hosts": []})
    spec = await _claim(app, admin, a["id"])
    r = await _finish(app, spec, {"profile": "standard", "findings": [], "coverage": ["http"],
                                  "unchecked": "https://10.20.30.121:8443", "hosts": []})
    assert r.json() == {"accepted": True}
    rows = _by_rule((await admin.get("/api/findings?status=all")).json())
    assert rows["http.hsts_missing"]["status"] == "fixed"


REDIS_PLACE = "10.20.30.121:6379"
REDIS_SERVICE = {"source": "service", "rule_id": "service.redis_noauth", "title": "Redis without authentication",
                 "severity": "critical", "location": REDIS_PLACE}
REDIS_NUCLEI = {"source": "nuclei_network", "rule_id": "nuclei.exposed-redis",
                "title": "Redis Server - Unauthenticated Access", "severity": "high", "location": REDIS_PLACE}
OTHER_NUCLEI = {"source": "nuclei_network", "rule_id": "nuclei.CVE-2004-0656:banner", "title": "Old banner",
                "severity": "medium", "location": REDIS_PLACE}
REDIS_COVERAGE = ["service", "nuclei_network"]


async def _redis_rescan(app, admin, unchecked: dict) -> dict:
    """Первый скан находит три находки на порту Redis, второй (пароль поставлен) - ни одной, с unchecked из
    аргумента. Статусы находок по правилам после второго."""
    a = await _server(admin)
    spec = await _claim(app, admin, a["id"])
    await _finish(app, spec, {"profile": "standard", "findings": [REDIS_SERVICE, REDIS_NUCLEI, OTHER_NUCLEI],
                              "coverage": REDIS_COVERAGE, "hosts": []})
    spec = await _claim(app, admin, a["id"])
    r = await _finish(app, spec, {"profile": "standard", "findings": [], "coverage": REDIS_COVERAGE, "hosts": [],
                                  **unchecked})
    assert r.json() == {"accepted": True}
    return {k: v["status"] for k, v in _by_rule((await admin.get("/api/findings?status=all")).json()).items()}


async def test_unchecked_by_source_closes_other_sources_and_templates(app, admin):
    """Регрессия e2e 1.1.0: после requirepass шаблоны nuclei network, упавшие на порту Redis по таймауту, не держат
    открытыми находку своей проверки сканера (service) и exposed-redis, который отработал. Держится только находка
    упавшего шаблона (с суффиксом матчера). unchecked (все места, для бэкенда 1.1.0 и раньше) при unchecked_by
    не читается."""
    got = await _redis_rescan(app, admin, {
        "unchecked": [REDIS_PLACE],
        "unchecked_by": {"all": [], "sources": [{"source": "nuclei_network", "place": REDIS_PLACE,
                                                 "rules": ["nuclei.CVE-2004-0656", "nuclei.mongodb-unauth"]}]}})
    assert got == {"service.redis_noauth": "fixed", "nuclei.exposed-redis": "fixed",
                   "nuclei.CVE-2004-0656:banner": "open"}


async def test_unchecked_by_source_without_rules_holds_the_whole_source(app, admin):
    got = await _redis_rescan(app, admin, {"unchecked_by": {"sources": [
        {"source": "nuclei_network", "place": REDIS_PLACE}]}})
    assert got == {"service.redis_noauth": "fixed", "nuclei.exposed-redis": "open",
                   "nuclei.CVE-2004-0656:banner": "open"}


async def test_unchecked_by_all_holds_every_source(app, admin):
    got = await _redis_rescan(app, admin, {"unchecked_by": {"all": ["10.20.30.121:63"], "sources": []}})
    assert set(got.values()) == {"open"}


async def test_old_scanner_unchecked_list_still_holds_every_source(app, admin):
    """Сканер 1.1.0 и раньше шлет только список мест: на них не закрывается ничего, как раньше."""
    got = await _redis_rescan(app, admin, {"unchecked": [REDIS_PLACE]})
    assert set(got.values()) == {"open"}


async def test_unchecked_by_malformed_entries_err_on_the_safe_side(app, admin):
    """Испорченные правила - весь источник на месте, без понятного источника - все источники места; запись без места
    и не словарь пропускаются."""
    got = await _redis_rescan(app, admin, {"unchecked_by": {"sources": [
        {"source": "nuclei_network", "place": REDIS_PLACE, "rules": "nuclei.CVE-2004-0656"}, 7, {"source": "x"}]}})
    assert got == {"service.redis_noauth": "fixed", "nuclei.exposed-redis": "open",
                   "nuclei.CVE-2004-0656:banner": "open"}


async def test_unchecked_by_entry_without_source_holds_every_source(app, admin):
    got = await _redis_rescan(app, admin, {"unchecked_by": {"sources": [{"source": 5, "place": REDIS_PLACE}]}})
    assert set(got.values()) == {"open"}


def test_parse_unchecked_formats():
    from app.findings import parse_unchecked
    assert parse_unchecked({}) == ((), ())
    assert parse_unchecked({"unchecked": ["a:1", "a:1", "", 5]}) == (("a:1",), ())
    assert parse_unchecked({"unchecked": ["a:1"], "unchecked_by": {"all": ["b:2"], "sources": [
        {"source": "nuclei", "place": "http://b:80", "rules": ["nuclei.x", "nuclei.x"]},
        {"source": "nuclei", "place": "http://b:80", "rules": ["nuclei.x", 3]}]}}) == (
        ("b:2",), (("nuclei", "http://b:80", ("nuclei.x",)), ("nuclei", "http://b:80", ())))
    # unchecked_by не словарь - старый формат
    assert parse_unchecked({"unchecked": ["a:1"], "unchecked_by": ["b:2"]}) == (("a:1",), ())


# ---------------------------------------------------------------- подтверждение владения
async def _verified_host(admin, factory, fake_dns, name="srv.example.invalid", ip="8.8.8.40", age=timedelta(0)):
    fake_dns[name] = [ip]
    a = await make_asset(admin, "host", name)
    assert (await admin.delete(f"/api/assets/{a['id']}/scan-approval")).status_code == 200
    async with factory() as db:
        await db.execute(update(Asset).where(Asset.id == a["id"])
                         .values(verified_method="http", verified_at=utcnow() - age))
        await db.commit()
    return a


async def test_verified_host_by_name_gets_web_ports_only(app, admin, factory, fake_dns):
    a = await _verified_host(admin, factory, fake_dns)
    spec = await _claim(app, admin, a["id"])
    assert spec["targets"]["ips"] == ["8.8.8.40"]
    assert spec["asset"]["web_only"] is True and "listen_ports" not in spec["asset"]
    async with scanner_client(app) as s:
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={"runner": "s1", "status": "succeeded"})
    # одобрение администратора - все порты
    await elevate(admin)
    assert (await admin.post(f"/api/assets/{a['id']}/scan-approval", json={})).status_code == 200
    spec = await _claim(app, admin, a["id"])
    assert "web_only" not in spec["asset"]


async def test_expired_verification_does_not_allow_scan(app, admin, factory, fake_dns):
    a = await _verified_host(admin, factory, fake_dns, age=verify.VERIFY_TTL + timedelta(days=1))
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "standard"})
    assert r.status_code == 403 and r.json()["detail"] == {"code": "out_of_scope", "reason": "not_approved"}
    # пассивный профиль к цели не обращается - можно
    r = await admin.post(f"/api/assets/{a['id']}/jobs", json={"kind": "external", "profile": "passive"})
    assert r.status_code == 201


def test_is_verified_ttl():
    class A:
        verified_method, verified_at = "dns", utcnow() - timedelta(days=10)

    assert verify.is_verified(A())
    A.verified_at = utcnow() - verify.VERIFY_TTL - timedelta(seconds=1)
    assert not verify.is_verified(A())
    A.verified_method, A.verified_at = "", utcnow()
    assert not verify.is_verified(A())


def test_well_known_url_keeps_non_default_port():
    p = targets.parse("site", "http://example.invalid:443")
    assert verify.well_known_urls(p) == ["http://example.invalid:443/.well-known/kaskan-verify.txt"]
    p = targets.parse("site", "https://example.invalid")
    assert verify.well_known_urls(p) == ["https://example.invalid/.well-known/kaskan-verify.txt"]
    p = targets.parse("site", "https://example.invalid:80")
    assert verify.well_known_urls(p) == ["https://example.invalid:80/.well-known/kaskan-verify.txt"]
    p = targets.parse("host", "srv.example.invalid")
    assert verify.well_known_urls(p) == ["https://srv.example.invalid/.well-known/kaskan-verify.txt",
                                         "http://srv.example.invalid/.well-known/kaskan-verify.txt"]


# ---------------------------------------------------------------- собственные адреса панели
async def test_panel_own_addresses_are_out_of_scope(app, admin, monkeypatch, fake_dns):
    # адрес выхода из настройки (любой, в том числе внутренний) и публичный адрес имени панели
    monkeypatch.setattr(get_settings(), "scan_egress", "192.0.2.50")
    monkeypatch.setattr(get_settings(), "panel_url", "https://8.8.4.4")
    for ip in ("192.0.2.50", "8.8.4.4"):
        srv = await make_asset(admin, "host", ip, allow_internal=True)
        r = await admin.post(f"/api/assets/{srv['id']}/jobs", json={"kind": "external", "profile": "standard"})
        assert r.status_code == 403 and r.json()["detail"]["reason"] == "panel_address", ip
    # подсеть - без адресов панели
    net = await make_asset(admin, "network", "192.0.2.48/29", allow_internal=True)
    spec = await _claim(app, admin, net["id"])
    assert "192.0.2.50" not in spec["targets"]["ips"] and "192.0.2.49" in spec["targets"]["ips"]
    # сайт по имени на том же адресе (общий балансировщик) - можно: запрос идет в свой виртуальный хост
    fake_dns["shop.example.invalid"] = ["8.8.4.4"]
    site = await make_asset(admin, "site", "https://shop.example.invalid")
    r = await admin.post(f"/api/assets/{site['id']}/jobs", json={"kind": "discovery", "profile": "standard"})
    assert r.status_code == 201, r.text


def test_decide_panel_address_and_web_only():
    host = targets.parse("host", "srv.example.invalid")
    ip = ipaddress.ip_address("8.8.8.70")  # публичный адрес: документационные не глобальные (внутренняя сеть)
    own = [ipaddress.ip_network("8.8.8.70/32")]
    assert scope.decide(host, "standard", True, scope.Rules(), [ip], own=own).reason == "panel_address"
    got = scope.decide(host, "standard", True, scope.Rules(), [ip])
    assert got.allowed and got.web_only
    assert not scope.decide(host, "standard", True, scope.Rules(), [ip], approved=True).web_only
    # правило на имя - решение администратора: все порты
    rules = scope.Rules(domains=("example.invalid",))
    assert not scope.decide(host, "standard", True, rules, [ip]).web_only
    # IP-адрес сервера с подтверждением файлом на самом адресе - как раньше
    by_ip = targets.parse("host", "8.8.8.70")
    assert not scope.decide(by_ip, "standard", True, scope.Rules()).web_only
    # пассивный профиль к цели не обращается
    assert scope.decide(host, "passive", False, scope.Rules(), own=own).allowed


# ---------------------------------------------------------------- правила и классы адресов
def test_site_local_ipv6_is_private():
    assert scope.ip_class(ipaddress.ip_address("fec0::1")) == "private"
    assert scope.network_class(ipaddress.ip_network("fec0::/64")) == "private"
    assert scope.ip_class(ipaddress.ip_address("2001:4860:4860::8888")) == "public"


async def test_public_suffix_rule_is_refused(admin):
    await elevate(admin)
    for value in ("co.uk", "*.github.io", "s3.amazonaws.com"):
        r = await admin.post("/api/scope-rules", json={"kind": "domain", "value": value})
        assert r.status_code == 422, (value, r.text)
    r = await admin.post("/api/scope-rules", json={"kind": "domain", "value": "shop.co.uk"})
    assert r.status_code == 201
