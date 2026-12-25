"""Этап 8: события, доставка по каналам, радар CVE, поверхность атаки.

Внешние сервисы (Telegram, crt.sh, RDAP) подменяются httpx.MockTransport,
токены и адреса синтетические.
"""

import datetime as dt
import hashlib
import hmac
import json

import httpx
import pytest
from sqlalchemy import select, update

from app import secretbox
from app.models import Alert, AppSetting, NotifyChannel, Vuln, WatchTerm
from app.notify import deliver, senders, watch
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, add_rule, elevate, login, make_asset, make_client, scanner_client
from tests.test_findings import HSTS, REDIS

TOKEN = "123456789:" + "A" * 35  # noqa: S105 - синтетический


SCANNED = [22, 443, 6379, 8080, 8443, 8888]


def scan_result(ports: list[tuple[int, str]], findings: list | None = None,
                scanned: list[int] | None = SCANNED) -> dict:
    res = {"profile": "standard", "findings": findings or [], "coverage": ["service", "http"],
           "hosts": [{"ip": "10.20.30.121", "open_ports": [{"port": p, "service": s} for p, s in ports]}],
           "summary": {"hosts_up": 1, "open_ports": len(ports)}}
    if scanned is not None:
        res["scanned_ports"] = scanned
    return res


async def _scan(app, admin, asset_id: int, result: dict, kind: str = "external") -> dict:
    r = await admin.post(f"/api/assets/{asset_id}/jobs", json={"kind": kind, "profile": "standard"})
    assert r.status_code == 201, r.text
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        await s.post(f"/internal/jobs/{spec['id']}/finish", json={"runner": "s1", "status": "succeeded",
                                                                     "result": result})
    return (await admin.get(f"/api/jobs/{spec['id']}")).json()


async def _alerts(admin, **params) -> list[dict]:
    q = "&".join(f"{k}={v}" for k, v in params.items())
    return (await admin.get(f"/api/alerts?{q}")).json()


async def test_scan_alerts_and_port_diff(app, admin):
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121", "server-2")
    await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (443, "https")], [HSTS]))
    first = await _alerts(admin)
    # первый скан: новая находка есть, портов «открылось» нет - сравнивать не с чем
    assert [x["kind"] for x in first] == ["finding_new"] and "HSTS" in first[0]["text_en"]

    job = await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (6379, "redis"), (8888, "")], [HSTS, REDIS]))
    assert job["result"]["port_diff"] == {"opened": [["10.20.30.121", 6379], ["10.20.30.121", 8888]],
                                          "closed": [["10.20.30.121", 443]]}
    rows = await _alerts(admin)
    kinds = [(x["kind"], x["severity"]) for x in rows]
    assert ("port_opened", "high") in kinds and ("port_opened", "medium") in kinds and ("port_closed", "info") in kinds
    assert ("finding_new", "critical") in kinds
    redis = next(x for x in rows if x["kind"] == "port_opened" and "6379" in x["text_ru"])
    assert redis["text_ru"] == "server-2: открыт порт tcp/6379 (redis) - 10.20.30.121"
    assert redis["details"]["short"]["ru"] == {"what": "Открыт порт tcp/6379 (redis)", "facts": ["10.20.30.121"]}
    assert redis["link"].startswith("#/scans/") and redis["asset_name"] == "server-2"

    # тот же порт снова «открылся» (закрыли и открыли) в течение 6 часов - без повторного оповещения
    await _scan(app, admin, a["id"], scan_result([(22, "ssh")], [HSTS, REDIS]))
    await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (6379, "redis")], [HSTS, REDIS]))
    assert sum(1 for x in await _alerts(admin, kind="port_opened") if "6379" in x["text_en"]) == 1
    assert len(await _alerts(admin, severity="high")) >= 2


async def test_port_diff_compares_common_ports_only(app, admin):
    """Регрессия e2e8: быстрая проверка после внешней и старой быстрой давала ложные «открыт порт»."""
    await add_rule(admin, "cidr", "10.20.30.0/24")
    a = await make_asset(admin, "host", "10.20.30.121", "server-2")
    # старая быстрая проверка без списка портов: открыт только ssh
    await _scan(app, admin, a["id"], scan_result([(22, "ssh")], scanned=None), kind="discovery")
    # внешняя проверка уже видит redis и web, но список у нее другой и старая быстрая без списка - не сравниваем
    job = await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (6379, "redis"), (8080, "http")],
                                                       scanned=[22, 6379, 8080, 9000]))
    assert job["result"]["port_diff"]["opened"] == [] and "skipped" in job["result"]["port_diff"]
    # быстрая проверка после внешней: сравнение по общим портам, нового нет
    job = await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (6379, "redis"), (8080, "http"), (5000, "")],
                                                       scanned=[22, 5000, 6379, 8080]), kind="discovery")
    assert job["result"]["port_diff"] == {"opened": [], "closed": []}  # 5000 внешняя не проверяла
    # во внешней 9000 проверялся и был закрыт; теперь открыт - событие
    job = await _scan(app, admin, a["id"], scan_result([(22, "ssh"), (6379, "redis"), (8080, "http"), (9000, "")],
                                                       scanned=[22, 6379, 8080, 9000]))
    assert job["result"]["port_diff"]["opened"] == []  # прошлая быстрая 9000 не проверяла
    assert not [x for x in await _alerts(admin, kind="port_opened")]


async def test_package_vulns_are_aggregated(app, admin, factory):
    from app import findings
    from app.models import Job

    a = await make_asset(admin)
    async with factory() as db:
        job = Job(asset_id=a["id"], kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        items = [{"source": "pkg", "rule_id": f"CVE-2099-{i:04d}", "title": f"CVE-2099-{i:04d} in openssl",
                  "severity": "high", "location": f"deb:openssl|{i}", "package": "openssl",
                  "priority": "P1" if i == 0 else "P3"} for i in range(30)]
        await findings.ingest(db, job, items, ["pkg"], sources=["pkg"])
        await db.commit()
    rows = await _alerts(admin)
    assert len(rows) == 1 and rows[0]["kind"] == "vulns_new" and rows[0]["severity"] == "high"
    assert rows[0]["details"]["count"] == 30 and rows[0]["details"]["priorities"] == {"P1": 1, "P3": 29}
    assert rows[0]["text_ru"] == "192.0.2.10: срочно обновить пакеты: 1 CVE - openssl; еще 29 CVE ниже приоритетом"
    assert rows[0]["text_en"] == "192.0.2.10: Update packages now: 1 CVE - openssl; 29 CVEs more of lower priority"


# ---------------------------------------------------------------- доставка
class FakeTelegram:
    def __init__(self, fail: int = 0):
        self.sent: list[dict] = []
        self.fail = fail

    def handler(self, req: httpx.Request) -> httpx.Response:
        assert req.url.path.startswith(f"/bot{TOKEN}/")
        if req.url.path.endswith("/getUpdates"):
            return httpx.Response(200, json={"ok": True, "result": [
                {"update_id": 1, "message": {"chat": {"id": -100500, "title": "ops", "type": "group"}}},
                {"update_id": 2, "message": {"chat": {"id": 42, "first_name": "Ivan", "type": "private"}}}]})
        if self.fail:
            self.fail -= 1
            return httpx.Response(502, json={"ok": False, "error_code": 502, "description": "Bad Gateway"})
        self.sent.append(json.loads(req.content))
        return httpx.Response(200, json={"ok": True, "result": {"message_id": len(self.sent)}})


def _channel(**over) -> NotifyChannel:
    base = dict(id=1, name="ops", type="telegram", enabled=True, config={"token": TOKEN, "chat_id": "-100500"},
                min_severity="medium", kinds=[], mode="instant", digest_hour=8, language="ru", last_alert_id=0,
                digest_alert_id=0, sent_ids=[], fail_count=0, next_try_at=None, last_digest_at=None, pending_action="",
                discovered=[])
    base.update(over)
    return NotifyChannel(**base)


async def _add_alerts(db, *specs) -> list[Alert]:
    rows = [Alert(kind=k, severity=s, text_ru=f"ru {k} {s}", text_en=f"en {k} {s}", link="#/assets/1")
            for k, s in specs]
    db.add_all(rows)
    await db.flush()
    return rows


async def test_delivery_filters_retries_and_digest(app, factory):
    tg = FakeTelegram(fail=1)
    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(tg.handler),
                                                  base_url="https://api.telegram.org") as http:
        rows = await _add_alerts(db, ("port_opened", "medium"), ("port_closed", "info"), ("finding_new", "critical"))
        ch = _channel()
        db.add(ch)
        await db.flush()
        now = utcnow() + deliver.HOLD  # событие ждет окно сведения
        # первая попытка упала - повтор позже, курсор не двигается
        assert await deliver.process_channel(db, http, ch, "https://kaskan.example.invalid", now) == 0
        assert ch.fail_count == 1 and ch.next_try_at > now and ch.last_alert_id == 0 and "502" in ch.last_error
        assert TOKEN not in ch.last_error
        assert await deliver.process_channel(db, http, ch, "", now) == 0  # пауза еще идет
        sent = await deliver.process_channel(db, http, ch, "https://kaskan.example.invalid", ch.next_try_at)
        assert sent == 2 and ch.last_alert_id == rows[-1].id and ch.fail_count == 0
        texts = [m["text"] for m in tg.sent]
        assert "ru port_opened medium" in texts[0] and "info" not in " ".join(texts)  # инфо ниже порога
        assert '<a href="https://kaskan.example.invalid/#/assets/1">' in texts[0]
        assert all(m["chat_id"] == "-100500" and m["parse_mode"] == "HTML" for m in tg.sent)

        # фильтр по видам событий
        ch.kinds = ["finding_new"]
        await _add_alerts(db, ("port_opened", "high"), ("finding_new", "high"))
        assert await deliver.process_channel(db, http, ch, "", ch.next_try_at or now) == 1

        # тест канала и поиск чатов
        ch.pending_action = "discover"
        await deliver.process_channel(db, http, ch, "", now)
        assert {c["id"] for c in ch.discovered} == {"-100500", "42"} and ch.pending_action == ""
        ch.pending_action = "test"
        before = len(tg.sent)
        await deliver.process_channel(db, http, ch, "", now)
        assert len(tg.sent) == before + 1 and "тестовое" in tg.sent[-1]["text"]

        # дайджест раз в сутки в заданный час
        dg = _channel(id=2, mode="digest", digest_hour=now.hour, min_severity="low", last_alert_id=0)
        db.add(dg)
        await db.flush()
        before = len(tg.sent)
        assert await deliver.process_channel(db, http, dg, "", now) >= 3
        assert len(tg.sent) == before + 1 and "сводка" in tg.sent[-1]["text"]
        assert await deliver.process_channel(db, http, dg, "", now) == 0  # второй раз за день - нет
        await db.rollback()


async def test_broken_channel_skips_after_max_fails(app, factory):
    tg = FakeTelegram(fail=100)
    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(tg.handler)) as http:
        rows = await _add_alerts(db, ("finding_new", "high"), ("finding_new", "high"))
        ch = _channel(config={"token": TOKEN, "chat_id": "1"})
        db.add(ch)
        await db.flush()
        t = utcnow() + deliver.HOLD
        for _ in range(deliver.MAX_FAILS):
            await deliver.process_channel(db, http, ch, "", t)
            t = ch.next_try_at or t
        assert ch.last_alert_id == rows[0].id  # первое событие пропущено после MAX_FAILS попыток
        await db.rollback()


def test_validate_and_public_config():
    cfg = senders.validate("telegram", {"token": TOKEN, "chat_id": "-100500"})
    assert senders.public_config("telegram", cfg) == {"bot": "123456789", "chat_id": "-100500", "api_url": ""}
    for bad in ({"token": "nope"}, {"token": TOKEN, "chat_id": "drop table"}):
        with pytest.raises(ValueError):
            senders.validate("telegram", bad)
    em = senders.validate("email", {"host": "smtp.example.invalid", "port": 587, "from": "kaskan@example.invalid",
                                    "to": ["ops@example.invalid"], "username": "u", "password": "p"})
    assert "password" not in senders.public_config("email", em) and senders.public_config("email", em)["password_set"]
    with pytest.raises(ValueError):
        senders.validate("webhook", {"url": "https://user:pw@hooks.example.invalid/x"})
    wh = senders.validate("webhook", {"url": "https://hooks.example.invalid/x?token=abc", "secret": "s"})
    assert senders.public_config("webhook", wh) == {"url": "https://hooks.example.invalid", "secret_set": True}


async def test_webhook_signature_and_forbidden_address():
    got = {}

    def handler(req):
        got["body"], got["sig"] = req.content, req.headers.get("x-kaskan-signature")
        return httpx.Response(204)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        await senders.webhook(http, {"url": "https://192.0.2.50/hook", "secret": "k"}, {"type": "test"})
        assert got["sig"] == "sha256=" + hmac.new(b"k", got["body"], hashlib.sha256).hexdigest()
        for url in ("http://127.0.0.1:8000/x", "http://169.254.169.254/latest", "http://[::1]/x"):
            with pytest.raises(senders.SendError):
                await senders.webhook(http, {"url": url, "secret": ""}, {"type": "test"})


# ---------------------------------------------------------------- радар и поверхность
async def test_radar(app, factory):
    now = utcnow()
    async with factory() as db:
        assert await watch.radar(db, now) == 0  # первый запуск - только курсор
        db.add(WatchTerm(term="examplesoft"))
        db.add_all([
            Vuln(id="CVE-2099-0101", title="RCE in ExampleSoft Server", description="", severity="CRITICAL",
                 cvss_score=9.8, published=now, first_seen_at=now + dt.timedelta(seconds=1)),
            Vuln(id="CVE-2099-0102", title="Old bug in examplesoft", description="", severity="LOW",
                 published=now - dt.timedelta(days=400), first_seen_at=now + dt.timedelta(seconds=1)),
            Vuln(id="CVE-2099-0103", title="Unrelated", description="", severity="HIGH", kev=True,
                 kev_added=now, kev_seen_at=now, kev_name="Example Router RCE",
                 first_seen_at=now - dt.timedelta(days=30)),
        ])
        await db.flush()
        await watch.radar(db, now + dt.timedelta(minutes=10))
        # только свои CVE: другие тесты в той же базе могли оставить свежие записи KEV
        mine = Alert.details["cve"].astext.in_(["CVE-2099-0101", "CVE-2099-0102", "CVE-2099-0103"])
        rows = (await db.scalars(select(Alert).where(mine).order_by(Alert.id))).all()
        assert {(r.kind, r.details.get("cve")) for r in rows} == {("cve_radar", "CVE-2099-0101"),
                                                                   ("kev_added", "CVE-2099-0103")}
        assert next(r for r in rows if r.kind == "cve_radar").severity == "critical"
        await watch.radar(db, now + dt.timedelta(minutes=20))
        assert len((await db.scalars(select(Alert).where(mine))).all()) == 2  # без повторов
        await db.rollback()


def test_surface_parsers():
    assert watch.registrable_domain("www.shop.example.co.uk") == "example.co.uk"
    assert watch.registrable_domain("api.example.com") == "example.com"
    assert watch.registrable_domain("192.0.2.1") is None and watch.registrable_domain("x.example.invalid") is None
    names = watch.parse_crtsh([{"name_value": "*.example.com\nwww.example.com"},
                               {"name_value": "mail.example.com\nevil.com\nexample.com.evil.net"}], "example.com")
    assert names == {"example.com", "www.example.com", "mail.example.com"}
    vcard = ["vcard", [["fn", {}, "text", "Example Registrar"]]]
    exp, reg = watch.parse_rdap({"events": [{"eventAction": "expiration", "eventDate": "2099-01-15T00:00:00Z"}],
                                 "entities": [{"roles": ["registrar"], "vcardArray": vcard}]})
    assert exp.year == 2099 and reg == "Example Registrar"


async def test_surface_asset(app, admin, factory):
    from app.models import Asset

    a = await make_asset(admin, "site", "https://shop.example.com", "shop")
    names = {"v": ["shop.example.com", "www.example.com"]}
    expiry = {"v": "2099-01-01T00:00:00Z"}

    def handler(req):
        if req.url.host == "crt.sh":
            return httpx.Response(200, json=[{"name_value": n} for n in names["v"]])
        return httpx.Response(200, json={"events": [{"eventAction": "expiration", "eventDate": expiry["v"]}]})

    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        asset = await db.get(Asset, a["id"])
        now = utcnow()
        r = await watch.surface_asset(db, http, asset, now)
        assert r["names"] == 2 and r["new"] == 0  # первое заполнение без оповещения
        names["v"].append("staging.example.com")
        expiry["v"] = (now + dt.timedelta(days=5)).isoformat()
        await db.execute(update(AppSetting).values(value="x"))
        from app.models import DomainStatus

        await db.execute(update(DomainStatus).values(checked_at=now - dt.timedelta(days=2)))
        r = await watch.surface_asset(db, http, asset, now)
        assert r["new"] == 1 and r["expires_in_days"] in (4, 5)
        await db.commit()
    rows = await _alerts(admin)
    kinds = {x["kind"]: x for x in rows}
    assert "staging.example.com" in kinds["subdomain_new"]["text_en"] and kinds["domain_expiring"]["severity"] == "high"
    surf = (await admin.get(f"/api/assets/{a['id']}/surface")).json()
    assert surf["domain"] == "example.com" and len(surf["names"]) == 3


# ---------------------------------------------------------------- API
async def test_channels_api(app, admin, factory):
    # каналы шлют секреты наружу: изменения - с подтверждением пароля (test_access_hardening.py)
    await elevate(admin)
    r = await admin.post("/api/notify/channels", json={"name": "ops", "type": "telegram",
                                                       "config": {"token": "bad"}})
    assert r.json()["detail"] == "bad_bot_token"
    r = await admin.post("/api/notify/channels", json={"name": "ops", "type": "telegram", "kinds": ["port_opened"],
                                                       "config": {"token": TOKEN, "chat_id": ""}})
    assert r.status_code == 201, r.text
    ch = r.json()
    assert TOKEN not in r.text and ch["config"] == {"bot": "123456789", "chat_id": "", "api_url": ""}
    # секрет не затирается, если при изменении его не прислали
    r = await admin.patch(f"/api/notify/channels/{ch['id']}", json={"config": {"chat_id": "-100500", "token": ""}})
    assert r.status_code == 200 and r.json()["config"]["chat_id"] == "-100500"
    async with factory() as db:
        stored = (await db.get(NotifyChannel, ch["id"])).config
        assert stored["token"].startswith("enc:v1:") and TOKEN not in json.dumps(stored)  # в базе зашифрован
        assert secretbox.unseal_channel("telegram", stored)["token"] == TOKEN
    assert (await admin.post(f"/api/notify/channels/{ch['id']}/discover")).json()["pending_action"] == "discover"
    assert TOKEN not in (await admin.get("/api/notify/channels")).text
    assert (await admin.patch(f"/api/notify/channels/{ch['id']}", json={"kinds": ["nope"]})).status_code == 400

    await elevate(admin)  # пользователи по-прежнему с подтверждением пароля
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get("/api/notify/channels")).status_code == 403
        assert (await v.post("/api/notify/watch", json={"term": "nginx"})).status_code == 403
        assert (await v.get("/api/alerts")).status_code == 200
    assert (await admin.post("/api/notify/watch", json={"term": "nginx"})).status_code == 201
    assert (await admin.post("/api/notify/watch", json={"term": "nginx"})).status_code == 409
    assert (await admin.post("/api/notify/watch", json={"term": "a%b"})).status_code == 400
    audit = {e["action"] for e in (await admin.get("/api/audit")).json()}
    assert {"notify_channel_create", "notify_channel_update", "watch_add"} <= audit
    assert (await admin.delete(f"/api/notify/channels/{ch['id']}")).status_code == 204


# ---------------------------------------------------------------- надежность notifier (ревью)
async def test_cursor_waits_for_alert_of_unfinished_transaction(app, factory):
    """Номер события выдается при вставке, а видно оно после commit. Событие с меньшим номером из еще
    идущей транзакции появляется позже большего - курсор не должен его перескочить."""
    got: list[int] = []

    def handler(req: httpx.Request) -> httpx.Response:
        got.append(json.loads(req.content)["alert"]["id"])
        return httpx.Response(204)

    def alert(text: str) -> Alert:
        return Alert(kind="finding_new", severity="critical", text_ru=text, text_en=text)

    async with factory() as slow, factory() as fast, factory() as db, \
            httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        start = await deliver.max_alert_id(db)
        early = alert("early")
        slow.add(early)
        await slow.flush()  # номер выдан, транзакция еще идет
        late = alert("late")
        fast.add(late)
        await fast.commit()
        assert late.id > early.id
        ch = _channel(id=None, name="hook", type="webhook", config={"url": "https://192.0.2.50/hook", "secret": ""},
                      last_alert_id=start)
        db.add(ch)
        await db.flush()
        assert await deliver.process_channel(db, http, ch, "", utcnow()) == 1
        assert got == [late.id] and ch.last_alert_id == start and ch.sent_ids == [late.id]
        await slow.commit()
        assert await deliver.process_channel(db, http, ch, "", utcnow()) == 1
        assert got == [late.id, early.id] and ch.last_alert_id == late.id and ch.sent_ids == []
        await db.rollback()
        await db.execute(Alert.__table__.delete().where(Alert.id.in_([early.id, late.id])))
        await db.commit()


async def test_channel_error_with_nul_does_not_break_commit(app, factory):
    """Текст ошибки и имена чатов от внешнего сервиса с NUL или одиночным суррогатом: раньше flush
    падал, откатывался весь проход notifier, и другие каналы получали те же сообщения снова."""
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/getUpdates"):
            return httpx.Response(200, content=b'{"ok": true, "result": ["junk", {"message": "junk"}, '
                                                b'{"message": {"chat": {"id": 7, "type": "private", '
                                                rb'"first_name": "a\u0000b", "last_name": 5}}}]}')
        return httpx.Response(200, content=rb'{"ok": false, "error_code": 400, "description": "bad\u0000 \ud800"}')

    async with factory() as db, httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        rows = await _add_alerts(db, ("finding_new", "critical"))
        ch = _channel(id=None, config={"token": TOKEN, "chat_id": "1"}, last_alert_id=rows[0].id - 1)
        db.add(ch)
        await db.flush()
        await deliver.process_channel(db, http, ch, "", utcnow() + deliver.HOLD)
        assert ch.fail_count == 1 and "bad" in ch.last_error and "\x00" not in ch.last_error
        await db.flush()
        ch.pending_action = "discover"
        await deliver.process_channel(db, http, ch, "", utcnow() + deliver.HOLD)
        assert ch.discovered == [{"id": "7", "title": "ab 5", "type": "private"}]
        await db.flush()
        await db.rollback()


async def test_check_address_bad_names_and_cloud_metadata():
    # метка длиннее 63 или пустая: getaddrinfo бросал UnicodeError мимо SendError, канал без паузы
    # повторял отправку каждые 5 секунд, а ошибка не доходила до настроек канала
    for host in ("a" * 64 + ".example.invalid", "a..example.invalid"):
        with pytest.raises(senders.SendError, match="dns"):
            await senders.check_address(host, 443, "webhook")
    for ip in ("fd00:ec2::254", "100.100.100.200", "::ffff:100.100.100.200", "192.0.0.192"):
        with pytest.raises(senders.SendError, match="not allowed"):
            await senders.check_address(ip, 443, "webhook")


async def test_notifier_prune_leaves_old_alerts_to_retention(app, factory):
    """Старые события удаляет ночная чистка по сроку из настроек (365, 730 дней, «хранить всегда»),
    notifier раньше удалял все старше 180 дней и отменял выбранный срок."""
    async with factory() as db:
        old = Alert(kind="port_closed", severity="info", text_ru="old", text_en="old",
                    created_at=utcnow() - dt.timedelta(days=200))
        db.add(old)
        await db.flush()
        await deliver.prune(db)
        assert await db.scalar(select(Alert.id).where(Alert.id == old.id)) == old.id
        await db.rollback()


def test_surface_parsers_untrusted_shapes():
    assert watch.parse_crtsh(["junk", None, 5, {"name_value": "a.example.com"}], "example.com") == {"a.example.com"}
    assert watch.parse_rdap([]) == (None, "") and watch.parse_rdap("x") == (None, "")
    assert watch.parse_rdap({"events": "x", "entities": [{"roles": ["registrar"], "vcardArray": ["vcard"]},
                                                         "junk", {"roles": "registrar"}]}) == (None, "")
    exp, _ = watch.parse_rdap({"events": ["junk", {"eventAction": "expiration", "eventDate": "2099-01-15T00:00:00"}]})
    assert exp is not None and exp.tzinfo is not None and exp - utcnow() > dt.timedelta(days=1)


async def test_surface_failure_of_one_site_does_not_stop_others(app, admin, factory, monkeypatch):
    """Сбой одного сайта (недоверенный ответ, ошибка базы) раньше откатывал весь проход по сайтам,
    и он повторялся каждый час с тем же итогом. Теперь у каждого сайта своя транзакция."""
    a = await make_asset(admin, "site", "https://one.example.com", "surface-one")
    b = await make_asset(admin, "site", "https://two.example.com", "surface-two")
    seen = []

    async def fake(db, http, asset, now):
        seen.append(asset.id)
        if asset.id == a["id"]:
            raise TypeError("broken answer")
        return {"domain": "example.com"}

    monkeypatch.setattr(watch, "surface_asset", fake)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as http:
        assert await watch.surface(factory, http) >= 2
        assert {a["id"], b["id"]} <= set(seen)
        seen.clear()
        assert await watch.surface(factory, http) == 0  # оба отмечены проверенными, повтор через сутки
    async with factory() as db:
        keys = set((await db.scalars(select(AppSetting.key))).all())
        assert {f"{watch.SURFACE_KEY}{a['id']}", f"{watch.SURFACE_KEY}{b['id']}"} <= keys


async def test_radar_failure_does_not_roll_back_deliveries(app, factory, monkeypatch):
    """Радар и горячее идут в том же проходе notifier после доставки. Их сбой раньше откатывал и
    курсоры каналов - отправленные сообщения уходили снова."""
    import importlib

    notify_main = importlib.import_module("app.notify.__main__")
    sent: list[int] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(json.loads(req.content)["alert"]["id"])
        return httpx.Response(204)

    async def broken(db, now=None):
        raise RuntimeError("hot list failed")

    async with factory() as db:
        start = await deliver.max_alert_id(db)
        a = Alert(kind="finding_new", severity="critical", text_ru="x", text_en="x")
        ch = _channel(id=None, name="radar-fail", type="webhook", last_alert_id=start,
                      config={"url": "https://192.0.2.50/hook", "secret": ""})
        db.add_all([a, ch])
        await db.commit()
    monkeypatch.setattr(watch, "hot_pass", broken)
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            with pytest.raises(RuntimeError):
                await notify_main.tick(factory, http, "", {"radar": -1e9})
        async with factory() as db:
            assert sent == [a.id] and (await db.get(NotifyChannel, ch.id)).last_alert_id == a.id
    finally:
        async with factory() as db:
            await db.execute(NotifyChannel.__table__.delete().where(NotifyChannel.id == ch.id))
            await db.execute(Alert.__table__.delete().where(Alert.id == a.id))
            await db.commit()
