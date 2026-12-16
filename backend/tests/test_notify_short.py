"""Короткие оповещения: формат A, срочное сразу и остальное сводкой, сведение по объектам,
пачка при потоке, горячее один раз, заглушение.

Имена, CVE и адреса синтетические (CVE-2099-*, 192.0.2.0/24, example.invalid).
"""

import datetime as dt

import httpx
from sqlalchemy import delete, select

from app import alerts, findings
from app.alerts import fmt
from app.models import Alert, Asset, Finding, Job, NotifyDelivery, Vuln, WatchTerm
from app.notify import deliver, watch
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_alerts import FakeTelegram, _channel
from tests.test_hot import EXPLOIT, _vuln
from tests.test_threshold import REASON

PANEL = "https://kaskan.example.invalid"


def _alert(**over) -> Alert:
    base = dict(id=1, kind="finding_new", severity="critical", asset_id=7, text_ru="", text_en="", link="#/assets/7",
                details={"short": {"ru": {"what": "Redis без пароля", "facts": ["192.0.2.10:6379"]},
                                   "en": {"what": "Redis without a password", "facts": ["192.0.2.10:6379"]}},
                         "group": "g"}, muted=False, created_at=utcnow())
    base.update(over)
    return Alert(**base)


async def _assets(admin, factory, *names: str) -> list[Asset]:
    out = []
    for i, n in enumerate(names):
        a = await make_asset(admin, "host", f"192.0.2.{30 + i}", n)
        out.append(a["id"])
    async with factory() as db:
        return [await db.get(Asset, i) for i in out]


def _tg():
    tg = FakeTelegram()
    return tg, httpx.AsyncClient(transport=httpx.MockTransport(tg.handler))


# ---------------------------------------------------------------- формат
def test_render_short_format_and_escaping():
    a = _alert()
    text = deliver.render_telegram(a, "ru", PANEL, {7: "server-2"})
    assert text == ('🔴 <a href="https://kaskan.example.invalid/#/assets/7">server-2</a>\n'
                    "<b>Redis без пароля</b>\n192.0.2.10:6379")
    assert "Kaskan ·" not in text and "Открыть в панели" not in text
    # имя объекта и значения от сканера: HTML экранируется, переносы строк не подделывают строки сообщения
    evil = _alert(details={"short": {"ru": {"what": "Порт <b>x</b>\n🔴 fake: снова в норме",
                                            "facts": ["a\nb c", "x & y"]}}})
    text = deliver.render_telegram(evil, "ru", PANEL, {7: 'srv<script>"\n✅ ok'})
    lines = text.split("\n")
    assert len(lines) == 4
    assert lines[0] == ('🔴 <a href="https://kaskan.example.invalid/#/assets/7">'
                        "srv&lt;script&gt;&quot; ✅ ok</a>")
    assert lines[1] == "<b>Порт &lt;b&gt;x&lt;/b&gt; 🔴 fake: снова в норме</b>"
    assert lines[2:] == ["a b c", "x &amp; y"]
    # только клавиатурные символы
    assert fmt.field("«ёлка» — тест… · ок") == '"елка" - тест..., ок'
    assert fmt.flat("a\r\n\tb\x00c") == "a b c"
    # событие без объекта: фраза первой строкой и ссылкой в панель
    kev = _alert(asset_id=None, kind="hot_cve", link="#/vulns/CVE-2099-0001",
                 details={"short": {"ru": {"what": "Горячая уязвимость nginx",
                                           "facts": ["CVE-2099-0001 на server-1, server-2", "в KEV, есть эксплойт"]}}})
    assert deliver.render_telegram(kev, "ru", PANEL) == (
        '🚨 <b><a href="https://kaskan.example.invalid/#/vulns/CVE-2099-0001">Горячая уязвимость nginx</a></b>\n'
        "CVE-2099-0001 на server-1, server-2\nв KEV, есть эксплойт")
    # письмо: короткая тема и тот же текст
    subject, body = deliver.render_plain(a, "ru", PANEL, {7: "server-2"})
    assert subject == "server-2: Redis без пароля"
    assert body == "🔴 server-2\nRedis без пароля\n192.0.2.10:6379\n\nhttps://kaskan.example.invalid/#/assets/7"
    # старое событие без коротких полей - текст без имени объекта
    old = _alert(details={}, text_ru="server-2: новая находка: X", severity="high")
    assert deliver.render_telegram(old, "ru", "", {7: "server-2"}) == "🟠 server-2\n<b>Новая находка: X</b>"


async def test_short_texts_in_feed(app, admin, factory):
    """Тексты ленты и details.short: ядро с сотнями CVE - одной строкой, P1 с KEV - срочно."""
    (srv,) = await _assets(admin, factory, "server-1")
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-0301", state="PUBLISHED", kev=True, kev_added=utcnow(), title="x"))
        job = Job(asset_id=srv.id, kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        kernel = [{"source": "pkg", "rule_id": f"CVE-2099-{i:04d}", "title": "t", "severity": "low",
                   "location": f"deb:linux-image-6.8.0-1-generic|{i}", "package": "linux-image-6.8.0-1-generic",
                   "priority": "P4"} for i in range(455)]
        await findings.ingest(db, job, kernel, ["pkg"], sources=["pkg"])
        await db.commit()
    rows = (await admin.get("/api/alerts")).json()
    assert rows[0]["text_ru"] == "server-1: новые уязвимости пакетов: 455 CVE - ядро linux: 455 CVE"
    assert rows[0]["severity"] == "low"
    assert rows[0]["details"]["short"]["en"] == {"what": "New package vulnerabilities: 455 CVEs",
                                                 "facts": ["linux kernel: 455 CVEs"]}
    async with factory() as db:
        job = Job(asset_id=srv.id, kind="collect", profile="passive", status="succeeded")
        db.add(job)
        await db.flush()
        urgent = [{"source": "pkg", "rule_id": "CVE-2099-0301", "title": "t", "severity": "high",
                   "location": f"deb:{p}|1", "package": p, "priority": "P1", "cves": ["CVE-2099-0301"]}
                  for p in ("openssl", "libssl3")]
        urgent.append({"source": "pkg", "rule_id": "CVE-2099-0302", "title": "t", "severity": "high",
                       "location": "deb:curl|1", "package": "curl", "priority": "P2"})
        await findings.ingest(db, job, urgent, ["pkg"], sources=["pkg"])
        await db.commit()
    a = (await admin.get("/api/alerts")).json()[0]
    assert a["severity"] == "high"
    assert a["text_ru"] == "server-1: срочно обновить пакеты: 2 CVE - openssl, libssl3, curl; в KEV: CVE-2099-0301"


# ---------------------------------------------------------------- политика
async def test_smart_mode_sends_only_urgent_now(app, admin, factory):
    (srv,) = await _assets(admin, factory, "server-1")
    tg, http = _tg()
    async with factory() as db, http:
        asset = await db.get(Asset, srv.id)
        for sev in ("low", "medium", "high", "critical"):
            await alerts.emit(db, "finding_new", sev, f"Событие {sev}", f"Event {sev}", asset=asset)
        ch = _channel(id=None, mode="smart", min_severity="low", digest_hour=(utcnow() + dt.timedelta(hours=3)).hour)
        db.add(ch)
        await db.flush()
        now = utcnow()
        # окно сведения еще идет - ничего
        assert await deliver.process_channel(db, http, ch, PANEL, now) == 0 and not tg.sent
        now += deliver.HOLD
        assert await deliver.process_channel(db, http, ch, PANEL, now) == 2
        texts = [m["text"] for m in tg.sent]
        assert len(texts) == 2 and "Событие critical" in texts[1] and "Событие high" in texts[0]
        assert not any("low" in t or "medium" in t for t in texts)
        assert ch.sent_ids == [] and ch.last_alert_id == max(a.id for a in (await db.scalars(select(Alert))).all())
        # повторный проход - без повторов
        assert await deliver.process_channel(db, http, ch, PANEL, now + dt.timedelta(minutes=1)) == 0
        # сводка в свой час: только несрочное
        at = now.replace(hour=ch.digest_hour, minute=0) + (dt.timedelta(days=1) if ch.digest_hour < now.hour else
                                                            dt.timedelta(0))
        assert await deliver.process_channel(db, http, ch, PANEL, at) == 2
        digest = tg.sent[-1]["text"]
        assert digest.startswith("<b>Kaskan: сводка за сутки</b>") and "Событие low" not in digest
        assert "событие low" in digest and "событие medium" in digest and "critical" not in digest
        # на следующий день событий нет - пустая сводка в режиме smart не шлется
        before = len(tg.sent)
        assert await deliver.process_channel(db, http, ch, PANEL, at + dt.timedelta(days=1)) == 0
        assert len(tg.sent) == before
        await db.rollback()


async def test_same_event_on_several_assets_is_one_message(app, admin, factory):
    assets = await _assets(admin, factory, "server-1", "server-2", "server-3", "server-4")
    tg, http = _tg()
    async with factory() as db, http:
        rows = [await db.get(Asset, a.id) for a in assets]
        rows[3].show_eff = "pause"  # объект на паузе в сводное сообщение не попадает
        for asset in rows:
            await alerts.emit(db, "vulns_new", "high", "Срочно обновить пакеты: 1 CVE", "Update packages now: 1 CVE",
                              facts_ru=["openssl; в KEV: CVE-2099-0401"], facts_en=["openssl; in KEV: CVE-2099-0401"],
                              asset=asset)
        # другая конкретика (адрес) у того же события - в сводном сообщении только имена
        for asset in rows[:2]:
            await alerts.emit(db, "port_opened", "high", "Открыт порт tcp/6379 (redis)", "Port tcp/6379 (redis) opened",
                              facts_ru=[f"192.0.2.{asset.id}"], facts_en=[f"192.0.2.{asset.id}"], asset=asset,
                              group="port_opened:6379:redis")
        ch = _channel(id=None, mode="smart", min_severity="low")
        db.add(ch)
        await db.flush()
        assert await deliver.process_channel(db, http, ch, PANEL, utcnow() + deliver.HOLD) == 5
        assert len(tg.sent) == 2
        first, second = tg.sent[0]["text"], tg.sent[1]["text"]
        assert first.startswith("🟠 <a href") and "server-1</a>, <a" in first and "и еще 1" in first
        assert "server-4" not in first and "<b>Срочно обновить пакеты: 1 CVE</b>" in first
        assert first.endswith("openssl; в KEV: CVE-2099-0401")
        assert second.count("<a href") == 2 and "192.0.2." not in second
        log = (await db.scalars(select(NotifyDelivery).where(NotifyDelivery.channel_id == ch.id))).all()
        assert [d.kind for d in log] == ["group", "group"]
        await db.rollback()


async def test_burst_goes_as_one_bundle_and_rate_cap(app, factory):
    tg, http = _tg()
    async with factory() as db, http:
        for i in range(deliver.BURST + 3):
            await alerts.emit(db, "kev_added", "critical", f"CVE-2099-05{i:02d} добавлена в KEV",
                              f"CVE-2099-05{i:02d} added to KEV", facts_ru=[f"Example product {i}"],
                              link=f"#/vulns/CVE-2099-05{i:02d}")
        # записи KEV без объектов: канал просил все записи каталога
        ch = _channel(id=None, mode="smart", min_severity="low", kev_scope="all")
        db.add(ch)
        await db.flush()
        now = utcnow() + deliver.HOLD
        assert await deliver.process_channel(db, http, ch, PANEL, now) == deliver.BURST + 3
        assert len(tg.sent) == 1
        lines = tg.sent[0]["text"].split("\n")
        assert len(lines) == deliver.BURST + 3 + 1 and lines[-1].endswith("лента событий</a>")
        assert all(x.startswith("🔴 <a href") for x in lines[:-1])
        # потолок: за окно уже RATE_MAX сообщений - новое ждет, потом уходит
        for _ in range(deliver.RATE_MAX):
            db.add(NotifyDelivery(channel_id=ch.id, kind="alert", status="ok", created_at=now))
        await alerts.emit(db, "backup", "high", "Бэкап базы не удался", "Database backup failed")
        await db.flush()
        assert await deliver.process_channel(db, http, ch, PANEL, now + dt.timedelta(minutes=1)) == 0
        assert len(tg.sent) == 1
        assert await deliver.process_channel(db, http, ch, PANEL, now + deliver.RATE_WINDOW) == 1
        assert "Бэкап базы не удался" in tg.sent[-1]["text"]
        await db.rollback()


async def test_paused_asset_never_reaches_channel(app, admin, factory):
    (srv,) = await _assets(admin, factory, "server-1")
    await admin.put(f"/api/assets/{srv.id}/show", json={"level": "pause", "reason": REASON})
    tg, http = _tg()
    async with factory() as db, http:
        asset = await db.get(Asset, srv.id)
        a = await alerts.emit(db, "finding_new", "critical", "Redis без пароля", "Redis without a password",
                              asset=asset)
        assert a.muted is True
        at = utcnow() + deliver.HOLD
        for mode in ("smart", "instant", "digest"):
            ch = _channel(id=None, mode=mode, min_severity="info", digest_hour=at.hour)
            db.add(ch)
            await db.flush()
            assert await deliver.process_channel(db, http, ch, PANEL, at) == 0
        assert all("Redis" not in m["text"] for m in tg.sent)
        await db.rollback()


# ---------------------------------------------------------------- горячее
async def test_hot_event_exactly_once(app, admin, factory):
    s1, s2, s3 = await _assets(admin, factory, "server-1", "server-2", "server-3")
    await admin.put(f"/api/assets/{s3.id}/show", json={"level": "pause", "reason": REASON})
    now = utcnow()
    async with factory() as db:
        # первый проход только запоминает текущее горячее
        db.add(_vuln("CVE-2099-0601", exploits=EXPLOIT, now=now))
        db.add(Finding(asset_id=s1.id, fingerprint="f0", source="pkg", rule_id="CVE-2099-0601", title="t",
                       severity="critical", cves=["CVE-2099-0601"], location="deb:nginx|1"))
        await db.flush()
        assert await watch.hot_pass(db, now) == 0
        # новая горячая CVE на двух объектах и на заглушенном третьем
        db.add(_vuln("CVE-2099-0602", exploits=EXPLOIT, kev_days=1, title="nginx RCE", now=now))
        for i, asset in enumerate((s1, s2, s3)):
            db.add(Finding(asset_id=asset.id, fingerprint=f"f{i + 1}", source="pkg", rule_id="CVE-2099-0602",
                           title="t", severity="critical", cves=["CVE-2099-0602"], location="deb:nginx|1"))
        await db.flush()
        assert await watch.hot_pass(db, now) == 1
        assert await watch.hot_pass(db, now + dt.timedelta(minutes=10)) == 0  # следующие проходы - без повтора
        rows = (await db.scalars(select(Alert).where(Alert.kind == "hot_cve"))).all()
        assert len(rows) == 1
        hot = rows[0]
        assert hot.severity == "critical" and hot.asset_id is None and hot.muted is False
        assert hot.details["short"]["ru"] == {"what": "Горячая уязвимость nginx", "facts": [
            "CVE-2099-0602 на server-1, server-2", "в KEV, есть эксплойт, CVSS 9.8"]}
        # радар не повторяет KEV на наших объектах, о которой уже пришло горячее
        await db.execute(delete(WatchTerm))  # список наблюдения между тестами не очищается
        await watch.radar(db, now - dt.timedelta(days=2))
        await watch.radar(db, now)
        assert not (await db.scalars(select(Alert).where(Alert.kind == "kev_added"))).all()
        # горячее уходит сразу и с первой строкой-значком 🚨
        tg, http = _tg()
        async with http:
            ch = _channel(id=None, mode="smart", min_severity="high")
            db.add(ch)
            await db.flush()
            assert await deliver.process_channel(db, http, ch, PANEL, utcnow() + deliver.HOLD) == 1
            assert tg.sent[0]["text"].startswith("🚨 <b><a href=")
        await db.rollback()
