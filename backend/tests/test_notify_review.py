"""Радар CVE и доставка notifier: находки ревью (12.2026). Данные синтетические.

- радар по словам терял CVE: курсор по времени, а first_seen_at ставится временем начала долгой транзакции feeds;
- радар слал REJECTED CVE;
- радар KEV шел по дате каталога (kev_added) и после долгой недоступности cisa.gov терял записи;
- слово радара с «\\» роняло запрос (LIKE без экранирования) и весь проход радара;
- ошибка базы в одном канале откатывала курсоры всех каналов;
- сводка брала DIGEST_FETCH событий подряд всех видов и отставала;
- обрезка Telegram text[:4096] резала HTML посреди тега.
"""

import datetime as dt
import importlib
import json
import re

import httpx
from sqlalchemy import delete, func, select, text, update

from app.feeds import store
from app.models import Alert, AppSetting, NotifyChannel, Vuln, WatchTerm
from app.notify import deliver, senders, watch
from app.sessions import utcnow
from tests.test_alerts import TOKEN, FakeTelegram, _channel


async def _radar_kinds(db, ids: list[str]) -> set[tuple[str, str]]:
    """События радара о своих CVE: другие тесты в той же базе могли оставить записи KEV, свежие для радара."""
    keys = [f"{p}:{i}" for i in ids for p in ("radar", "kev")]
    rows = (await db.scalars(select(Alert).where(Alert.dedup_key.in_(keys)))).all()
    return {(a.kind, (a.details or {}).get("cve")) for a in rows}


async def test_radar_window_overlaps_long_feeds_transaction(app, factory):
    now = utcnow()
    async with factory() as db:
        await db.execute(delete(WatchTerm))
        await db.execute(delete(AppSetting).where(AppSetting.key == watch.RADAR_KEY))
        assert await watch.radar(db, now) == 0  # первый запуск - только курсор
        db.add_all([
            WatchTerm(term="zetasoft"),
            # feeds начал транзакцию за час до прохода радара, закончил после: first_seen_at раньше курсора
            Vuln(id="CVE-2099-9401", title="RCE in ZetaSoft", description="", severity="HIGH", cvss_score=8.8,
                 published=now, first_seen_at=now - dt.timedelta(hours=1)),
            Vuln(id="CVE-2099-9402", title="ZetaSoft duplicate", description="Rejected reason", severity="",
                 published=now, first_seen_at=now - dt.timedelta(hours=1), state="REJECTED"),
            # KEV: запись в каталоге три недели (cisa.gov была недоступна), панель увидела ее только сейчас
            Vuln(id="CVE-2099-9403", title="Old router bug", description="", severity="CRITICAL", kev=True,
                 kev_added=now - dt.timedelta(days=21), kev_seen_at=now - dt.timedelta(minutes=30),
                 kev_name="Example Router RCE", first_seen_at=now - dt.timedelta(days=60)),
            # в KEV давно, отметки «увидели» нет (была до 0075): не новость
            Vuln(id="CVE-2099-9404", title="Older", description="", severity="HIGH", kev=True, kev_added=now,
                 first_seen_at=now - dt.timedelta(days=60)),
        ])
        await db.flush()
        ids = [f"CVE-2099-940{i}" for i in range(1, 5)]
        await watch.radar(db, now + dt.timedelta(minutes=10))
        assert await _radar_kinds(db, ids) == {("cve_radar", "CVE-2099-9401"), ("kev_added", "CVE-2099-9403")}
        # следующий проход: окно снова перекрывает те же строки, но повторов нет
        await watch.radar(db, now + dt.timedelta(minutes=20))
        assert await db.scalar(select(func.count()).select_from(Alert).where(
            Alert.dedup_key.in_(["radar:CVE-2099-9401", "kev:CVE-2099-9403"]))) == 2
        await db.rollback()


async def test_radar_term_is_escaped(app, admin, factory):
    """«\\» в конце слова (22025 в PostgreSQL), «_» и «%» - обычные символы, а не шаблон LIKE."""
    now = utcnow()
    async with factory() as db:
        await db.execute(delete(WatchTerm))
        await db.execute(delete(AppSetting).where(AppSetting.key == watch.RADAR_KEY))
        assert await watch.radar(db, now) == 0
        db.add_all([WatchTerm(term="ab\\"), WatchTerm(term="mod_ssl"),
                    Vuln(id="CVE-2099-9411", title="Bug in mod_ssl", description="", severity="HIGH", published=now,
                         first_seen_at=now + dt.timedelta(seconds=1)),
                    Vuln(id="CVE-2099-9412", title="Bug in modXssl", description="", severity="HIGH", published=now,
                         first_seen_at=now + dt.timedelta(seconds=1)),
                    Vuln(id="CVE-2099-9413", title="Path ab\\cd", description="", severity="LOW", published=now,
                         first_seen_at=now + dt.timedelta(seconds=1))])
        await db.flush()
        await watch.radar(db, now + dt.timedelta(minutes=10))  # раньше - 22025 на слове с косой чертой в конце
        assert await _radar_kinds(db, ["CVE-2099-9411", "CVE-2099-9412", "CVE-2099-9413"]) == {
            ("cve_radar", "CVE-2099-9411"), ("cve_radar", "CVE-2099-9413")}
        await db.rollback()
    # новые слова с «\\» и «%» не принимаются, «_» - можно
    assert (await admin.post("/api/notify/watch", json={"term": "abc\\"})).status_code == 400
    assert (await admin.post("/api/notify/watch", json={"term": "50%off"})).status_code == 400
    r = await admin.post("/api/notify/watch", json={"term": "mod_proxy"})
    assert r.status_code == 201, r.text
    assert (await admin.delete(f"/api/notify/watch/{r.json()['id']}")).status_code == 204


async def test_set_kev_marks_when_seen(app, factory):
    """kev_seen_at - при переходе kev False -> True; первая загрузка каталога отметок не ставит, повторная загрузка
    отметку не двигает, выход из каталога ее снимает."""
    rows = [{"id": f"CVE-2099-95{i:02d}", "kev_added": dt.datetime(2099, 1, 1, tzinfo=dt.UTC), "kev_due": None,
             "kev_ransomware": False, "kev_name": f"x{i}"} for i in range(3)]
    async with factory() as db:
        await db.execute(update(Vuln).where(Vuln.kev.is_(True)).values(kev=False))  # откатится в конце
        await store.set_kev(db, rows[:2])
        seen = dict((await db.execute(select(Vuln.id, Vuln.kev_seen_at).where(Vuln.id.like("CVE-2099-95%")))).all())
        assert seen == {"CVE-2099-9500": None, "CVE-2099-9501": None}  # весь каталог - не новость
        await store.set_kev(db, rows)
        await store.set_kev(db, rows)
        seen = dict((await db.execute(select(Vuln.id, Vuln.kev_seen_at).where(Vuln.id.like("CVE-2099-95%")))).all())
        assert seen["CVE-2099-9500"] is None and seen["CVE-2099-9502"] is not None
        first = seen["CVE-2099-9502"]
        await store.set_kev(db, rows)
        assert (await db.get(Vuln, "CVE-2099-9502", populate_existing=True)).kev_seen_at == first
        await store.set_kev(db, rows[1:])  # 9500 вышла из каталога
        await store.set_kev(db, rows)  # и вернулась: снова новость
        back = await db.get(Vuln, "CVE-2099-9500", populate_existing=True)
        assert back.kev and back.kev_seen_at is not None
        await db.rollback()


async def test_db_error_in_one_channel_keeps_other_cursors(app, factory, monkeypatch):
    notify_main = importlib.import_module("app.notify.__main__")
    real = deliver.process_channel
    sent: list[int] = []

    async def process(db, http, ch, panel_url, now=None):
        if ch.name == "broken-db":
            ch.last_error = "touched"
            await db.execute(text("SELECT 1/0"))  # ошибка базы посреди канала
        return await real(db, http, ch, panel_url, now)

    def handler(req: httpx.Request) -> httpx.Response:
        sent.append(json.loads(req.content)["alert"]["id"])
        return httpx.Response(204)

    monkeypatch.setattr(deliver, "process_channel", process)
    async with factory() as db:
        start = await deliver.max_alert_id(db)
        a = Alert(kind="finding_new", severity="critical", text_ru="x", text_en="x")
        hook = {"url": "https://192.0.2.51/hook", "secret": ""}
        broken = _channel(id=None, name="broken-db", type="webhook", last_alert_id=start, config=hook)
        good = _channel(id=None, name="good", type="webhook", last_alert_id=start, config=hook)
        db.add_all([a, broken])
        await db.flush()
        db.add(good)  # канал со сбоем - первым (каналы идут по id)
        await db.commit()
        ids = a.id, broken.id, good.id
    try:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
            await notify_main.tick(factory, http, "", {"radar": 1e18})
        async with factory() as db:
            assert sent == [ids[0]]
            assert (await db.get(NotifyChannel, ids[2])).last_alert_id == ids[0]
            b = await db.get(NotifyChannel, ids[1])
            assert b.last_alert_id == start and b.last_error != "touched"  # откатился только этот канал
    finally:
        async with factory() as db:
            await db.execute(delete(NotifyChannel).where(NotifyChannel.id.in_(ids[1:])))
            await db.execute(delete(Alert).where(Alert.id == ids[0]))
            await db.commit()


async def test_digest_filters_in_sql_and_pages(app, factory, monkeypatch):
    monkeypatch.setattr(deliver, "DIGEST_FETCH", 2)
    async with factory() as db:
        start = await deliver.max_alert_id(db)
        noise = [Alert(kind="finding_new", severity="medium", text_ru="n", text_en="n") for _ in range(5)]
        db.add_all(noise)
        await db.flush()
        wanted = [Alert(kind="port_closed", severity="low", text_ru="p", text_en="p") for _ in range(5)]
        muted = Alert(kind="port_closed", severity="low", text_ru="m", text_en="m", muted=True)
        urgent = Alert(kind="port_closed", severity="high", text_ru="u", text_en="u")
        db.add_all([*wanted, muted, urgent])
        await db.flush()
        edge = await deliver.max_alert_id(db)
        # smart: в сводке несрочное нужного вида, без скрытых; раньше первые DIGEST_FETCH (шум) - и курсор за ними
        ch = _channel(mode="smart", min_severity="low", kinds=["port_closed"], digest_alert_id=start)
        picked, cursor = await deliver._digest_rows(db, ch)
        assert [a.id for a in picked] == [a.id for a in wanted] and cursor == edge
        # digest: все от min_severity, страницами по DIGEST_FETCH
        ch = _channel(mode="digest", min_severity="medium", kinds=[], digest_alert_id=start)
        picked, cursor = await deliver._digest_rows(db, ch)
        assert [a.id for a in picked] == [a.id for a in noise] + [urgent.id] and cursor == edge
        # ничего подходящего - курсор все равно доходит до конца
        ch = _channel(mode="digest", min_severity="critical", kinds=[], digest_alert_id=start)
        assert await deliver._digest_rows(db, ch) == ([], edge)
        await db.rollback()


def _visible(html_text: str) -> str:
    return re.sub(r"&[^;]+;", "x", re.sub(r"<[^>]+>", "", html_text))


def test_telegram_cut_keeps_html_valid():
    link = '<a href="https://kaskan.example.invalid/#/assets/1?a=1&amp;b=2">srv &amp; db</a>'
    long = "<b>Kaskan</b>\n" + "\n".join(f"{link} <i>port {i} &lt;open&gt;</i>" for i in range(400))
    assert len(long) > senders.TELEGRAM_TEXT
    cut = senders.html_truncate(long)
    assert len(_visible(cut)) <= senders.TELEGRAM_TEXT and "…" in cut
    # ни тег, ни сущность не разрезаны, все открытые теги закрыты
    assert re.fullmatch(r"(?:[^&<]|&(?:amp|lt|gt|quot|#\d+);|<[^<>]*>)*", cut)
    for tag in ("a", "b", "i"):
        assert len(re.findall(f"<{tag}[ >]", cut)) == cut.count(f"</{tag}>")
    assert senders.html_truncate("<b>short</b>") == "<b>short</b>"


async def test_telegram_sends_cut_text(app):
    tg = FakeTelegram()
    async with httpx.AsyncClient(transport=httpx.MockTransport(tg.handler)) as http:
        await senders.telegram(http, {"token": TOKEN, "chat_id": "-100500"}, "<b>" + "&amp;" * 5000 + "</b>")
    sent = tg.sent[0]["text"]
    assert sent.startswith("<b>&amp;") and sent.endswith("…</b>") and "&amp;" * 10 in sent
    assert len(_visible(sent)) <= senders.TELEGRAM_TEXT
