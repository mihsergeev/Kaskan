"""Доставка событий по каналам: срочное сразу, остальное сводкой, с повторами.

Режимы канала (mode):
- smart (по умолчанию) - сразу только срочное (high и critical: находки, P1/P2 по пакетам,
  KEV и горячее на наших объектах, опасная служба наружу), остальное - в сводке раз в сутки;
  пустая сводка не шлется;
- instant - все не ниже min_severity сразу;
- digest - все не ниже min_severity только сводкой раз в сутки.
min_severity, виды событий (kinds) и выбор KEV (kev_scope) действуют во всех режимах.

Против спама в чат (Telegram и email; webhook получает каждое событие отдельно):
- сведение: событие ждет HOLD, одинаковые события (details.group) на нескольких объектах
  за это окно уходят одним сообщением со списком объектов;
- пачка: больше BURST сообщений за раз или больше RATE_MAX за RATE_WINDOW на канал - одно
  сообщение, по строке на событие; при исчерпанном потолке события ждут, пока окно освободится;
- повтор одного и того же отсекает dedup_key при записи события (alerts.emit).

Курсор канала - last_alert_id: событие отправляется один раз. Отправленные события выше курсора
(сведение берет не подряд) - в sent_ids. Номер события выдается при вставке, а видно оно после commit:
событие с меньшим номером из еще идущей транзакции появится позже большего. Поэтому курсор не
перескакивает пропуск номеров, пока следующее за ним событие моложе GAP_WAIT (события выше пропуска
при этом уходят как обычно, через sent_ids), если в момент выборки шли другие пишущие транзакции.
Пропуск без идущих транзакций или старше GAP_WAIT - откаченная транзакция. Если канал не отвечает,
повторы идут с растущей паузой; после MAX_FAILS попыток сообщение пропускается (запись в журнале
доставки), чтобы один сломанный канал не копил очередь бесконечно.
"""

import html
import logging
import re
from datetime import datetime, timedelta

import httpx
from sqlalchemy import Text, cast, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import secretbox
from app.alerts import SEVERITY_RANK, fmt
from app.models import Alert, Asset, NotifyChannel, NotifyDelivery
from app.notify import senders
from app.sessions import utcnow

log = logging.getLogger("kaskan.notify")
FETCH = 500
MAX_FAILS = 5
KEEP_DELIVERIES = 500
URGENT = "high"
# задержка отправки: за это время одинаковые события на других объектах сводятся в одно сообщение
HOLD = timedelta(minutes=2)
# больше сообщений за раз - одной пачкой
BURST = 3
# потолок на канал: не больше RATE_MAX сообщений за RATE_WINDOW, сверх - пачкой, когда окно освободится
RATE_WINDOW = timedelta(minutes=10)
RATE_MAX = 6
BUNDLE_LINES = 15
# объектов ссылками в сведенном сообщении, остальные - "и еще N"
ASSET_NAMES = 2
BUNDLE_CHARS = 3500
DIGEST_LINES = 15
# сколько курсор ждет событие с пропущенным номером (транзакция с ним еще может закончиться)
GAP_WAIT = timedelta(minutes=10)
DIGEST_FETCH = 2000
# событий в одной сводке: больше - сводка за сутки берет первые, курсор встает после них (остальное - в следующую)
DIGEST_MAX = 20000
SENT_KINDS = ("alert", "group", "bundle")

SEV_LABEL = {
    "ru": {"critical": "критическая", "high": "высокая", "medium": "средняя", "low": "низкая", "info": "инфо"},
    "en": {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"},
}
KIND_LABEL = {
    "ru": {"finding_new": "Новые находки", "vulns_new": "Уязвимости пакетов", "port_opened": "Открытые порты",
           "port_closed": "Закрытые порты", "listener_new": "Новые службы", "hardening_drop": "Защищенность",
           "cve_radar": "Радар CVE", "kev_added": "Добавлены в KEV", "subdomain_new": "Новые поддомены",
           "domain_expiring": "Срок домена", "backup": "Бэкап базы", "hot_cve": "Горячее",
           "agent_silent": "Агент без связи", "fix_available": "Вышло исправление",
           "match_incomplete": "Неполное сопоставление", "cluster_app_new": "Новые приложения кластера"},
    "en": {"finding_new": "New findings", "vulns_new": "Package vulnerabilities", "port_opened": "Opened ports",
           "port_closed": "Closed ports", "listener_new": "New services", "hardening_drop": "Hardening",
           "cve_radar": "CVE radar", "kev_added": "Added to KEV", "subdomain_new": "New subdomains",
           "domain_expiring": "Domain expiry", "backup": "Database backup", "hot_cve": "Hot",
           "agent_silent": "Agent silent", "fix_available": "Fix available",
           "match_incomplete": "Incomplete matching", "cluster_app_new": "New cluster applications"},
}


# ---------------------------------------------------------------- что куда
def on_assets(a: Alert) -> bool:
    """Событие касается объектов панели: у KEV - CVE есть в открытых находках (details.assets)."""
    if a.asset_id is not None:
        return True
    n = (a.details or {}).get("assets") if isinstance(a.details, dict) else None
    return bool(n) if isinstance(n, (int, list)) else False


def matches(ch: NotifyChannel, a: Alert) -> bool:
    if a.muted:  # скрыто порогом показа или паузой объекта (app/threshold.py): только в ленте панели
        return False
    if SEVERITY_RANK.get(a.severity, 0) < SEVERITY_RANK.get(ch.min_severity, 0):
        return False
    if ch.kinds and a.kind not in ch.kinds:
        return False
    # новая запись KEV про ПО, которого нет на объектах, - только если канал просил все записи
    return a.kind != "kev_added" or ch.kev_scope == "all" or on_assets(a)


def urgent(a: Alert) -> bool:
    return SEVERITY_RANK.get(a.severity, 0) >= SEVERITY_RANK[URGENT]


def instant_for(ch: NotifyChannel, a: Alert) -> bool:
    if not matches(ch, a):
        return False
    return ch.mode == "instant" or (ch.mode == "smart" and urgent(a))


def digest_for(ch: NotifyChannel, a: Alert) -> bool:
    if not matches(ch, a):
        return False
    return ch.mode == "digest" or (ch.mode == "smart" and not urgent(a))


# ---------------------------------------------------------------- тексты
def _text(a: Alert, lang: str) -> str:
    return a.text_ru if lang == "ru" else a.text_en


def _link(a: Alert, panel_url: str) -> str:
    return f"{panel_url.rstrip('/')}/{a.link}" if panel_url and a.link else ""


def short(a: Alert, lang: str, name: str = "") -> tuple[str, list[str]]:
    """(что случилось, конкретика) на языке канала. У старых событий без коротких полей - текст
    события без имени объекта в начале."""
    s = ((a.details or {}).get("short") or {}).get(lang) if isinstance(a.details, dict) else None
    if isinstance(s, dict) and s.get("what"):
        return str(s["what"]), [str(x) for x in s.get("facts") or [] if x][:fmt.FACTS_MAX]
    text = _text(a, lang)
    if name and text.startswith(f"{name}: "):
        text = text[len(name) + 2:]
    return text, []


def icon(a: Alert) -> str:
    if a.kind == "hot_cve":
        return fmt.HOT
    if a.kind == "backup" and a.severity == "info":
        return fmt.OK
    return fmt.ICON.get(a.severity, fmt.ICON["info"])


def _key(a: Alert) -> tuple:
    """Ключ сведения: событие без объекта не сводится."""
    if a.asset_id is None:
        return ("one", a.id)
    group = (a.details or {}).get("group") if isinstance(a.details, dict) else ""
    return (a.kind, a.severity, group or _text(a, "en"))


def group(alerts: list[Alert]) -> list[list[Alert]]:
    """Одинаковые события на разных объектах - вместе, в порядке первого события."""
    out: dict[tuple, list[Alert]] = {}
    for a in alerts:
        out.setdefault(_key(a), []).append(a)
    return list(out.values())


def _names_html(parts: list[Alert], names: dict[int, str], lang: str, panel_url: str) -> str:
    seen: dict[int, Alert] = {}
    for a in parts:
        if a.asset_id is not None:
            seen.setdefault(a.asset_id, a)
    links = [fmt.link(names.get(i) or f"#{i}", _link(a, panel_url)) for i, a in seen.items()]
    if len(links) <= ASSET_NAMES:
        return ", ".join(links)
    more = f" и еще {len(links) - ASSET_NAMES}" if lang == "ru" else f" and {len(links) - ASSET_NAMES} more"
    return ", ".join(links[:ASSET_NAMES]) + more


def _parts(parts: list[Alert], names: dict[int, str], lang: str, panel_url: str) -> tuple[str, str, list[str], str]:
    """(значок, имена объектов в HTML, что, конкретика) для одного сообщения о группе событий."""
    a = parts[0]
    what, facts = short(a, lang, names.get(a.asset_id or 0, ""))
    if a.asset_id is None:
        return icon(a), "", what, facts
    if len({p.asset_id for p in parts}) > 1 and any(short(p, lang)[1] != facts for p in parts[1:]):
        facts = []  # конкретика у объектов разная (адреса, пути): в сводном сообщении только имена
    return icon(a), _names_html(parts, names, lang, panel_url), what, facts


def render_telegram(a: Alert | list[Alert], lang: str, panel_url: str, names: dict[int, str] | None = None) -> str:
    """Формат A: одно событие или одинаковые события на нескольких объектах."""
    parts = a if isinstance(a, list) else [a]
    ic, nm, what, facts = _parts(parts, names or {}, lang, panel_url)
    return fmt.render(ic, nm, what, facts, url=_link(parts[0], panel_url))


def _line(parts: list[Alert], names: dict[int, str], lang: str, panel_url: str) -> str:
    ic, nm, what, facts = _parts(parts, names, lang, panel_url)
    return fmt.one_line(ic, nm, what, facts, url=_link(parts[0], panel_url))


def _worst(parts: list[Alert]) -> tuple:
    return (-max(SEVERITY_RANK.get(a.severity, 0) + (a.kind == "hot_cve") for a in parts), parts[0].id)


def render_bundle(alerts: list[Alert], lang: str, panel_url: str, names: dict[int, str] | None = None,
                  limit: int = BUNDLE_LINES) -> str:
    """Пачка: каждое (сведенное) событие одной строкой, сначала самое важное; лишнее - "и еще N"."""
    groups = sorted(group(alerts), key=_worst)
    lines: list[str] = []
    size = 0
    for g in groups[:limit]:
        line = _line(g, names or {}, lang, panel_url)
        if size + len(line) > BUNDLE_CHARS:  # Telegram режет на 4096, обрезка посреди тега ломает HTML
            break
        lines.append(line)
        size += len(line) + 1
    rest = groups[len(lines):]
    if rest:
        crit = sum(1 for g in rest if g[0].severity == "critical")
        tail = (f"и еще {len(rest)}" + (f", критичных: {crit}" if crit else "")) if lang == "ru" else \
            (f"and {len(rest)} more" + (f", critical: {crit}" if crit else ""))
        lines.append(tail)
    if panel_url:
        label = "лента событий" if lang == "ru" else "event feed"
        lines.append(fmt.link(label, f"{panel_url.rstrip('/')}/#/alerts"))
    return "\n".join(lines)


_TAG = re.compile(r"<[^>]+>")


def to_plain(text_html: str) -> str:
    return html.unescape(_TAG.sub("", text_html))


def render_plain(a: Alert | list[Alert], lang: str, panel_url: str,
                 names: dict[int, str] | None = None) -> tuple[str, str]:
    """Письмо: короткая тема "server-2: Redis без пароля" и тот же текст, что в чате, со ссылкой."""
    parts = a if isinstance(a, list) else [a]
    names = names or {}
    _, nm, what, _ = _parts(parts, names, lang, panel_url)
    subject = fmt.field(f"{to_plain(nm)}: {fmt.low(what)}" if nm else fmt.cap(what), 150)
    body = to_plain(render_telegram(parts, lang, panel_url, names))
    link = _link(parts[0], panel_url)
    return subject, body + (f"\n\n{link}" if link else "")


def payload(a: Alert, panel_url: str, lang: str = "ru", names: dict[int, str] | None = None) -> dict:
    what, facts = short(a, lang, (names or {}).get(a.asset_id or 0, ""))
    return {"type": "alert", "alert": {
        "id": a.id, "kind": a.kind, "severity": a.severity, "asset_id": a.asset_id,
        "asset_name": (names or {}).get(a.asset_id or 0, ""), "text_ru": a.text_ru, "text_en": a.text_en,
        "what": what, "facts": facts, "details": a.details, "link": _link(a, panel_url),
        "created_at": a.created_at.isoformat() if a.created_at else None}}


def render_digest(alerts: list[Alert], lang: str, panel_url: str, html_mode: bool,
                  names: dict[int, str] | None = None) -> str:
    head = "Kaskan: сводка за сутки" if lang == "ru" else "Kaskan: daily digest"
    lines = [f"<b>{head}</b>"]
    if not alerts:
        lines.append("Новых событий нет." if lang == "ru" else "No new events.")
    else:
        by_kind: dict[str, int] = {}
        for a in alerts:
            by_kind[a.kind] = by_kind.get(a.kind, 0) + 1
        lines.append(html.escape(", ".join(f"{KIND_LABEL[lang].get(k, k)}: {n}" for k, n in sorted(by_kind.items()))))
        lines.append(render_bundle(alerts, lang, panel_url, names, DIGEST_LINES))
    text = "\n".join(lines)
    return text if html_mode else to_plain(text)


# ---------------------------------------------------------------- отправка
def _cfg(ch: NotifyChannel) -> dict:
    return secretbox.unseal_channel(ch.type, ch.config)


async def send_text(http: httpx.AsyncClient, ch: NotifyChannel, subject: str, text_html: str, text_plain: str,
                    data: dict) -> None:
    cfg = _cfg(ch)
    if ch.type == "telegram":
        await senders.telegram(http, cfg, text_html)
    elif ch.type == "email":
        await senders.email(cfg, subject, text_plain)
    elif ch.type == "webhook":
        await senders.webhook(http, cfg, data)
    else:
        raise senders.SendError(f"unknown channel type {ch.type}")


async def send_message(http: httpx.AsyncClient, ch: NotifyChannel, parts: list[Alert], panel_url: str,
                       names: dict[int, str], bundle: bool) -> None:
    lang = ch.language
    if ch.type == "webhook":
        await senders.webhook(http, _cfg(ch), payload(parts[0], panel_url, lang, names))
        return
    if bundle:
        text = render_bundle(parts, lang, panel_url, names)
        n = len(group(parts))
        subject = f"Kaskan: событий {n}" if lang == "ru" else f"Kaskan: {n} events"
        await send_text(http, ch, subject, text, to_plain(text), {})
        return
    subject, body = render_plain(parts, lang, panel_url, names)
    await send_text(http, ch, subject, render_telegram(parts, lang, panel_url, names), body, {})


async def send_alert(http: httpx.AsyncClient, ch: NotifyChannel, a: Alert, panel_url: str,
                     names: dict[int, str] | None = None) -> None:
    await send_message(http, ch, [a], panel_url, names or {}, False)


def _err(error: str) -> str:
    return senders.safe_text(error)[:500]


def _reason(exc: Exception) -> str:
    """Причина сбоя отправки для журнала доставки. SendError уже без секретов; иное исключение (сбой
    разбора события или настроек канала) - только тип: в тексте могут оказаться секреты канала."""
    if isinstance(exc, senders.SendError):
        return str(exc)
    log.warning("send failed: %s", type(exc).__name__)
    return f"internal error: {type(exc).__name__}"


def _log(db: AsyncSession, ch: NotifyChannel, kind: str, status: str, alert_id: int | None = None,
         error: str = "", now: datetime | None = None) -> None:
    db.add(NotifyDelivery(channel_id=ch.id, alert_id=alert_id, kind=kind, status=status, error=_err(error),
                          created_at=now or utcnow()))


def _fail(ch: NotifyChannel, now: datetime, error: str) -> None:
    ch.fail_count += 1
    ch.last_error = _err(error)
    ch.next_try_at = now + timedelta(seconds=min(3600, 30 * 2 ** min(ch.fail_count, 7)))


async def _names(db: AsyncSession, alerts: list[Alert]) -> dict[int, str]:
    ids = {a.asset_id for a in alerts if a.asset_id is not None}
    if not ids:
        return {}
    return dict((await db.execute(select(Asset.id, Asset.name).where(Asset.id.in_(ids)))).all())


async def _recent_sent(db: AsyncSession, ch: NotifyChannel, now: datetime) -> int:
    return int(await db.scalar(select(func.count()).select_from(NotifyDelivery).where(
        NotifyDelivery.channel_id == ch.id, NotifyDelivery.kind.in_(SENT_KINDS), NotifyDelivery.status == "ok",
        NotifyDelivery.created_at > now - RATE_WINDOW)) or 0)


async def _digest(db: AsyncSession, http: httpx.AsyncClient, ch: NotifyChannel, panel_url: str,
                  now: datetime) -> int | None:
    """Сводка раз в сутки в digest_hour (UTC). None - отправить не удалось."""
    due = now.hour == ch.digest_hour and (ch.last_digest_at is None or ch.last_digest_at.date() < now.date())
    if not due:
        return 0
    picked, edge = await _digest_rows(db, ch)
    if picked or ch.mode == "digest":  # в режиме smart пустая сводка не шлется
        names = await _names(db, picked)
        lang = ch.language
        try:
            await send_text(http, ch, "Kaskan: digest" if lang == "en" else "Kaskan: сводка",
                            render_digest(picked, lang, panel_url, True, names),
                            render_digest(picked, lang, panel_url, False, names),
                            {"type": "digest", "alerts": [payload(a, panel_url, lang, names)["alert"]
                                                          for a in picked[:200]]})
        except Exception as exc:  # noqa: BLE001 - любой сбой: пауза перед повтором, а не повтор каждые 5 с
            _fail(ch, now, _reason(exc))
            _log(db, ch, "digest", "failed", error=_reason(exc), now=now)
            return None
        ch.last_ok_at, ch.last_error, ch.fail_count = now, "", 0
        _log(db, ch, "digest", "ok", now=now)
    ch.last_digest_at = now
    if edge > ch.digest_alert_id:
        ch.digest_alert_id = edge
        if ch.mode == "digest":
            ch.last_alert_id = max(ch.last_alert_id, edge)
    return len(picked)


def digest_filter(ch: NotifyChannel) -> list:
    """Условия digest_for, которые можно проверить в SQL: скрытые, важность и виды событий. Выбор KEV (kev_scope)
    зависит от details - его проверяет digest_for после выборки."""
    low = SEVERITY_RANK.get(ch.min_severity, 0)
    # smart: в сводке только несрочное (срочное ушло сразу)
    high = SEVERITY_RANK[URGENT] if ch.mode == "smart" else max(SEVERITY_RANK.values()) + 1
    conds = [Alert.muted.is_(False), Alert.severity.in_([s for s, r in SEVERITY_RANK.items() if low <= r < high])]
    if ch.kinds:
        conds.append(Alert.kind.in_(list(ch.kinds)))
    return conds


async def _digest_rows(db: AsyncSession, ch: NotifyChannel) -> tuple[list[Alert], int]:
    """События сводки после digest_alert_id и новый курсор. Фильтр - в SQL, выборка - страницами: раньше бралось
    DIGEST_FETCH событий подряд всех видов, и при потоке событий сводка отставала на сутки за сутками."""
    edge = int(await db.scalar(select(func.coalesce(func.max(Alert.id), 0))) or 0)
    picked: list[Alert] = []
    last = ch.digest_alert_id
    while last < edge and len(picked) < DIGEST_MAX:
        page = (await db.scalars(select(Alert).where(Alert.id > last, Alert.id <= edge, *digest_filter(ch))
                                 .order_by(Alert.id).limit(DIGEST_FETCH))).all()
        picked += [a for a in page if digest_for(ch, a)]
        last = page[-1].id if len(page) == DIGEST_FETCH else edge
    return picked, last


async def _instant(db: AsyncSession, http: httpx.AsyncClient, ch: NotifyChannel, panel_url: str,
                   now: datetime) -> int:
    # снимок той же выборки: шли ли в этот момент другие пишущие транзакции (список xip не пуст)
    got = (await db.execute(select(Alert, cast(func.pg_current_snapshot(), Text))
                            .where(Alert.id > ch.last_alert_id).order_by(Alert.id).limit(FETCH))).all()
    rows = [a for a, _ in got]
    snap = str(got[0][1]).split(":") if got else []
    busy = len(snap) > 2 and snap[2] != ""
    done = {int(x) for x in ch.sent_ids or []}
    pending = [a for a in rows if a.id not in done and instant_for(ch, a)]
    sent = 0
    if pending:
        chat = ch.type != "webhook"
        anchor = min(a.created_at for a in pending)
        if not chat or now >= anchor + HOLD:
            batch = [a for a in pending if a.created_at <= anchor + HOLD] if chat else pending
            messages = [(g, False) for g in (group(batch) if chat else [[a] for a in batch])]
            if chat:
                recent = await _recent_sent(db, ch, now)
                if len(messages) > BURST or recent + len(messages) > RATE_MAX:
                    # пачка из всего, что ждет; при исчерпанном потолке - ждем, пока окно освободится
                    messages = [] if recent >= RATE_MAX else [(pending, True)]
            names = await _names(db, [a for g, _ in messages for a in g])
            for parts, bundle in messages:
                kind = "bundle" if bundle else "group" if len(parts) > 1 else "alert"
                try:
                    await send_message(http, ch, parts, panel_url, names, bundle)
                except Exception as exc:  # noqa: BLE001 - любой сбой: пауза перед повтором, а не повтор каждые 5 с
                    reason = _reason(exc)
                    _fail(ch, now, reason)
                    if ch.fail_count >= MAX_FAILS:
                        _log(db, ch, kind, "skipped", parts[0].id, reason, now)
                        done.update(a.id for a in parts)
                        ch.fail_count = 0
                    else:
                        _log(db, ch, kind, "failed", parts[0].id, reason, now)
                    break
                done.update(a.id for a in parts)
                # отправленное фиксируется сразу: если проход прервется дальше, сообщение не уйдет второй раз
                ch.sent_ids = sorted(i for i in done if i > ch.last_alert_id)
                ch.last_ok_at, ch.last_error, ch.fail_count, ch.next_try_at = now, "", 0, None
                _log(db, ch, kind, "ok", parts[0].id, now=now)
                sent += len(parts)
    # курсор - до первого неотправленного; отправленные выше курсора помним в sent_ids
    wait = {a.id for a in pending if a.id not in done}
    for a in rows:
        if a.id in wait:
            break
        if busy and a.id != ch.last_alert_id + 1 and a.created_at is not None and a.created_at > now - GAP_WAIT:
            break  # перед ним пропуск номеров: событие незаконченной транзакции еще может появиться
        ch.last_alert_id = a.id
    ch.sent_ids = sorted(i for i in done if i > ch.last_alert_id)
    return sent


async def process_channel(db: AsyncSession, http: httpx.AsyncClient, ch: NotifyChannel, panel_url: str,
                          now: datetime | None = None) -> int:
    """Отправляет накопившееся по каналу. Без commit. Возвращает число отправленных событий."""
    now = now or utcnow()
    if ch.pending_action:
        action, ch.pending_action = ch.pending_action, ""
        try:
            if action == "discover":
                if ch.type != "telegram":
                    raise senders.SendError("chat discovery is only for Telegram")
                ch.discovered = await senders.telegram_chats(http, _cfg(ch))
                if not ch.discovered:
                    raise senders.SendError("no chats yet: send /start to the bot and try again")
            else:
                lang = ch.language
                text = ("Kaskan: тестовое сообщение. Канал работает." if lang == "ru"
                        else "Kaskan: test message. The channel works.")
                await send_text(http, ch, "Kaskan: test", f"<b>{text}</b>", text,
                                {"type": "test", "text": text})
            ch.last_ok_at, ch.last_error, ch.fail_count, ch.next_try_at = now, "", 0, None
            _log(db, ch, "test" if action == "test" else "discover", "ok", now=now)
        except Exception as exc:  # noqa: BLE001 - результат действия должен попасть в журнал при любом сбое
            ch.last_error = _err(_reason(exc))
            _log(db, ch, "test" if action == "test" else "discover", "failed", error=_reason(exc), now=now)
    if not ch.enabled or (ch.next_try_at is not None and ch.next_try_at > now):
        return 0
    sent = 0
    if ch.mode in ("digest", "smart"):
        got = await _digest(db, http, ch, panel_url, now)
        if got is None:
            return 0
        sent += got
    if ch.mode in ("instant", "smart"):
        sent += await _instant(db, http, ch, panel_url, now)
    return sent


async def prune(db: AsyncSession) -> None:
    edge = await db.scalar(select(NotifyDelivery.id).order_by(NotifyDelivery.id.desc()).offset(KEEP_DELIVERIES)
                           .limit(1))
    if edge:
        await db.execute(delete(NotifyDelivery).where(NotifyDelivery.id <= edge))
    # Старые события чистит ночная чистка бэкенда по сроку из настроек (app/retention.py, 90 дней -
    # хранить всегда). Здесь их больше не удаляем: раньше notifier каждые 10 минут удалял все старше
    # 180 дней и тем отменял выбранные 365, 730 дней и «хранить всегда».


async def max_alert_id(db: AsyncSession) -> int:
    return int(await db.scalar(select(func.coalesce(func.max(Alert.id), 0))) or 0)
