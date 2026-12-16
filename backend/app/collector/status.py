"""Состояние подключения сервера: на связи ли агент, идет ли сбор, есть ли ошибка.

Вычисляется по полям host_connections без запросов к другим таблицам, поэтому годится
и для списка объектов. Время всегда передается явно (now), интервал опроса - тоже.

Агент (mode=agent) опрашивает панель раз в collector_poll_seconds (по умолчанию 5 минут)
и, получив «собирай», собирает отчет синхронно: пока идет сбор, он не опрашивает.
Сбор обычно занимает около минуты, на больших серверах дольше; предел самого агента - 15 минут
на сбор и 5 на отправку, поэтому COLLECT_GRACE - 20 минут.

Состояния агента (по старшинству):
- pending / not_installed - установка ждет команды на сервере или ее токен истек;
- collecting - команда собирать получена (collect_started_at), отчета после нее нет
  и прошло меньше COLLECT_GRACE;
- error - отказ по адресу (ip_denied): агент стучится, но панель его не пускает;
- silent - нет опроса дольше SILENT_POLLS интервалов;
- error - есть last_error (успешный отчет его очищает, значит ошибка после него);
- interrupted - то же, но команду уже повторяли (collect_attempts >= 2): сбор обрывается, например
  служба агента перезапускается посреди сбора, а повтор не помог;
- no_report - команда получена, отчета нет дольше COLLECT_GRACE, агент при этом опрашивает;
- late - опроса нет дольше LATE_POLLS интервалов, но еще не silent;
- online - на связи.

Помощник в кластере (mode=cluster) - тот же агент, только внутри пода: те же состояния.

SSH (панель сама ходит на сервер): requested - сбор запрошен кнопкой, error - последняя
попытка с ошибкой, stale - отчета нет дольше двух интервалов сбора, ok - в порядке.
Разовый запуск: pending / not_installed / done. Отозванные и истекшие - off.

Оповещение agent_silent (watch): агент молчит или команда без отчета дольше
alert_after(): 3 интервала опроса, но не меньше 30 минут - это дольше предела самого
агента на сбор и отправку, медленный сбор так не спутать с зависшим.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts
from app.config import get_settings
from app.models import Asset, HostConnection
from app.sessions import utcnow

# предел самого агента: 15 минут на сбор и 5 на отправку (collector/agent.go). Меньший порог
# показывал «нет отчета» на больших серверах, пока сбор еще честно шел
COLLECT_GRACE = timedelta(minutes=20)
LATE_POLLS = 2
SILENT_POLLS = 3
ALERT_MIN = timedelta(minutes=30)
ALERT_DEDUP_HOURS = 24 * 30
SERVICE = "kaskan-agent"
# агенты, которые сами опрашивают панель: сервер и помощник в кластере
POLLING = ("agent", "cluster")

TONE = {
    "online": "ok", "collecting": "ok", "ok": "ok", "requested": "ok", "done": "ok",
    "late": "warn", "no_report": "warn", "interrupted": "warn", "stale": "warn", "pending": "warn",
    "not_installed": "warn",
    "silent": "bad", "error": "bad",
    "off": "muted",
}
# старшинство при выборе одного состояния на объект
RANK = {"bad": 3, "warn": 2, "ok": 1, "muted": 0}

# панель только что запустилась: агенты еще не успели опросить ее после простоя
STARTED_AT = utcnow()


@dataclass(frozen=True)
class ConnState:
    code: str
    tone: str
    # с какого момента: последний опрос, получение команды, последний отчет
    since: datetime | None = None
    # когда ждать следующий опрос агента
    next_poll_at: datetime | None = None


def poll_interval() -> timedelta:
    # агент держит интервал в тех же пределах (collector/agent.go)
    return timedelta(seconds=min(max(get_settings().collector_poll_seconds, 15), 3600))


def alert_after(poll: timedelta | None = None) -> timedelta:
    return max(ALERT_MIN, (poll or poll_interval()) * SILENT_POLLS)


def _state(code: str, since: datetime | None = None, next_poll_at: datetime | None = None) -> ConnState:
    return ConnState(code, TONE[code], since, next_poll_at)


def waiting_report(c: HostConnection) -> bool:
    """Агент получил команду собирать, отчета после нее нет."""
    return c.collect_started_at is not None and (c.last_report_at is None or c.last_report_at < c.collect_started_at)


def state(c: HostConnection, now: datetime, poll: timedelta | None = None) -> ConnState:
    poll = poll or poll_interval()
    if c.status == "pending":
        expired = c.enroll_expires_at is None or c.enroll_expires_at <= now
        return _state("not_installed" if expired else "pending", c.created_at)
    if c.status == "done":
        return _state("done", c.last_report_at or c.installed_at)
    if c.status != "active":
        return _state("off")
    if c.mode == "ssh":
        return _ssh_state(c, now)
    if c.mode not in POLLING:
        return _state("done", c.last_report_at or c.installed_at)

    seen = c.last_seen_at or c.installed_at or c.created_at
    next_poll = seen + poll if seen else None
    quiet = now - seen if seen else timedelta.max
    waiting = waiting_report(c)
    if waiting and now - c.collect_started_at < COLLECT_GRACE:
        return _state("collecting", c.collect_started_at, next_poll)
    if c.last_error.startswith("ip_denied:"):
        return _state("error", None, next_poll)
    if quiet > poll * SILENT_POLLS:
        return _state("silent", seen, next_poll)
    if c.last_error:
        return _state("error", None, next_poll)
    if waiting:
        if (c.collect_attempts or 0) >= 2:
            return _state("interrupted", c.collect_started_at, next_poll)
        return _state("no_report", c.collect_started_at, next_poll)
    if quiet > poll * LATE_POLLS:
        return _state("late", seen, next_poll)
    return _state("online", seen, next_poll)


def _ssh_state(c: HostConnection, now: datetime) -> ConnState:
    if c.collect_requested_at is not None and not c.last_error:
        return _state("requested", c.collect_requested_at)
    if c.last_error:
        return _state("error", c.last_report_at)
    ref = c.last_report_at or c.installed_at or c.created_at
    if ref is not None and now - ref > timedelta(minutes=c.interval_minutes * 2):
        return _state("stale", c.last_report_at)
    return _state("ok", c.last_report_at)


# ---------------------------------------------------------------- оповещение
def _span(d: timedelta, lang: str) -> str:
    m = max(1, int(d.total_seconds() // 60))
    if m < 120:
        return f"{m} мин" if lang == "ru" else f"{m} min"
    h = m // 60
    if h < 48:
        return f"{h} ч" if lang == "ru" else f"{h} h"
    return f"{h // 24} дн." if lang == "ru" else f"{h // 24} days"


def _at(t: datetime) -> str:
    return t.strftime("%Y-%m-%d %H:%M UTC")


async def watch(db: AsyncSession, now: datetime | None = None, started_at: datetime | None = None) -> int:
    """Без commit. Событие agent_silent: агент не выходит на связь или не прислал отчет после
    команды дольше alert_after(). Одно событие на эпизод: ключ дедупликации содержит момент,
    с которого длится эпизод (последний опрос или последний отчет), и не меняется, пока
    агент молчит. Сразу после запуска панели не проверяет: агенты еще не успели опросить ее."""
    now = now or utcnow()
    poll = poll_interval()
    after = alert_after(poll)
    if now - (started_at or STARTED_AT) < after:
        return 0
    edge = now - after
    rows = (await db.scalars(
        select(HostConnection).where(
            HostConnection.mode.in_(POLLING), HostConnection.status == "active",
            or_(HostConnection.last_seen_at < edge,
                and_(HostConnection.collect_started_at < edge,
                     or_(HostConnection.last_report_at.is_(None),
                         HostConnection.last_report_at < HostConnection.collect_started_at))))
        .order_by(HostConnection.id)
    )).all()
    made = 0
    for c in rows:
        seen = c.last_seen_at or c.installed_at or c.created_at
        if seen is not None and seen < edge:
            reason, mark = "silent", seen
        elif waiting_report(c) and c.collect_started_at < edge:
            reason, mark = "no_report", c.last_report_at or c.installed_at or c.collect_started_at
        else:
            continue
        asset = await db.get(Asset, c.asset_id)
        if asset is None:
            continue
        host = c.hostname or asset.target
        cluster = c.mode == "cluster"
        if cluster:
            host = asset.target
        if c.last_error.startswith("ip_denied:"):
            ip = c.last_error.removeprefix("ip_denied:")
            fix_ru = f"панель не пускает адрес {ip}: разрешите его в карточке объекта"
            fix_en = f"the panel refuses address {ip}: allow it on the asset page"
        elif cluster:
            fix_ru = "проверьте под в кластере: kubectl -n kaskan logs deploy/kaskan-agent"
            fix_en = "check the pod in the cluster: kubectl -n kaskan logs deploy/kaskan-agent"
        else:
            fix_ru = f"проверьте службу на сервере: systemctl status {SERVICE}"
            fix_en = f"check the service on the server: systemctl status {SERVICE}"
        who_ru, who_en = ("Помощник в кластере", "Cluster helper") if cluster else ("Агент", "Agent")
        if reason == "silent":
            what_ru = f"{who_ru} не выходит на связь {_span(now - seen, 'ru')}"
            what_en = f"{who_en} has not checked in for {_span(now - seen, 'en')}"
            fact_ru, fact_en = f"{host}: последний опрос {_at(seen)}", f"{host}: last check-in {_at(seen)}"
            if waiting_report(c) and abs(c.collect_started_at - seen) < timedelta(minutes=1):
                # случай «получил команду собирать и пропал»: опрос и команда - одно и то же
                fact_ru = f"{host}: пропал после команды собирать {_at(c.collect_started_at)}"
                fact_en = f"{host}: went silent after the collect command at {_at(c.collect_started_at)}"
            elif waiting_report(c):
                fact_ru += f", команду собирать получил {_at(c.collect_started_at)}"
                fact_en += f", got the collect command at {_at(c.collect_started_at)}"
        else:
            what_ru = f"{who_ru} не прислал отчет {_span(now - c.collect_started_at, 'ru')}"
            what_en = f"{who_en} has sent no report for {_span(now - c.collect_started_at, 'en')}"
            fact_ru = f"{host}: команду собирать получил {_at(c.collect_started_at)}"
            fact_en = f"{host}: got the collect command at {_at(c.collect_started_at)}"
        facts_ru, facts_en = [fact_ru, fix_ru], [fact_en, fix_en]
        a = await alerts.emit(
            db, "agent_silent", "high", what_ru, what_en, facts_ru=facts_ru, facts_en=facts_en, asset=asset,
            details={"connection_id": c.id, "reason": reason, "last_seen_at": seen.isoformat() if seen else None,
                     "collect_started_at": c.collect_started_at.isoformat() if c.collect_started_at else None},
            dedup_key=f"agent_silent:{c.id}:{reason}:{mark.isoformat() if mark else '-'}",
            dedup_hours=ALERT_DEDUP_HOURS, group=f"agent_silent:{reason}")
        made += a is not None
    return made
