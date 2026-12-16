"""Сроки хранения истории и ночная чистка.

Что растет со временем и чистится по сроку (дни, 0 - хранить всегда):

  * jobs - завершенные задачи сканов и сборов с их результатами. Последняя задача каждого вида у
    актива остается (по ней видно последний скан и сравниваются порты), как и задачи, на которые
    ссылаются снимки серверов и находки;
  * finding_events - история находок (появилась, исправлена, смена статуса);
  * alerts - события оповещений (не короче 90 дней: окно повторов радара CVE - 30 дней);
  * audit_log - журнал действий, не короче года;
  * host_snapshots - старые снимки серверов: их и так не больше 10 на сервер
    (app/collector/report.py), последний снимок остается всегда;
  * fixed_findings - исправленные находки по дате исправления. По умолчанию выключено: удаленная
    находка пропадает из отчетов, а вернувшаяся проблема заводится заново, без своей истории.

Справочники уязвимостей (vulns, osv_*) здесь не чистятся: это копии баз источников. Журнал
ошибок панели чистится сам (app/panel_errors.py prune).

Сроки лежат в app_settings (ключ retention), итог последней чистки - в retention_state. Чистка
идет раз в сутки ночью из цикла чистки бэкенда (app/main.py), пачками по BATCH строк, каждая
пачка - своя короткая транзакция с lock_timeout: занятые строки ждут следующей ночи.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, exists, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app import audit
from app.models import Alert, AppSetting, AuditLog, Finding, FindingEvent, HostSnapshot, Job
from app.sessions import utcnow

log = logging.getLogger("kaskan.retention")

SETTINGS_KEY = "retention"
STATE_KEY = "retention_state"
BATCH = 1000
MAX_BATCHES = 200  # за ночь не больше 200 тысяч строк на категорию, остальное - следующей ночью
LOCK_TIMEOUT = "5s"
LOCK_NOT_AVAILABLE = "55P03"  # SQLSTATE: lock_timeout истек
# ночь по UTC: 01:00-05:00 по Москве, 03:00-07:00 по Астане; ops/backup.sh по умолчанию в 03:17
NIGHT_HOURS = (22, 23, 0, 1)
EVERY = timedelta(hours=20)


@dataclass(frozen=True)
class Category:
    key: str
    table: str
    choices: tuple[int, ...]
    default: int


CATEGORIES: tuple[Category, ...] = (
    Category("jobs", "jobs", (90, 180, 365, 730, 0), 180),
    Category("finding_events", "finding_events", (180, 365, 730, 0), 365),
    Category("alerts", "alerts", (90, 180, 365, 730, 0), 180),
    Category("audit_log", "audit_log", (365, 730, 1095, 0), 730),
    Category("host_snapshots", "host_snapshots", (30, 90, 180, 365, 0), 90),
    Category("fixed_findings", "findings", (180, 365, 730, 0), 0),
)
BY_KEY = {c.key: c for c in CATEGORIES}
# порядок чистки: находки уносят свои события, снимки отпускают свои задачи
ORDER = ("fixed_findings", "finding_events", "host_snapshots", "jobs", "alerts", "audit_log")
FINISHED = ("succeeded", "failed", "cancelled")
REFERENCE_TABLES = ("vulns", "osv_advisories", "osv_affected")


def _parse(raw: str | None) -> dict:
    try:
        doc = json.loads(raw or "{}")
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


async def get_days(db: AsyncSession) -> dict[str, int]:
    """Текущие сроки; неизвестное или недопустимое значение - срок по умолчанию."""
    row = await db.get(AppSetting, SETTINGS_KEY)
    saved = _parse(row.value if row else None)
    out = {}
    for c in CATEGORIES:
        v = saved.get(c.key)
        out[c.key] = v if isinstance(v, int) and not isinstance(v, bool) and v in c.choices else c.default
    return out


async def set_days(db: AsyncSession, days: dict[str, int]) -> dict[str, int]:
    """Без commit. Значения уже проверены по choices."""
    merged = {**await get_days(db), **days}
    value = json.dumps(merged, sort_keys=True)
    stmt = insert(AppSetting).values(key=SETTINGS_KEY, value=value)
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))
    return merged


async def get_state(db: AsyncSession) -> dict:
    row = await db.get(AppSetting, STATE_KEY)
    return _parse(row.value if row else None)


def condition(key: str, cutoff: datetime):
    """(модель, условие «пора удалять»): одно и то же для чистки и для счетчика в настройках."""
    if key == "jobs":
        latest = aliased(Job)
        return Job, and_(
            Job.status.in_(FINISHED),
            func.coalesce(Job.finished_at, Job.created_at) < cutoff,
            Job.id.not_in(select(func.max(latest.id)).group_by(latest.asset_id, latest.kind)),
            ~exists().where(HostSnapshot.job_id == Job.id),
            ~exists().where(Finding.last_job_id == Job.id),
        )
    if key == "finding_events":
        return FindingEvent, FindingEvent.ts < cutoff
    if key == "alerts":
        return Alert, Alert.created_at < cutoff
    if key == "audit_log":
        return AuditLog, AuditLog.ts < cutoff
    if key == "host_snapshots":
        # последний снимок сервера (и кластера) - текущее состояние, его не трогаем
        latest = aliased(HostSnapshot)
        return HostSnapshot, and_(
            HostSnapshot.collected_at < cutoff,
            HostSnapshot.id.not_in(select(func.max(latest.id)).group_by(latest.asset_id, latest.mode == "k8s")),
        )
    if key == "fixed_findings":
        return Finding, and_(Finding.status == "fixed", Finding.fixed_at < cutoff)
    raise KeyError(key)


async def _purge(factory, key: str, cutoff: datetime) -> tuple[int, bool]:
    """Удаляет пачками. (сколько удалено, дошли ли до конца)."""
    model, cond = condition(key, cutoff)
    total = 0
    for _ in range(MAX_BATCHES):
        async with factory() as db:
            try:
                await db.execute(text(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT}'"))
                ids = list((await db.scalars(select(model.id).where(cond).order_by(model.id).limit(BATCH))).all())
                if not ids:
                    await db.rollback()
                    return total, True
                # условие проверяется еще раз при удалении: строку могли изменить между запросами
                res = await db.execute(delete(model).where(model.id.in_(ids), cond))
                await db.commit()
            except DBAPIError as exc:
                await db.rollback()
                if getattr(exc.orig, "sqlstate", None) != LOCK_NOT_AVAILABLE:
                    raise
                log.warning("retention %s: rows are busy, will retry next night", key)
                return total, False
        total += res.rowcount or 0
        if len(ids) < BATCH:
            return total, True
    return total, False


async def run(factory, now: datetime | None = None) -> dict:
    """Одна чистка по текущим срокам. Итог пишется в retention_state."""
    now = now or utcnow()
    async with factory() as db:
        days = await get_days(db)
    deleted: dict[str, int] = {}
    unfinished: list[str] = []
    for key in ORDER:
        if not days[key]:
            continue
        n, done = await _purge(factory, key, now - timedelta(days=days[key]))
        deleted[key] = n
        if not done:
            unfinished.append(key)
    state = {"at": now.isoformat(), "started_at": now.isoformat(), "deleted": deleted, "unfinished": unfinished}
    async with factory() as db:
        value = json.dumps(state)
        stmt = insert(AppSetting).values(key=STATE_KEY, value=value)
        await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))
        await db.commit()
        if any(deleted.values()):
            detail = ", ".join(f"{k}={v}" for k, v in deleted.items() if v)
            log.info("retention: deleted %s", detail)
            await audit.record(db, "system", "retention_purge", "history", detail)
    return state


def due(state: dict, now: datetime) -> bool:
    """Ночью и не чаще раза в EVERY (от начала последней чистки)."""
    if now.hour not in NIGHT_HOURS:
        return False
    try:
        last = datetime.fromisoformat(str(state.get("started_at") or state.get("at")))
    except ValueError:
        return True
    return now - last >= EVERY


async def _claim(factory, now: datetime) -> bool:
    """Отметка «чистка началась» под блокировкой строки: второй экземпляр бэкенда увидит ее и не
    начнет свою. Упавшая посреди чистка повторится следующей ночью."""
    async with factory() as db:
        await db.execute(insert(AppSetting).values(key=STATE_KEY, value="{}").on_conflict_do_nothing())
        row = await db.get(AppSetting, STATE_KEY, with_for_update=True, populate_existing=True)
        state = _parse(row.value if row else None)
        if row is None or not due(state, now):
            await db.rollback()
            return False
        row.value = json.dumps({**state, "started_at": now.isoformat()})
        await db.commit()
        return True


async def maybe_run(factory, now: datetime | None = None) -> dict | None:
    """Из цикла чистки бэкенда: чистит, если пора."""
    now = now or utcnow()
    async with factory() as db:
        if not due(await get_state(db), now):
            return None
    if not await _claim(factory, now):
        return None
    return await run(factory, now)


async def usage(db: AsyncSession, days: dict[str, int], now: datetime | None = None) -> list[dict]:
    """По категории: записей, примерно места и сколько уйдет при следующей чистке."""
    now = now or utcnow()
    out = []
    for c in CATEGORIES:
        model, _ = condition(c.key, now)
        size = int(await db.scalar(text("SELECT pg_total_relation_size(CAST(:t AS regclass))"), {"t": c.table}) or 0)
        if c.key == "jobs":
            rows = await db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(FINISHED)))
        elif c.key == "fixed_findings":
            rows = await db.scalar(select(func.count()).select_from(Finding).where(Finding.status == "fixed"))
            total = await db.scalar(select(func.count()).select_from(Finding)) or 0
            # место исправленных - их доля в таблице находок
            size = int(size * (rows or 0) / total) if total else 0
        else:
            rows = await db.scalar(select(func.count()).select_from(model))
        expired = 0
        if days[c.key]:
            _, cond = condition(c.key, now - timedelta(days=days[c.key]))
            expired = await db.scalar(select(func.count()).select_from(model).where(cond)) or 0
        out.append({"key": c.key, "days": days[c.key], "default": c.default, "choices": list(c.choices),
                    "rows": int(rows or 0), "size": size, "expired": int(expired)})
    return out


async def references(db: AsyncSession) -> list[dict]:
    """Справочники уязвимостей: только размер, число строк - оценка планировщика (count по
    миллионам строк дорог)."""
    rows = (await db.execute(text(
        "SELECT relname, GREATEST(reltuples, 0)::bigint, pg_total_relation_size(oid) FROM pg_class "
        "WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace AND relname = ANY(:t)"
    ), {"t": list(REFERENCE_TABLES)})).all()
    found = {r[0]: (int(r[1]), int(r[2])) for r in rows}
    return [{"table": t, "rows": found.get(t, (0, 0))[0], "size": found.get(t, (0, 0))[1]} for t in REFERENCE_TABLES]
