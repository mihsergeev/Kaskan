"""Сводка состояния панели для раздела «Система» и счетчика на шестеренке.

Бэкенд отдает факты, а текст и оценку «в порядке / требует внимания»
собирает интерфейс: так подписи переводятся в одном месте.
"""

import time
from datetime import datetime

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import backup, dbroles, jobs, panel_errors
from app.collector import dist as dist_mod
from app.config import get_settings
from app.feeds.sources import FEEDS
from app.models import AppSetting, FeedState, HostConnection, Job, NotifyChannel
from app.sessions import utcnow

SCANNER_SEEN_KEY = "scanner_seen_at"
_seen_written = 0.0  # когда этот процесс последний раз записал отметку


async def mark_scanner_seen(db: AsyncSession) -> None:
    """Отметка «сканер жив»: пишется не чаще раза в минуту на процесс, коммит - за вызывающим."""
    global _seen_written
    now = time.monotonic()
    if now - _seen_written < 60:
        return
    _seen_written = now
    stmt = insert(AppSetting).values(key=SCANNER_SEEN_KEY, value=utcnow().isoformat())
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


def _reset_seen_throttle() -> None:
    global _seen_written
    _seen_written = 0.0


async def _scanner_seen(db: AsyncSession) -> datetime | None:
    row = await db.get(AppSetting, SCANNER_SEEN_KEY)
    if row is None or not row.value:
        return None
    try:
        return datetime.fromisoformat(row.value)
    except ValueError:
        return None


async def _database(db: AsyncSession) -> dict:
    started = time.perf_counter()
    version = await db.scalar(text("SHOW server_version"))
    latency = round((time.perf_counter() - started) * 1000, 1)
    size = await db.scalar(text("SELECT pg_database_size(current_database())"))
    migration = await db.scalar(text("SELECT version_num FROM alembic_version LIMIT 1"))
    return {"version": str(version or "").split(" ")[0], "size": int(size or 0), "migration": str(migration or ""),
            "latency_ms": latency}


async def _queue(db: AsyncSession) -> dict:
    counts = dict((await db.execute(select(Job.status, func.count()).where(Job.status.in_(("queued", "running")))
                                    .group_by(Job.status))).all())
    oldest = await db.scalar(select(func.min(Job.created_at)).where(Job.status == "queued"))
    return {"queued": counts.get("queued", 0), "running": counts.get("running", 0), "paused": await jobs.is_paused(db),
            "oldest_queued_at": oldest, "scanner_seen_at": await _scanner_seen(db)}


async def _feeds(db: AsyncSession) -> list[dict]:
    rows = {r.name: r for r in (await db.scalars(select(FeedState))).all()}
    out = []
    for f in FEEDS:
        r = rows.get(f.name)
        out.append({"name": f.name, "interval_minutes": f.interval_minutes,
                    "enabled": r.enabled if r else True, "status": r.status if r else "pending",
                    "last_run_at": r.last_run_at if r else None, "last_success_at": r.last_success_at if r else None,
                    "last_error": (r.last_error if r else "")[:300]})
    return out


async def _collector(db: AsyncSession) -> dict:
    s = get_settings()
    d = dist_mod.load(s.collector_dist, s.collector_pubkey)
    active = (await db.execute(select(HostConnection.id, HostConnection.last_error)
                               .where(HostConnection.status == "active"))).all()
    return {"available": d.ok, "error": d.error[:300], "version": d.version, "active": len(active),
            "failing": sum(1 for _, err in active if err)}


async def _notify(db: AsyncSession) -> dict:
    rows = (await db.scalars(select(NotifyChannel).order_by(NotifyChannel.id))).all()
    return {"channels": len(rows), "enabled": sum(1 for c in rows if c.enabled),
            "failing": [{"id": c.id, "name": c.name, "type": c.type, "fail_count": c.fail_count,
                         "last_error": c.last_error[:300], "last_ok_at": c.last_ok_at}
                        for c in rows if c.enabled and c.fail_count > 0]}


def _backup() -> dict:
    st = backup.read_status()
    return {"configured": st.configured, "at": st.at, "ok": st.ok, "size": st.size, "detail": st.detail,
            "keep": st.keep, "copies": len(st.files), "offsite": st.offsite, "stale": st.stale,
            "max_age_hours": st.max_age_hours}


async def status(db: AsyncSession) -> dict:
    return {"now": utcnow(), "version": get_settings().version, "database": await _database(db),
            "queue": await _queue(db), "feeds": await _feeds(db), "collector": await _collector(db),
            "notify": await _notify(db), "backup": _backup(), "errors": await panel_errors.counts(db),
            "db_roles": await dbroles.status(db)}
