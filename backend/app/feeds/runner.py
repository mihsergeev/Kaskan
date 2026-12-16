"""Цикл обновления источников: python -m app.feeds.

Источники идут по очереди, у каждого свой срок, таймаут и курсор. Ошибка
одного записывается в feed_state и не мешает остальным. Advisory lock не
дает двум экземплярам обновлять один источник одновременно.
"""

import asyncio
import hashlib
import logging
import shutil
import time
from datetime import timedelta
from pathlib import Path

import httpx
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert

from app import panel_errors
from app.config import get_settings
from app.db import create_engine_and_factory
from app.feeds.osv_scope import WAKE_GAP
from app.feeds.sources import FEEDS, Ctx, Feed, FeedError
from app.feeds.store import VulnsBusy
from app.models import FeedState
from app.sessions import utcnow

log = logging.getLogger("kaskan.feeds")
TICK = 30


def _lock_id(name: str) -> int:
    return int(hashlib.sha256(f"feed:{name}".encode()).hexdigest()[:12], 16)


async def ensure_rows(factory) -> None:
    async with factory() as db:
        for f in FEEDS:
            await db.execute(insert(FeedState).values(name=f.name, next_run_at=utcnow()).on_conflict_do_nothing())
        await db.commit()


async def _set(factory, name: str, **values) -> None:
    async with factory() as db:
        row = await db.get(FeedState, name)
        for k, v in values.items():
            setattr(row, k, v)
        await db.commit()


async def run_feed(factory, http: httpx.AsyncClient, feed: Feed, settings, workroot: Path) -> bool:
    """Один запуск источника. True - отработал успешно."""
    async with factory() as lock_db:
        got = await lock_db.scalar(text("SELECT pg_try_advisory_lock(:id)"), {"id": _lock_id(feed.name)})
        if not got:
            return False
        try:
            state = await lock_db.get(FeedState, feed.name)
            started = time.monotonic()
            await _set(factory, feed.name, status="running", last_run_at=utcnow(), last_error="")
            workdir = workroot / feed.name
            shutil.rmtree(workdir, ignore_errors=True)
            workdir.mkdir(parents=True, exist_ok=True)

            async def progress(message: str) -> None:
                log.info("%s", message)

            ctx = Ctx(factory=factory, http=http, workdir=workdir, cursor=state.cursor, settings=settings,
                      progress=progress)
            try:
                items, cursor = await asyncio.wait_for(feed.run(ctx), feed.timeout_minutes * 60)
            except Exception as exc:  # noqa: BLE001
                if isinstance(exc, (FeedError, VulnsBusy)):
                    # ожидаемая ситуация (источник недоступен, база еще пуста) - без стектрейса
                    log.warning("feed %s: %s", feed.name, exc)
                else:
                    log.exception("feed %s failed", feed.name)
                msg = f"{type(exc).__name__}: {exc}"[:2000] if str(exc) else type(exc).__name__
                await _set(factory, feed.name, status="error", last_error=msg,
                           duration_ms=int((time.monotonic() - started) * 1000),
                           # занятая vulns освобождается за минуты: повтор скоро, а не через час
                           next_run_at=utcnow() + timedelta(
                               minutes=5 if isinstance(exc, VulnsBusy) else min(feed.interval_minutes, 60)))
                return False
            finally:
                shutil.rmtree(workdir, ignore_errors=True)
            total = await count_total(feed, ctx, state.total)
            await _set(factory, feed.name, status="ok", cursor=cursor, last_items=items, last_success_at=utcnow(),
                       duration_ms=int((time.monotonic() - started) * 1000), total=total,
                       next_run_at=utcnow() + timedelta(minutes=feed.interval_minutes))
            log.info("feed %s ok: %s items", feed.name, items)
            return True
        finally:
            await lock_db.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": _lock_id(feed.name)})


async def count_total(feed: Feed, ctx: Ctx, previous: int | None = None) -> int | None:
    """Сколько всего в базе у источника. Сбой подсчета не портит удачный проход: остается старое число."""
    if feed.total is None:
        return None
    try:
        return await feed.total(ctx)
    except Exception:  # noqa: BLE001
        log.warning("feed %s: total count failed", feed.name, exc_info=True)
        return previous


async def fill_totals(factory, http: httpx.AsyncClient, settings, workroot: Path) -> None:
    """Досчитать total, которого еще нет (первый старт после обновления), не дожидаясь прохода."""
    try:
        async with factory() as db:
            missing = set((await db.scalars(text("SELECT name FROM feed_state WHERE total IS NULL"))).all())
        for feed in FEEDS:
            if feed.name not in missing or feed.total is None:
                continue
            ctx = Ctx(factory=factory, http=http, workdir=workroot, cursor="", settings=settings)
            total = await count_total(feed, ctx)
            if total is not None:
                async with factory() as db:
                    await db.execute(text("UPDATE feed_state SET total = :t WHERE name = :n AND total IS NULL"),
                                     {"t": total, "n": feed.name})
                    await db.commit()
    except Exception:  # noqa: BLE001 - подсчет для показа не должен останавливать источники
        log.exception("feed totals")


async def main() -> None:
    settings = get_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    engine, factory = create_engine_and_factory(settings.db_url, "feeds")
    panel_errors.install(factory, "feeds")
    workroot = Path(settings.feeds_workdir)
    await ensure_rows(factory)
    # зависшие после аварийной остановки «running» - снова в работу
    async with factory() as db:
        await db.execute(text("UPDATE feed_state SET status='idle' WHERE status='running'"))
        await db.commit()
    async with httpx.AsyncClient(http2=False, timeout=60) as http:
        # У каждого источника свой цикл: медленная загрузка одного (архив CVE List
        # на сотни мегабайт) не задерживает остальные.
        await asyncio.gather(fill_totals(factory, http, settings, workroot),
                             *(feed_loop(factory, http, feed, settings, workroot) for feed in FEEDS))
    await engine.dispose()


async def feed_loop(factory, http: httpx.AsyncClient, feed: Feed, settings, workroot: Path) -> None:
    while True:
        try:
            async with factory() as db:
                row = await db.get(FeedState, feed.name)
                due = bool(row and row.enabled and (row.next_run_at is None or row.next_run_at <= utcnow()))
                # раньше срока: например, OSV для выпуска ОС нового сервера (не чаще WAKE_GAP)
                if (not due and row and row.enabled and feed.wake and row.status != "running"
                        and (row.last_run_at is None or utcnow() - row.last_run_at >= WAKE_GAP)):
                    due = await feed.wake(db)
            if due:
                await run_feed(factory, http, feed, settings, workroot)
        except Exception:  # noqa: BLE001 - цикл источника не должен умирать
            log.exception("feed loop %s", feed.name)
        await asyncio.sleep(TICK)
