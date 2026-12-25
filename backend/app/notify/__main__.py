"""Сервис оповещений: python -m app.notify.

Отдельный контейнер с выходом наружу (Telegram, SMTP, webhook, crt.sh,
RDAP) и доступом к базе. Бэкенд сам наружу не ходит: он только пишет
события в таблицу alerts. Advisory lock не дает двум экземплярам отправить
одно событие дважды.
"""

import asyncio
import logging
import os
import time
from pathlib import Path

import httpx
from sqlalchemy import select, text

from app import panel_errors
from app.config import get_settings
from app.db import create_engine_and_factory
from app.models import NotifyChannel
from app.notify import deliver, watch
from app.sessions import utcnow

log = logging.getLogger("kaskan.notify")
LOCK_ID = 7401
TICK = 5
RADAR_EVERY = 600
SURFACE_EVERY = 3600
# файл-пульс для healthcheck в compose.yml: обновляется после каждого удачного прохода доставки
PULSE = Path(os.environ.get("KASKAN_NOTIFY_PULSE", "/tmp/kaskan-notifier.alive"))  # noqa: S108 - tmpfs контейнера


def pulse() -> None:
    try:
        PULSE.touch()
    except OSError:
        pass  # без пульса контейнер станет unhealthy, сама доставка от этого не зависит


async def tick(factory, http: httpx.AsyncClient, panel_url: str, state: dict) -> None:
    async with factory() as db:
        got = await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": LOCK_ID})
        if not got:
            await db.rollback()
            return
        for ch in (await db.scalars(select(NotifyChannel).order_by(NotifyChannel.id).with_for_update())).all():
            ch_id = ch.id
            # точка сохранения на канал: ошибка базы в одном канале откатывает только его изменения, а не
            # прерывает транзакцию с курсорами всех каналов (раньше уже отправленное уходило еще раз)
            try:
                async with db.begin_nested():
                    await deliver.process_channel(db, http, ch, panel_url)
            except Exception:  # noqa: BLE001 - один канал не должен останавливать остальные
                log.exception("channel %s", ch_id)
        # отправленное фиксируется сразу: сбой радара или горячего ниже раньше откатывал и курсоры
        # каналов, и те же сообщения уходили еще раз
        await db.commit()
        now = time.monotonic()
        if now - state.get("radar", 0) >= RADAR_EVERY:
            if not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": LOCK_ID}):
                await db.rollback()
                return
            state["radar"] = now
            # горячее раньше радара: KEV на наших объектах, о которой уже пришло горячее, радар не повторяет
            hot = await watch.hot_pass(db)
            if hot:
                log.info("hot: %d alerts", hot)
            made = await watch.radar(db)
            if made:
                log.info("radar: %d alerts", made)
            await deliver.prune(db)
        await db.commit()


async def surface_loop(factory, http: httpx.AsyncClient) -> None:
    """Поверхность атаки - отдельной задачей, а не в tick: проход по сайтам идет минутами (crt.sh
    отвечает до 90 с на сайт), и в цикле доставки он задерживал срочные оповещения и мог пропустить
    час сводки."""
    while True:
        try:
            await watch.surface(factory, http)
        except Exception:  # noqa: BLE001
            log.exception("surface failed")
        await asyncio.sleep(SURFACE_EVERY)


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    settings = get_settings()
    engine, factory = create_engine_and_factory(settings.db_url, "notifier")
    panel_errors.install(factory, "notifier")
    panel_url = os.environ.get("KASKAN_PANEL_URL", "")
    state: dict = {}
    log.info("notifier started at %s", utcnow().isoformat())
    async with httpx.AsyncClient(headers={"user-agent": "kaskan-notifier"}) as http:
        if os.environ.get("KASKAN_SURFACE_MONITOR", "1") != "0":
            # ссылка на задачу держит ее от сборщика мусора
            state["surface_task"] = asyncio.create_task(surface_loop(factory, http))
        while True:
            try:
                await tick(factory, http, panel_url, state)
                pulse()
            except Exception:  # noqa: BLE001
                log.exception("tick failed")
            await asyncio.sleep(TICK)
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
