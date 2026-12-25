"""Миграции с lock_timeout и повтором (app/dbmigrate.py, alembic/env.py).

Пока бэкенд обновляется, старые feeds и matcher держат свои транзакции. Миграция не должна стоять за ними
бесконечно (и держать очередь всех запросов к таблице): не дождалась блокировки - отступает и повторяется.
"""

import asyncio
import os
import threading
import time

import pytest
from alembic import command
from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from app import dbmigrate
from tests.conftest import HERE, TEST_DB_URL


def _cfg(**attrs) -> Config:
    # без файла alembic.ini: его fileConfig выключил бы логгеры, созданные другими тестами
    cfg = Config()
    cfg.set_main_option("script_location", os.path.join(HERE, "alembic"))
    cfg.attributes["db_url"] = TEST_DB_URL
    cfg.attributes.update(attrs)
    return cfg


def _hold(table: str, seconds: float, ready: threading.Event) -> None:
    """Долгая транзакция «старого сервиса» с блокировкой таблицы, в своем потоке и цикле."""

    async def hold() -> None:
        engine = create_async_engine(TEST_DB_URL)
        try:
            async with engine.connect() as conn:
                await conn.execute(text(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"))
                ready.set()
                await asyncio.sleep(seconds)
                await conn.rollback()
        finally:
            ready.set()
            await engine.dispose()

    asyncio.run(hold())


def test_migrations_retry_after_lock_timeout(migrated):
    ready = threading.Event()
    holder = threading.Thread(target=_hold, args=("alembic_version", 1.5, ready))
    holder.start()
    try:
        assert ready.wait(30)
        cfg = _cfg(lock_timeout="200ms", lock_pause=0.5)
        started = time.monotonic()
        command.upgrade(cfg, "head")
        assert cfg.attributes["attempts"] >= 2
        assert time.monotonic() - started < 30
    finally:
        holder.join()
    # без конфликта - с первой попытки
    cfg = _cfg(lock_timeout="200ms", lock_pause=0.5)
    command.upgrade(cfg, "head")
    assert cfg.attributes["attempts"] == 1


async def test_retry_only_on_lock_conflicts():
    calls = []

    class Locked(Exception):
        sqlstate = "55P03"

    async def flaky() -> None:
        calls.append(1)
        if len(calls) < 3:
            raise DBAPIError("ALTER TABLE x", {}, Locked("canceling statement due to lock timeout"))

    assert await dbmigrate.with_lock_retry(flaky, attempts=5, pause=0) == 3
    calls.clear()
    with pytest.raises(DBAPIError):
        await dbmigrate.with_lock_retry(flaky, attempts=2, pause=0)
    assert len(calls) == 2

    async def broken() -> None:
        calls.append(1)
        raise DBAPIError("ALTER TABLE x", {}, ValueError("syntax error"))

    calls.clear()
    with pytest.raises(DBAPIError):
        await dbmigrate.with_lock_retry(broken, attempts=5, pause=0)
    assert len(calls) == 1


async def test_create_index_concurrently(app):
    engine = app.state.engine
    name = "ix_migrate_scratch_v"
    async with engine.connect() as conn:
        await conn.execute(text("CREATE TABLE migrate_scratch (id int, v int)"))
        await conn.execute(text("INSERT INTO migrate_scratch SELECT g, g % 7 FROM generate_series(1, 100) g"))
        await conn.commit()
        try:
            def build(sync_conn) -> None:
                with Operations.context(MigrationContext.configure(sync_conn)):
                    dbmigrate.create_index_concurrently(name, "migrate_scratch", ["v"])
                    dbmigrate.create_index_concurrently(name, "migrate_scratch", ["v"])  # повтор не ломается

            await conn.run_sync(build)
            assert await conn.scalar(text("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:n)"),
                                     {"n": name}) is True
            # прежний lock_timeout сессии вернулся
            assert await conn.scalar(text("SHOW lock_timeout")) == "0"
            # проверки выше открыли транзакцию; миграция зовет autocommit_block вне чужой транзакции
            await conn.commit()

            def drop(sync_conn) -> None:
                with Operations.context(MigrationContext.configure(sync_conn)):
                    dbmigrate.drop_index_concurrently(name, "migrate_scratch")

            await conn.run_sync(drop)
            assert await conn.scalar(text("SELECT to_regclass(:n)"), {"n": name}) is None
        finally:
            await conn.rollback()
            await conn.execute(text("DROP TABLE IF EXISTS migrate_scratch"))
            await conn.commit()
