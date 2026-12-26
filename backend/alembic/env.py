import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app import (
    dbmigrate,
    models,  # noqa: F401  регистрирует таблицы в metadata
)
from app.config import get_settings
from app.db import Base, connect_url

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _do_run(connection) -> None:
    context.configure(
        connection=connection, target_metadata=target_metadata, compare_type=True, transaction_per_migration=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def _attempt(url: str, lock_timeout: str) -> None:
    engine = create_async_engine(url)
    try:
        async with engine.connect() as connection:
            # lock_timeout на сессию, для всех миграций (app/dbmigrate.py). Сразу commit: настройка, сделанная
            # в откаченной транзакции, откатилась бы вместе с ней
            await connection.execute(text("SELECT set_config('lock_timeout', :t, false)"), {"t": lock_timeout})
            await connection.commit()
            await connection.run_sync(_do_run)
    finally:
        await engine.dispose()


async def _run_online() -> None:
    # пустой пользователь (пароль KASKAN_DB_PASSWORD_APP не задан) - учетка kaskan, как у бэкенда
    url = connect_url(config.attributes.get("db_url") or get_settings().db_url)
    lock_timeout = config.attributes.get("lock_timeout") or dbmigrate.LOCK_TIMEOUT
    pause = config.attributes.get("lock_pause", dbmigrate.PAUSE)
    config.attributes["attempts"] = await dbmigrate.with_lock_retry(lambda: _attempt(url, lock_timeout), pause=pause)


if context.is_offline_mode():
    raise SystemExit("offline-миграции не поддерживаются")
asyncio.run(_run_online())
