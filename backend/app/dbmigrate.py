"""Миграции без долгих блокировок.

Пока бэкенд обновляется, feeds, matcher и notifier прежней версии еще работают и держат свои транзакции
(загрузка источника, сопоставление). ALTER TABLE ждет за ними блокировку ACCESS EXCLUSIVE, а пока ждет, за
ним в очередь встают все запросы к таблице - панель стоит. Поэтому каждая миграция идет с lock_timeout
(alembic/env.py): не дождалась блокировки - отступает и повторяется целиком через паузу (with_lock_retry).
Уже примененные миграции не повторяются: у каждой своя транзакция (transaction_per_migration).

Индексы на больших таблицах в новых миграциях - create_index_concurrently() (как в 0064): запись в таблицу
не останавливается, прерванная сборка оставляет недостроенный индекс, повтор удаляет его и строит заново.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence

from sqlalchemy import text

log = logging.getLogger("kaskan.migrate")

LOCK_TIMEOUT = "5s"
# 6 попыток с паузой 5 с - около минуты: бэкенд за это время еще не станет unhealthy для compose
# (start_period 20 с + 3 проверки по 30 с), дальше миграция падает и контейнер перезапускается
ATTEMPTS = 6
PAUSE = 5.0
# lock_not_available (lock_timeout), deadlock_detected
LOCK_CODES = ("55P03", "40P01")
INDEX_LOCK_TIMEOUT = "10s"

_INDEX_INVALID = text("SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)")
_SET_LOCK_TIMEOUT = text("SELECT set_config('lock_timeout', :timeout, false)")


def lock_conflict(exc: BaseException) -> bool:
    """Ошибка - не дождались блокировки (код SQLSTATE у исключения драйвера или его причины)."""
    orig = getattr(exc, "orig", None)
    for e in (exc, orig, getattr(orig, "__cause__", None), exc.__cause__):
        code = getattr(e, "sqlstate", None) or getattr(e, "pgcode", None)
        if code in LOCK_CODES:
            return True
    return False


async def with_lock_retry(run: Callable[[], Awaitable[None]], attempts: int = ATTEMPTS,
                          pause: float = PAUSE) -> int:
    """run() заново, пока ошибка - конфликт блокировок. Возвращает номер удачной попытки."""
    for n in range(1, attempts + 1):
        try:
            await run()
            return n
        except Exception as exc:
            if n >= attempts or not lock_conflict(exc):
                raise
            log.warning("migration waited too long for a lock (attempt %d of %d), retrying in %.0f s: %s",
                        n, attempts, pause, str(exc).splitlines()[0][:200])
            await asyncio.sleep(pause)
    raise AssertionError("unreachable")


def _with_index_timeout(fn: Callable[[], None], timeout: str) -> None:
    from alembic import op

    with op.get_context().autocommit_block():
        conn = op.get_bind()
        old = conn.scalar(text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})
        try:
            fn()
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": old})


def create_index_concurrently(name: str, table: str, columns: Sequence[str], *, timeout: str = INDEX_LOCK_TIMEOUT,
                              **kw) -> None:
    """CREATE INDEX CONCURRENTLY из миграции (вне ее транзакции). Недостроенный индекс от прерванной
    попытки удаляется и строится заново; готовый не трогается."""
    from alembic import op

    def build() -> None:
        if op.get_bind().scalar(_INDEX_INVALID, {"name": name}):
            op.drop_index(name, table_name=table, postgresql_concurrently=True, if_exists=True)
        op.create_index(name, table, list(columns), postgresql_concurrently=True, if_not_exists=True, **kw)

    _with_index_timeout(build, timeout)


def drop_index_concurrently(name: str, table: str, *, timeout: str = INDEX_LOCK_TIMEOUT) -> None:
    from alembic import op

    _with_index_timeout(lambda: op.drop_index(name, table_name=table, postgresql_concurrently=True,
                                              if_exists=True), timeout)
