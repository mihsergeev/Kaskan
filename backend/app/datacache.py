"""Короткий кэш тяжелых сводок в памяти процесса: первая страница отчета (обзор, «Отчеты») и сводка
каталога CVE.

Ключ - параметры запроса и версия данных (data_versions.overview, миграция 0047): триггер в базе
поднимает ее при фиксации любой транзакции, которая изменила находки, объекты, группы, снимки,
оценки защищенности, исключения проверок или общий порог показа, - кто бы ее ни делал (бэкенд,
matcher). Новая находка, принятый риск, смена порога - и следующий запрос считает заново.
Плюс срок жизни TTL: то, что меняется само со временем (срок исправления наступил, порог показа
истек, «новые за сутки», флаг KEV из каталога), устаревает не больше чем на TTL секунд.

Версия читается до расчета: если данные изменились во время расчета, результат ляжет под старой
версией и больше не отдастся. Одновременные запросы с одним ключом ждут один расчет.

Кэшируются только ответы, которые не зависят от того, кто спрашивает (роль, группы, токен):
первая страница отчета и сводка каталога одинаковы для всех, кто их видит. Каждый процесс uvicorn
держит свой кэш (KASKAN_WEB_WORKERS), сбрасывать его между процессами не нужно: версия общая.
"""

import asyncio
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Hashable
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import DataVersion

TTL = 30.0  # секунд
MAX_ENTRIES = 200

# ключ -> (версия данных, когда посчитано по time.monotonic, значение)
_entries: OrderedDict[Hashable, tuple[int, float, Any]] = OrderedDict()
_locks: dict[Hashable, asyncio.Lock] = {}
stats = {"hit": 0, "miss": 0}


async def version(db: AsyncSession) -> int:
    return int(await db.scalar(select(DataVersion.version).where(DataVersion.name == "overview")) or 0)


def _fresh(key: Hashable, ver: int, now: float, ttl: float) -> tuple[bool, Any]:
    got = _entries.get(key)
    if got is None or got[0] != ver or now - got[1] >= ttl:
        return False, None
    _entries.move_to_end(key)
    return True, got[2]


async def cached(db: AsyncSession, key: Hashable, compute: Callable[[], Awaitable[Any]], ttl: float | None = None,
                 *, versioned: bool = True) -> Any:
    """Значение из кэша, если версия данных та же и срок не вышел, иначе compute(). Значение отдается
    как есть всем следующим запросам: вызывающий его не меняет. versioned=False - только срок (то, что
    от находок и объектов не зависит, например итоги каталога CVE)."""
    ttl = TTL if ttl is None else ttl
    ver = await version(db) if versioned else 0
    ok, value = _fresh(key, ver, time.monotonic(), ttl)
    if ok:
        stats["hit"] += 1
        return value
    lock = _locks.setdefault(key, asyncio.Lock())
    if lock.locked():
        # тот же расчет уже идет: ждать его без открытой транзакции - очередь одинаковых запросов
        # (обзор у всех открыт разом) не должна выбирать соединения пула
        await db.commit()
    async with lock:
        # пока ждали, тот же расчет мог закончить другой запрос
        ok, value = _fresh(key, ver, time.monotonic(), ttl)
        if ok:
            stats["hit"] += 1
            return value
        stats["miss"] += 1
        started = time.monotonic()
        value = await compute()
        _entries[key] = (ver, started, value)
        _entries.move_to_end(key)
        while len(_entries) > MAX_ENTRIES:
            _entries.popitem(last=False)
    if len(_locks) > 2 * MAX_ENTRIES:
        for k in [k for k, lk in _locks.items() if k not in _entries and not lk.locked()]:
            del _locks[k]
    return value


def reset() -> None:
    """Тесты: каждый начинает с пустого кэша."""
    _entries.clear()
    _locks.clear()
    stats.update(hit=0, miss=0)
