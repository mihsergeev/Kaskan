"""Кэш списка адресов хоста из веб-архива (внешний скан, источник wayback, scanner wayback.py).

Сканер после успешного ответа CDX web.archive.org кладет список адресов хоста сюда, а в следующем скане берет его
отсюда, пока не прошло TTL: скан не зависит от архива, который с рабочих панелей часто отвечает 503/504 или долго.
Хранится только то, что ответил архив (дата, схема, порт, путь, запрос) - не ответы сайтов. Неудачный ответ архива
и запасной список Common Crawl сканер не кладет.

Имя хоста берется из задачи (объект задачи), а не из запроса сканера: сканер кладет и читает только хост своей
идущей задачи. Тело - недоверенный ввод: проверяются размер, число строк и каждое поле.
"""

import re
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import WaybackCache
from app.sessions import utcnow

TTL = timedelta(days=7)
MAX_ROWS = 15000  # как DEEP_MAX_ROWS сканера
MAX_BODY = 6 * 1024 * 1024
MAX_PATH = 500

_SINCE = re.compile(r"^\d{8}\Z", re.ASCII)
_SAFE = re.compile(r"^/[!-~]*\Z")


def _row(raw) -> list | None:
    if not isinstance(raw, list) or len(raw) != 5:
        return None
    since, scheme, port, path, query = raw
    if not (isinstance(since, str) and _SINCE.match(since)) or scheme not in ("http", "https"):
        return None
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536):
        return None
    if not (isinstance(path, str) and len(path) <= MAX_PATH and _SAFE.match(path)):
        return None
    if not (isinstance(query, str) and len(query) <= MAX_PATH and (not query or _SAFE.match("/" + query))):
        return None
    return [since, scheme, port, path, query]


def validate(body) -> dict | None:
    """Тело PUT от сканера -> запись или None (не то)."""
    if not isinstance(body, dict):
        return None
    max_rows, total, truncated, rows = body.get("max_rows"), body.get("total"), body.get("truncated"), body.get("rows")
    if not isinstance(max_rows, int) or isinstance(max_rows, bool) or not 0 < max_rows <= MAX_ROWS:
        return None
    if not isinstance(total, int) or isinstance(total, bool) or not 0 <= total <= 10 * MAX_ROWS:
        return None
    if not isinstance(truncated, bool) or not isinstance(rows, list) or len(rows) > MAX_ROWS:
        return None
    out = []
    for raw in rows:
        if (row := _row(raw)) is None:
            return None
        out.append(row)
    return {"max_rows": max_rows, "total": total, "truncated": truncated, "rows": out}


def norm_host(host: str | None) -> str:
    return (host or "").lower().rstrip(".")


async def load(db: AsyncSession, host: str) -> dict | None:
    """Свежая запись хоста или None."""
    row = await db.get(WaybackCache, norm_host(host))
    if row is None or row.fetched_at <= utcnow() - TTL:
        return None
    return {"fetched_at": row.fetched_at.isoformat(), "max_rows": row.max_rows, "total": row.total,
            "truncated": row.truncated, "rows": row.rows}


async def save(db: AsyncSession, host: str, data: dict) -> None:
    """Записать (заменить) список хоста; заодно удалить протухшие записи всех хостов."""
    now = utcnow()
    await db.execute(delete(WaybackCache).where(WaybackCache.fetched_at <= now - TTL))
    values = {"host": norm_host(host), "fetched_at": now, **data}
    stmt = insert(WaybackCache).values(**values)
    await db.execute(stmt.on_conflict_do_update(
        index_elements=[WaybackCache.host], set_={k: stmt.excluded[k] for k in values if k != "host"}))
