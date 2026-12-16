"""Статус бэкапов базы.

Бэкап делает не бэкенд, а скрипт ops/backup.sh на хосте (pg_dump из
контейнера базы, шифрование на лету, ротация, копия на другой сервер).
Так бэкап не зависит от того, жив ли бэкенд. Скрипт пишет отметку
status.json в каталог бэкапов, бэкенд видит этот каталог только на чтение:
показывает статус в интерфейсе и шлет алерт, если бэкап давно не делался
или последний упал.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts
from app.config import get_settings
from app.models import AppSetting
from app.sessions import utcnow

STATUS_FILE = "status.json"
NAME = re.compile(r"^kaskan-\d{8}-\d{6}\.dump\.sealed$")
ALERTED_KEY = "backup_alerted"


@dataclass
class BackupFile:
    name: str
    size: int
    mtime: datetime


@dataclass
class BackupStatus:
    configured: bool = False  # скрипт хоть раз отработал (есть status.json)
    at: datetime | None = None
    ok: bool = False
    file: str = ""
    size: int = 0
    detail: str = ""
    keep: int = 0
    offsite: str = ""
    files: list[BackupFile] = field(default_factory=list)
    max_age_hours: int = 48
    stale: bool = True  # пока бэкапов нет, они и устаревшие


def _parse_time(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else None


def read_status(now: datetime | None = None) -> BackupStatus:
    s = get_settings()
    root = Path(s.backup_dir)
    st = BackupStatus(max_age_hours=s.backup_max_age_hours)
    try:
        files = [p for p in root.iterdir() if NAME.match(p.name) and p.is_file()]
    except OSError:
        files = []
    for p in sorted(files, key=lambda x: x.name, reverse=True)[:100]:
        try:
            info = p.stat()
        except OSError:  # ротация ops/backup.sh удалила файл между чтением каталога и stat
            continue
        st.files.append(BackupFile(p.name, info.st_size, datetime.fromtimestamp(info.st_mtime).astimezone()))
    try:
        raw = json.loads((root / STATUS_FILE).read_text("utf-8"))
    except (OSError, ValueError):
        return st
    if not isinstance(raw, dict):
        return st
    st.configured = True
    st.at = _parse_time(raw.get("at"))
    st.ok = raw.get("ok") is True
    st.file = str(raw.get("file") or "")[:200]
    size = raw.get("size")
    st.size = size if isinstance(size, int) and size >= 0 else 0
    st.detail = str(raw.get("detail") or "")[:500]
    keep = raw.get("keep")
    st.keep = keep if isinstance(keep, int) and keep > 0 else 0
    st.offsite = str(raw.get("offsite") or "")[:100]
    # время последнего удачного бэкапа: при неудаче это время самого нового файла
    last_ok = st.at if st.ok else (st.files[0].mtime if st.files else None)
    now = now or utcnow()
    st.stale = last_ok is None or now - last_ok > timedelta(hours=st.max_age_hours)
    return st


async def _flag(db: AsyncSession) -> bool:
    row = await db.get(AppSetting, ALERTED_KEY)
    return row is not None and row.value == "1"


async def _set_flag(db: AsyncSession, on: bool) -> None:
    stmt = insert(AppSetting).values(key=ALERTED_KEY, value="1" if on else "0")
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


async def watch(db: AsyncSession, now: datetime | None = None) -> str:
    """Проход сторожа (без commit). Пока бэкапы не настроены - молчит."""
    st = read_status(now)
    if not st.configured:
        return "off"
    bad = st.stale or not st.ok
    alerted = await _flag(db)
    if bad:
        if not st.ok:
            ru, en = "Бэкап базы не удался", "Database backup failed"
        else:
            ru = f"Бэкапа базы нет больше {st.max_age_hours} ч"
            en = f"No database backup for more than {st.max_age_hours} h"
        facts = [st.detail] if st.detail else []
        await alerts.emit(db, "backup", "high", ru, en, facts_ru=facts, facts_en=facts,
                          details={"file": st.file, "detail": st.detail},
                          link="#/settings/backups", dedup_key="backup:bad", dedup_hours=24)
        if not alerted:
            await _set_flag(db, True)
        return "bad"
    if alerted:
        await alerts.emit(db, "backup", "info", "Бэкапы базы снова в порядке", "Database backups are back to normal",
                          details={"file": st.file}, link="#/settings/backups")
        await _set_flag(db, False)
    return "ok"

