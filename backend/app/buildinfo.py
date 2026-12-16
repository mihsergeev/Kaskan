"""Номер сборки бэкенда: хэш кода, который реально лежит в образе.

Версия (1.0.0) меняется только выпуском, а пересборок между выпусками много: по ней не отличить
один образ от другого. Номер сборки считается при первом обращении из содержимого app/, alembic/
и requirements.lock: тот же код - тот же номер, любая правка - новый. Так не нужны ни git внутри сборки, ни аргументы
docker build, и пересборка без изменений не меняет номер (и не перезапускает контейнеры).
Номер отдается в /api/health (build) и заголовком X-Kaskan-Build на ответы API, пишется в журнал
ошибок панели. Номер сборки интерфейса считается так же, но отдельно (frontend/scripts/build-id.ts).
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

LENGTH = 12
_ROOT = Path(__file__).resolve().parent.parent  # /srv в образе
_PARTS = ("app", "alembic", "requirements.lock")
_SKIP_DIRS = {"__pycache__"}
_SKIP_SUFFIXES = {".pyc", ".pyo"}


def _files(root: Path) -> list[Path]:
    out: list[Path] = []
    for name in _PARTS:
        p = root / name
        if p.is_file():
            out.append(p)
        elif p.is_dir():
            out.extend(f for f in p.rglob("*") if f.is_file() and not _SKIP_DIRS.intersection(f.parts)
                       and f.suffix not in _SKIP_SUFFIXES)
    return sorted(out, key=lambda f: f.relative_to(root).as_posix())


def compute(root: Path = _ROOT) -> str:
    """Хэш путей и содержимого. Переводы строк приводятся к \\n: одинаковый код с Windows и Linux
    дает один номер."""
    h = hashlib.sha256()
    for f in _files(root):
        h.update(f.relative_to(root).as_posix().encode("utf-8", "replace") + b"\0")
        h.update(f.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()[:LENGTH]


@lru_cache(maxsize=1)
def build_id() -> str:
    try:
        return compute()
    except OSError:
        return ""
