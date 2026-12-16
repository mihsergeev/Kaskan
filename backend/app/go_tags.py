"""Тег выпуска по ревизии основного модуля Go-бинарника (proxy.golang.org).

k0s, k3s и другие сборки встраивают containerd, runc и т.п. как основной модуль бинарника, и Go
пишет ему псевдоверсию: v2.0.0-20261013223338-6f589cf13dc0 при исходниках тега v2.3.7. Сканеры
сравнивают псевдоверсию с диапазонами бюллетеня и видят уязвимую ветку 2.0. Какой тег у ревизии,
знает прокси модулей: GET <goproxy>/<модуль>/@v/<ревизия>.info отвечает версией и Origin (коммит,
ссылка refs/tags/...).

Порядок:
- карточка находки go-module (app/provenance.py) ставит в очередь пару (модуль, ревизия), если
  модуль находки - основной модуль бинарника, версия - псевдоверсия, а модуль похож на публичный.
  Модуль с находкой - модуль с бюллетенем, поэтому имена приватных модулей наружу не уходят;
- feeds (источник go_tags, в нем выход в интернет) спрашивает прокси и записывает ответ. Ответ
  принимается, только если Origin.Hash - та же ревизия;
- карточка показывает тег и затронут ли он по диапазонам того же бюллетеня (OSV Go).

Запрос выключен (KASKAN_GOPROXY=off у бэкенда и feeds или источник go_tags выключен в настройках) -
карточка в очередь не ставит и пишет «запрос тегов выключен», feeds не будится.

Это справка, а не аттестация: ревизию прислал агент из ELF, сборка может быть dirty. Находку
это не закрывает и версию сопоставления не меняет; решение - «Исправлено поставщиком».
"""

import asyncio
import json
import re
from datetime import timedelta
from functools import cmp_to_key

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.match.ranges import fixed_versions, is_affected
from app.match.versions import semver_compare
from app.models import FeedState, Finding, GoRevision, OsvAdvisory, OsvAffected
from app.sessions import utcnow

FEED = "go_tags"
PENDING, TAG, UNTAGGED, UNKNOWN, ERROR = "pending", "tag", "untagged", "unknown", "error"
# только в карточке: запрос выключен, в очередь не ставили
OFF = "off"
# повторная проверка: тег не меняется; тега нет или прокси не знает - раз в неделю; сбой - через 6 ч
RETRY = {UNTAGGED: timedelta(days=7), UNKNOWN: timedelta(days=7), ERROR: timedelta(hours=6)}
# прогон укладывается в timeout_minutes=15 источника: 20 x (20 с + 0,2 с) - около 7 минут.
# Ответ .info - сотни байт, больше 64 КиБ не читаем
BATCH = 20
REQUEST_TIMEOUT = 20
MAX_INFO_BYTES = 64 << 10
# публичный модуль: первый элемент - доменное имя (github.com/..., go.etcd.io/..., k8s.io/...)
_MODULE = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:/[A-Za-z0-9._~+-]+)*")
_REVISION = re.compile(r"[0-9a-f]{12,40}")
_PSEUDO = re.compile(r"(?:^|[-.])\d{14}-([0-9a-f]{12})(?:\+[0-9A-Za-z.-]+)?$")
_TAG = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def public_module(module: str) -> bool:
    return len(module) <= 300 and bool(_MODULE.fullmatch(module)) and ".." not in module


def candidate(go: dict, module: str) -> tuple[str, str] | None:
    """(модуль, ревизия) для запроса или None: модуль находки - основной модуль бинарника с псевдоверсией."""
    if not go.get("self") or not go.get("pseudo") or not public_module(module):
        return None
    revision = str(go.get("revision") or "").lower()
    if not _REVISION.fullmatch(revision):
        m = _PSEUDO.search(str(go.get("version") or ""))
        revision = m.group(1) if m else ""
    return (module, revision) if _REVISION.fullmatch(revision) else None


def proxy_base(value: str | None = None) -> str:
    """Адрес прокси из KASKAN_GOPROXY или "" - запрос выключен."""
    base = str(get_settings().goproxy if value is None else value or "").strip()
    return "" if base.lower() in ("", OFF) else base


async def enabled(db: AsyncSession) -> bool:
    """Будет ли ответ: прокси задан и источник go_tags не выключен в настройках (нет строки - включен)."""
    if not proxy_base():
        return False
    return await db.scalar(select(FeedState.enabled).where(FeedState.name == FEED)) is not False


def escape_path(module: str) -> str:
    """Путь модуля для прокси: заглавная буква -> ! и строчная (golang.org/ref/mod#goproxy-protocol)."""
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), module)


# ---------------------------------------------------------------- бэкенд: очередь и карточка
async def queue(db: AsyncSession, pairs: set[tuple[str, str]]) -> None:
    if pairs:
        await db.execute(insert(GoRevision).values([{"module": m, "revision": r} for m, r in sorted(pairs)])
                         .on_conflict_do_nothing())


async def lookup(db: AsyncSession, pairs: set[tuple[str, str]]) -> dict[tuple[str, str], GoRevision]:
    if not pairs:
        return {}
    rows = (await db.scalars(select(GoRevision).where(
        or_(*(and_(GoRevision.module == m, GoRevision.revision == r) for m, r in pairs))))).all()
    return {(r.module, r.revision): r for r in rows}


async def tag_affected(db: AsyncSession, f: Finding, module: str, tag: str) -> dict:
    """Затронут ли тег по диапазонам бюллетеня находки в OSV Go: {"affected": bool, "fixed": [...]} или {}."""
    ids = [i for i in {f.rule_id, *(f.cves or [])} if i]
    if not ids:
        return {}
    advisories = (await db.scalars(select(OsvAdvisory.id).where(
        OsvAdvisory.ecosystem == "Go", OsvAdvisory.withdrawn.is_(None),
        or_(OsvAdvisory.id.in_(ids), OsvAdvisory.aliases.overlap(ids))))).all()
    if not advisories:
        return {}
    docs = (await db.scalars(select(OsvAffected.ranges).where(
        OsvAffected.ecosystem == "Go", OsvAffected.package == module,
        OsvAffected.advisory_id.in_(advisories)))).all()
    if not docs:
        return {}
    version = tag[1:] if tag.startswith("v") else tag
    fixed = sorted({v for d in docs for v in fixed_versions(d)}, key=cmp_to_key(semver_compare))
    return {"affected": any(is_affected(version, d, semver_compare) for d in docs),
            "advisories": sorted(advisories)[:5], "fixed": fixed[:10]}


def view(row: GoRevision | None, on: bool = True) -> dict:
    """Ответ для карточки. Запрос выключен - вместо «в очереди» OFF, готовый ответ показывается."""
    if row is None or row.status == PENDING:
        return {"status": PENDING if on else OFF}
    out = {"status": row.status, "version": row.version, "ref": row.ref, "error": row.error,
           "checked_at": row.checked_at.isoformat() if row.checked_at else ""}
    return {k: v for k, v in out.items() if v}


# ---------------------------------------------------------------- feeds: запрос к прокси
def _due(now):
    return or_(GoRevision.status == PENDING,
               *(and_(GoRevision.status == st, GoRevision.checked_at < now - gap) for st, gap in RETRY.items()))


async def due_count(db: AsyncSession) -> int:
    return int(await db.scalar(select(func.count()).select_from(GoRevision).where(_due(utcnow()))) or 0)


async def wake(db: AsyncSession) -> bool:
    """Внеочередной прогон: в очереди есть ревизии (карточку открыли - ответ нужен сейчас). При
    KASKAN_GOPROXY=off не будим: прогон сразу вышел бы, а очередь осталась бы той же. Выключенный
    в настройках источник runner не будит сам."""
    if not proxy_base():
        return False
    return await db.scalar(select(GoRevision.module).where(GoRevision.status == PENDING).limit(1)) is not None


def parse_info(doc, revision: str) -> tuple[str, str, str, str]:
    """(статус, версия, ссылка, ошибка) по ответу .info прокси."""
    if not isinstance(doc, dict):
        return ERROR, "", "", "unexpected answer"
    version = doc.get("Version") if isinstance(doc.get("Version"), str) else ""
    origin = doc.get("Origin") if isinstance(doc.get("Origin"), dict) else {}
    commit = str(origin.get("Hash") or "").lower()
    ref = str(origin.get("Ref") or "")[:200]
    if not commit.startswith(revision) or len(commit) < len(revision):
        # ответ про другой коммит (или без Origin): тегу не верим
        return ERROR, "", "", f"proxy answered for another commit: {commit[:40] or 'none'}"
    # тег модуля в подкаталоге - refs/tags/<подкаталог>/vX.Y.Z; +incompatible в имени тега нет
    plain = version.split("+", 1)[0]
    if (_TAG.fullmatch(version) and not _PSEUDO.search(version) and ref.startswith("refs/tags/")
            and (ref == f"refs/tags/{plain}" or ref.endswith(f"/{plain}"))):
        return TAG, version[:100], ref, ""
    if _TAG.fullmatch(version) and _PSEUDO.search(version):
        return UNTAGGED, "", "", ""
    return ERROR, "", "", f"unexpected version {version[:60]!r}"


async def _get_info(http, url: str, user_agent: dict) -> tuple[int, object]:
    """(код ответа, JSON при 200). Тело читается потоком до MAX_INFO_BYTES."""
    async with http.stream("GET", url, headers=user_agent, follow_redirects=False) as r:
        if r.status_code != 200:
            return r.status_code, None
        body = bytearray()
        async for chunk in r.aiter_bytes():
            body += chunk
            if len(body) > MAX_INFO_BYTES:
                raise ValueError(f"answer larger than {MAX_INFO_BYTES} bytes")
        return 200, json.loads(bytes(body))


async def resolve(factory, http, base: str, user_agent: dict) -> int:
    """Проверить ревизии из очереди. Возвращает, сколько записей обновлено."""
    async with factory() as db:
        rows = (await db.execute(select(GoRevision.module, GoRevision.revision).where(_due(utcnow()))
                                 .order_by(GoRevision.requested_at).limit(BATCH))).all()
    done = 0
    for module, revision in rows:
        url = f"{base.rstrip('/')}/{escape_path(module)}/@v/{revision}.info"
        try:
            # общий предел на запрос: таймаут httpx - на каждое чтение, медленный ответ тянулся бы дольше
            code, doc = await asyncio.wait_for(_get_info(http, url, user_agent), REQUEST_TIMEOUT)
            if code == 200:
                status, version, ref, error = parse_info(doc, revision)
            elif code in (404, 410):
                status, version, ref, error = UNKNOWN, "", "", ""
            else:
                status, version, ref, error = ERROR, "", "", f"HTTP {code}"
        except Exception as exc:  # noqa: BLE001 - сеть, JSON: запись ошибки, а не падение источника
            status, version, ref, error = ERROR, "", "", f"{type(exc).__name__}: {exc}"[:300]
        async with factory() as db:
            await db.execute(update(GoRevision).where(GoRevision.module == module, GoRevision.revision == revision)
                             .values(status=status, version=version, ref=ref, error=error[:300], checked_at=utcnow()))
            await db.commit()
        done += 1
        await asyncio.sleep(0.2)
    return done
