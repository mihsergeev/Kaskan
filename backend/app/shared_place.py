"""Одна проблема общей службы: та же находка на других объектах.

Сайты на одном IP и порту (виртуальные хосты одного nginx) получают от внешнего скана одинаковые находки
службы: уязвимая версия (svc), настройка TLS (testssl), ssh-audit, открытый порт, служба без пароля. Место
у них - адрес службы IP:порт, а не имя сайта, и отпечаток (sha256 источник|правило|место, app/findings.py)
у всех копий один. Находки остаются у каждого объекта: статусы, сроки, счетчики и SLA считаются как раньше.
Группировка - только в выдаче:
- список находок (annotate): у находки с общим местом - сколько других объектов с той же открытой
  находкой и первые из них по имени (shared_*); интерфейс сводит такие строки в одну;
- карточка находки (related): та же находка на других объектах (любой статус) и, через связь сайт - сервер
  (app/site_links.py), та же CVE на сервере, где работает сайт (находка образа или пакета), или на сайтах
  этого сервера (находка версии службы снаружи).

Общее место - только публичный адрес: одинаковый частный адрес в двух сетях (10.0.0.5:22) - разные
службы. Адреса сайтов (https://имя:порт) сюда не попадают: заголовки и сертификат у каждого имени свои.

Видимость: в панели нет прав на отдельные объекты или группы, любая учетка видит все объекты (роли
ограничивают только действия). Поэтому и пометка называет все объекты. Появятся права по группам -
условие видимости добавляется в _visible, через него идут оба запроса.

Запросы - по частичному индексу ix_findings_shared_place (fingerprint, только строки с местом IP:порт,
миграция 0069): условие места в запросе то же, что в индексе (models.SHARED_PLACE_WHERE).
"""

import ipaddress
import re

from sqlalchemy import ColumnElement, and_, func, select, text, true
from sqlalchemy.ext.asyncio import AsyncSession

from app import site_links, threshold
from app.models import SHARED_PLACE_WHERE, Asset, Finding
from app.schemas import FindingOut, RelatedFindingOut, SharedAssetOut

# сколько других объектов назвать в строке списка (остальные - числом)
SHOWN = 5
# сколько связанных находок в карточке
RELATED_MAX = 50
HOST_CVE_MAX = 20
# источники находок пакетов на сервере и версий служб снаружи: по ним сверяется CVE сайта и сервера
HOST_SOURCES = ("pkg", "image")
SITE_SOURCES = ("svc",)

_PLACE = re.compile(r"^(\[[0-9a-fA-F:.]+\]|[0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$")


def place_ip(location: str) -> str:
    """Публичный IP общего места IP:порт или '' (адрес сайта, пакет, частный адрес)."""
    if not location or not _PLACE.match(location):
        return ""
    host = location.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    return str(ip) if site_links._public(str(ip)) else ""


def shared_place(location: str) -> bool:
    return bool(place_ip(location))


def _place() -> ColumnElement[bool]:
    # то же условие, что у частичного индекса: тогда запрос идет по нему
    return text("findings." + SHARED_PLACE_WHERE)


def _visible() -> ColumnElement[bool]:
    """Какие объекты может видеть учетка: сейчас все (прав на объекты нет, см. описание модуля)."""
    return true()


async def annotate(db: AsyncSession, items: list[FindingOut], fingerprints: dict[int, str], *,
                   muted: bool = False) -> None:
    """Список находок: у строк с общим местом - другие объекты с той же открытой находкой.

    fingerprints - id находки -> отпечаток. muted=False - объекты, где находка скрыта порогом показа или
    паузой, не считаются (как и в самом списке)."""
    wanted = {fingerprints[i.id] for i in items if i.id in fingerprints and shared_place(i.location)}
    if not wanted:
        return
    stmt = (select(Finding.fingerprint, Finding.asset_id, Asset.name)
            .join(Asset, Asset.id == Finding.asset_id)
            .where(_place(), Finding.fingerprint.in_(wanted), Finding.status == "open", _visible())
            .order_by(Finding.fingerprint, func.lower(Asset.name), Asset.id))
    if not muted:
        stmt = stmt.where(threshold.visible())
    by_fp: dict[str, list[tuple[int, str]]] = {}
    for fp, asset_id, name in await db.execute(stmt):
        by_fp.setdefault(fp, []).append((asset_id, name))
    for item in items:
        fp = fingerprints.get(item.id)
        others = [(a, n) for a, n in by_fp.get(fp or "", []) if a != item.asset_id]
        if not others:
            continue
        item.shared_key = fp or ""
        item.shared_count = len(others)
        item.shared_assets = [SharedAssetOut(id=a, name=n) for a, n in others[:SHOWN]]


def _out(f: Finding, a: Asset, why: str) -> RelatedFindingOut:
    return RelatedFindingOut(id=f.id, asset_id=a.id, asset_name=a.name, asset_kind=a.kind, status=f.status,
                             severity=f.severity, title=f.title, location=f.location, why=why)


async def related(db: AsyncSession, f: Finding) -> list[RelatedFindingOut]:
    """Карточка находки: та же проблема на других объектах.

    place - та же находка того же места IP:порт на другом объекте;
    host - находка сайта с CVE: та же CVE в пакетах или образах сервера, на котором работает сайт;
    site - находка пакета или образа сервера с CVE: та же CVE в версии службы сайтов этого сервера."""
    out: list[RelatedFindingOut] = []
    if shared_place(f.location):
        rows = await db.execute(
            select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
            .where(_place(), Finding.fingerprint == f.fingerprint, Finding.asset_id != f.asset_id, _visible())
            .order_by(func.lower(Asset.name), Asset.id).limit(RELATED_MAX))
        out += [_out(row, a, "place") for row, a in rows]
    if not f.cves or f.source not in (*SITE_SOURCES, *HOST_SOURCES):
        return out
    kind = await db.scalar(select(Asset.kind).where(Asset.id == f.asset_id))
    if (kind, f.source in SITE_SOURCES) not in (("site", True), ("host", False)):
        return out
    links = await site_links.load(db)
    if kind == "site":
        other_ids, sources, why = [x.host_id for x in links.by_site.get(f.asset_id, [])], HOST_SOURCES, "host"
    else:
        other_ids, sources, why = [x.site_id for x in links.by_host.get(f.asset_id, [])], SITE_SOURCES, "site"
    if not other_ids:
        return out
    rows = await db.execute(
        select(Finding, Asset).join(Asset, Asset.id == Finding.asset_id)
        .where(and_(Finding.asset_id.in_(other_ids), Finding.source.in_(sources),
                    Finding.cves.overlap(list(f.cves)), _visible()))
        # сначала открытые, затем по объекту
        .order_by((Finding.status != "open"), func.lower(Asset.name), Finding.id).limit(HOST_CVE_MAX))
    out += [_out(row, a, why) for row, a in rows]
    return out

