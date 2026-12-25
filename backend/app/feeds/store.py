"""Запись данных источников в базу пачками.

Источники крутятся параллельно (runner.feed_loop), а пятеро из них пишут в одну таблицу vulns:
CVE List, NVD, KEV, EPSS и эксплойты. Каждый - одной транзакцией на тысячи строк, KEV и эксплойты
еще и проходом по всей таблице. Две такие транзакции брали блокировки строк в разном порядке и
ловили deadlock (exploits против cvelist/nvd). Поэтому любая запись в vulns сначала берет общий
транзакционный advisory lock (lock_vulns): источники пишут в vulns по очереди. Пачки к тому же
отсортированы по id - одинаковый порядок блокировок строк.

Строку vulns переписываем, только если в ней что-то меняется. ON CONFLICT DO UPDATE и UPDATE без
условия пишут новую версию строки (и записи во всех индексах) даже при тех же значениях, а CVE List
каждые полчаса присылает накопительную дельту за сутки, NVD - перекрытие окна, KEV - весь каталог.
EPSS обновляется только при заметном изменении (см. EPSS_STEP).
"""

import asyncio
import json
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    ColumnElement,
    Float,
    String,
    and_,
    bindparam,
    case,
    delete,
    exists,
    func,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.feeds.parse import severity_from
from app.match import msrc as msrc_match
from app.models import AppSetting, EolProduct, MsrcFix, OsvAdvisory, OsvAffected, UbuntuVex, Vuln

BATCH = 1000

# pg_advisory lock записи в vulns (рядом: 7_301_001 планировщик, 7_301_002 группы активов)
VULNS_LOCK = 7_301_003
VULNS_WAIT = 300.0  # сек: дольше ждать нельзя, у KEV весь прогон ограничен 10 минутами


class VulnsBusy(Exception):
    """vulns долго занята другим источником (например, первая загрузка CVE List). Ожидаемая
    ситуация: источник повторит прогон позже, без стектрейса и записи в журнал ошибок."""


async def lock_vulns(db: AsyncSession, wait: float | None = None) -> None:
    """Взять общий lock записи в vulns до конца транзакции. Ждем не дольше wait секунд."""
    deadline = time.monotonic() + (VULNS_WAIT if wait is None else wait)
    while not await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": VULNS_LOCK}):
        if time.monotonic() >= deadline:
            raise VulnsBusy("the vulnerability table is busy with another source, will retry")
        await asyncio.sleep(1)


def _chunks(items: list, size: int = BATCH) -> Iterable[list]:
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _changed(set_: dict, ex=None) -> ColumnElement[bool]:
    """Условие ON CONFLICT DO UPDATE ... WHERE: новое значение хотя бы одного поля отличается.
    updated_at не в счет, sources - объединение множеств: меняется, только если в нем нет нового
    источника (порядок элементов после DISTINCT не определен, сравнивать массивы целиком нельзя)."""
    conds = [getattr(Vuln, k).is_distinct_from(v) for k, v in set_.items() if k not in ("updated_at", "sources")]
    if ex is not None and "sources" in set_:
        conds.append(~Vuln.sources.contains(ex.sources))
    return or_(*conds)


def _with_severity(row: dict) -> dict:
    row = dict(row)
    if "cvss_score" in row:
        row["severity"] = severity_from(row["cvss_score"])
    return row


async def upsert_cna(db: AsyncSession, rows: list[dict]) -> int:
    """Записи CVE List. Оценку CNA/ADP не пишем поверх оценки NVD."""
    await lock_vulns(db)
    n = 0
    bump = False
    for chunk in _chunks(sorted((_with_severity(r) for r in rows), key=lambda r: r["id"])):
        for r in chunk:
            r["sources"] = ["cvelist"]
        stmt = insert(Vuln).values(chunk)
        ex = stmt.excluded
        keep_nvd = Vuln.cvss_source == "nvd"
        set_ = {
            "state": ex.state, "published": ex.published, "modified": ex.modified, "title": ex.title,
            "description": ex.description, "affected": ex.affected, "references": ex.references,
            "cwes": func.coalesce(func.nullif(ex.cwes, text("'{}'::varchar[]")), Vuln.cwes),
            "assigner": ex.assigner,
            "cvss_score": case((keep_nvd, Vuln.cvss_score), else_=ex.cvss_score),
            "cvss_version": case((keep_nvd, Vuln.cvss_version), else_=ex.cvss_version),
            "cvss_vector": case((keep_nvd, Vuln.cvss_vector), else_=ex.cvss_vector),
            "cvss_source": case((keep_nvd, Vuln.cvss_source), else_=ex.cvss_source),
            "severity": case((keep_nvd, Vuln.severity), else_=ex.severity),
            "sources": func.array(text("SELECT DISTINCT unnest(vulns.sources || excluded.sources)")),
            "updated_at": func.now(),
        }
        res = await db.execute(stmt.on_conflict_do_update(index_elements=[Vuln.id], set_=set_, where=_changed(set_, ex))
                               .returning(Vuln.published))
        bump = bump or _recent(res.scalars().all())
        n += len(chunk)
    if bump:
        await bump_generation(db, CVE_GENERATION)
    return n


async def upsert_nvd(db: AsyncSession, rows: list[dict]) -> int:
    """Записи NVD. Своя оценка NVD важнее оценки CNA; описание - если своего нет."""
    await lock_vulns(db)
    n = 0
    bump = False
    for chunk in _chunks(sorted(rows, key=lambda r: r["id"])):
        values = []
        for r in chunk:
            v = _with_severity(r)
            v["cvss_source"] = "nvd" if v["cvss_score"] is not None else ""
            v["sources"] = ["nvd"]
            values.append(v)
        stmt = insert(Vuln).values(values)
        ex = stmt.excluded
        has = ex.cvss_score.is_not(None)
        set_ = {
            "nvd_status": ex.nvd_status,
            "published": func.coalesce(Vuln.published, ex.published),
            "modified": func.greatest(Vuln.modified, ex.modified),
            "description": case((Vuln.description == "", ex.description), else_=Vuln.description),
            "references": case((func.cardinality(Vuln.references) == 0, ex.references), else_=Vuln.references),
            "cwes": case((func.cardinality(Vuln.cwes) == 0, ex.cwes), else_=Vuln.cwes),
            "cvss_score": case((has, ex.cvss_score), else_=Vuln.cvss_score),
            "cvss_version": case((has, ex.cvss_version), else_=Vuln.cvss_version),
            "cvss_vector": case((has, ex.cvss_vector), else_=Vuln.cvss_vector),
            "cvss_source": case((has, ex.cvss_source), else_=Vuln.cvss_source),
            "severity": case((has, ex.severity), else_=Vuln.severity),
            "sources": func.array(text("SELECT DISTINCT unnest(vulns.sources || excluded.sources)")),
            "updated_at": func.now(),
        }
        res = await db.execute(stmt.on_conflict_do_update(index_elements=[Vuln.id], set_=set_, where=_changed(set_, ex))
                               .returning(Vuln.published))
        bump = bump or _recent(res.scalars().all())
        n += len(chunk)
    if bump:
        await bump_generation(db, CVE_GENERATION)
    return n


async def set_kev(db: AsyncSession, rows: list[dict]) -> int:
    """Каталог KEV целиком: отмеченные CVE ставим, исключенные из каталога снимаем.

    kev_seen_at - когда панель увидела CVE в каталоге: ставится при переходе kev False -> True (радар KEV,
    app/notify/watch.py, идет по нему, а не по дате каталога). Первая загрузка каталога (в базе еще нет ни одной
    отметки KEV) отметку не ставит: весь каталог - не новость, радар не рассылает его целиком."""
    await lock_vulns(db)
    first = not await db.scalar(select(exists().where(Vuln.kev.is_(True))))
    rows = sorted(rows, key=lambda r: r["id"])
    ids = [r["id"] for r in rows]
    removed = (await db.execute(
        update(Vuln).where(Vuln.kev.is_(True), Vuln.id.not_in(ids) if ids else text("true"))
        .values(kev=False, kev_added=None, kev_due=None, kev_ransomware=False, kev_name="", kev_seen_at=None)
    )).rowcount or 0
    known = 0
    for chunk in _chunks(ids, 5000):
        known += await db.scalar(select(func.count()).select_from(Vuln)
                                 .where(Vuln.id.in_(chunk), Vuln.kev.is_(True))) or 0
    seen = None if first else func.now()
    for chunk in _chunks(rows):
        values = [{**r, "kev": True, "sources": ["kev"], "kev_seen_at": seen} for r in chunk]
        stmt = insert(Vuln).values(values)
        ex = stmt.excluded
        set_ = {"kev": True, "kev_added": ex.kev_added, "kev_due": ex.kev_due,
                "kev_ransomware": ex.kev_ransomware, "kev_name": ex.kev_name,
                # уже в KEV - отметка прежняя; вошла в каталог сейчас - сейчас
                "kev_seen_at": case((Vuln.kev.is_(True), Vuln.kev_seen_at), else_=ex.kev_seen_at),
                "updated_at": func.now()}
        await db.execute(stmt.on_conflict_do_update(index_elements=[Vuln.id], set_=set_, where=_changed(set_)))
    if removed or known != len(ids):
        # CVE вошла в каталог или вышла из него: у находок с ней меняется приоритет (P1)
        await bump_generation(db, VULNS_GENERATION)
    return len(rows)


# EPSS пересчитывается каждый день почти у всех CVE, но обычно на крошечную величину. Переписывать
# из-за этого ~300 тысяч строк в сутки незачем: значение обновляем, когда оно ушло от сохраненного
# на шаг точности показа (карточка CVE - проценты с одним знаком, процентиль - целым процентом).
# Сравниваем с сохраненным, а не со вчерашним значением, так что ошибка не копится: в базе EPSS
# всегда ближе EPSS_STEP к свежему. Пересечение порогов, от которых зависит поведение, - всегда.
EPSS_STEP = 0.001
EPSS_PERCENTILE_STEP = 0.01
# 0.1 - P2 и плашка EPSS в интерфейсе, 0.3 - P1 при CVSS 9+ (match.merge.priority) и «Горячее»
# (alerts.hot.EPSS_MIN). Новый порог EPSS в коде - добавь сюда (это проверяет test_feeds).
EPSS_MARKS = (0.1, 0.3)

# Возвращает, сколько CVE пересекли порог EPSS_MARKS (old/new в RETURNING - PostgreSQL 18+):
# от порогов зависит приоритет находок, и matcher пересопоставляет объекты (VULNS_GENERATION).
_EPSS = text(
    "WITH u AS (UPDATE vulns AS v SET epss = d.e, epss_percentile = d.p "
    "FROM unnest(:ids, :es, :ps) AS d(id, e, p) WHERE v.id = d.id AND ("
    "v.epss IS NULL OR v.epss_percentile IS NULL "
    "OR abs(v.epss - d.e) >= :step OR abs(v.epss_percentile - d.p) >= :pstep "
    "OR EXISTS (SELECT FROM unnest(CAST(:marks AS float8[])) AS m WHERE (v.epss >= m) <> (d.e >= m))) "
    "RETURNING EXISTS (SELECT FROM unnest(CAST(:marks AS float8[])) AS m "
    "WHERE (coalesce(old.epss, 0) >= m) IS DISTINCT FROM (new.epss >= m)) AS crossed) "
    "SELECT count(*) FILTER (WHERE crossed) FROM u"
).bindparams(bindparam("ids", type_=ARRAY(String)), bindparam("es", type_=ARRAY(Float)),
             bindparam("ps", type_=ARRAY(Float)), bindparam("marks", type_=ARRAY(Float)),
             bindparam("step", type_=Float), bindparam("pstep", type_=Float))


async def set_epss(db: AsyncSession, items: Iterable[tuple[str, float, float]], size: int = 20000) -> int:
    """Оценки EPSS для уже известных CVE (строк не создает). Возвращает число строк файла,
    переписаны из них только заметно изменившиеся (EPSS_STEP, EPSS_MARKS)."""
    await lock_vulns(db)
    n, batch = 0, []
    crossed = 0

    async def flush() -> None:
        nonlocal crossed
        crossed += await db.scalar(_EPSS, {"ids": [b[0] for b in batch], "es": [b[1] for b in batch],
                                           "ps": [b[2] for b in batch], "marks": list(EPSS_MARKS),
                                           "step": EPSS_STEP, "pstep": EPSS_PERCENTILE_STEP}) or 0

    for item in sorted(items):
        batch.append(item)
        if len(batch) >= size:
            await flush()
            n += len(batch)
            batch = []
    if batch:
        await flush()
        n += len(batch)
    if crossed:
        await bump_generation(db, VULNS_GENERATION)
    return n


_EXPLOITS = text(
    "UPDATE vulns AS v SET exploits = d.x::jsonb, updated_at = now() "
    "FROM unnest(:ids, :xs) AS d(id, x) WHERE v.id = d.id AND v.exploits <> d.x::jsonb"
).bindparams(bindparam("ids", type_=ARRAY(String)), bindparam("xs", type_=ARRAY(String)))


async def set_exploits(db: AsyncSession, mapping: dict[str, list[dict]]) -> int:
    """Полная замена: CVE без эксплойтов в свежих данных очищаются."""
    await lock_vulns(db)
    ids = sorted(mapping)
    await db.execute(
        update(Vuln).where(Vuln.exploits != text("'[]'::jsonb"), Vuln.id.not_in(ids) if ids else text("true"))
        .values(exploits=[])
    )
    for chunk in _chunks(ids, 5000):
        await db.execute(_EXPLOITS, {"ids": chunk, "xs": [json.dumps(mapping[c]) for c in chunk]})
    return len(ids)


_OSV_EXTRA = ("affected_rows", "doc_ecosystems")


async def upsert_osv(db: AsyncSession, rows: list[dict], *, drop: Iterable[str] = (),
                     only: set[str] | None = None, bump: bool = True) -> int:
    """Бюллетени OSV и их диапазоны.

    drop - бюллетени, которые больше не касаются нужных выпусков ОС: удаляются вместе с диапазонами.
    only - догрузка новых выпусков ОС (feeds/osv_scope.py): заменяются только диапазоны этих
    экосистем, существующие бюллетени не переписываются (их ведет инкрементальное обновление).
    bump - поднять OSV_GENERATION; полная загрузка архива (sources._osv_all) поднимает ее один раз в конце, а не на
    каждую пачку: иначе matcher пересопоставлял все серверы десятки раз за загрузку."""
    n = 0
    for chunk in _chunks(rows):
        # одинаковый id в одной пачке PostgreSQL в ON CONFLICT не примет
        uniq_rows = {r["id"]: r for r in chunk}
        uniq = [{k: v for k, v in r.items() if k not in _OSV_EXTRA} for r in uniq_rows.values()]
        stmt = insert(OsvAdvisory).values(uniq)
        if only is None:
            ex = stmt.excluded
            await db.execute(stmt.on_conflict_do_update(
                index_elements=[OsvAdvisory.id],
                set_={k: getattr(ex, k) for k in ("ecosystem", "aliases", "packages", "affected", "summary",
                                                   "published", "modified", "withdrawn")},
            ))
            # диапазоны версий для сопоставления: заменяются целиком
            await db.execute(delete(OsvAffected).where(OsvAffected.advisory_id.in_(list(uniq_rows))))
        else:
            await db.execute(stmt.on_conflict_do_nothing(index_elements=[OsvAdvisory.id]))
            await db.execute(delete(OsvAffected).where(OsvAffected.advisory_id.in_(list(uniq_rows)),
                                                       OsvAffected.ecosystem.in_(sorted(only))))
        affected = [{"advisory_id": adv_id, **a} for adv_id, r in uniq_rows.items()
                    for a in r.get("affected_rows") or [] if only is None or a["ecosystem"] in only]
        for part in _chunks(affected, 2000):
            await db.execute(insert(OsvAffected), part)
        n += len(uniq)
    for part in _chunks(sorted(set(drop))):
        await db.execute(delete(OsvAffected).where(OsvAffected.advisory_id.in_(part)))
        n += (await db.execute(delete(OsvAdvisory).where(OsvAdvisory.id.in_(part)))).rowcount or 0
    if n and bump:
        await bump_generation(db, OSV_GENERATION)
    return n


async def delete_osv_ecosystem(db: AsyncSession, ecosystem: str, limit: int = 5000) -> int:
    """Одна пачка диапазонов ненужного выпуска ОС. Без commit: пачки - короткие транзакции."""
    res = await db.execute(text(
        "DELETE FROM osv_affected WHERE id IN "
        "(SELECT id FROM osv_affected WHERE ecosystem = :e LIMIT :n)"), {"e": ecosystem, "n": limit})
    return res.rowcount or 0


async def drop_bare_osv_advisories(db: AsyncSession, ids: list[str]) -> int:
    """Удалить бюллетени из списка, у которых не осталось ни одного диапазона. Без commit."""
    if not ids:
        return 0
    res = await db.execute(
        delete(OsvAdvisory).where(OsvAdvisory.id.in_(ids),
                                  ~exists().where(OsvAffected.advisory_id == OsvAdvisory.id))
    )
    return res.rowcount or 0


OSV_GENERATION = "osv_generation"
# Изменилось то в vulns, от чего зависит приоритет находок без нового сопоставления пакетов: CVE вошла
# в KEV или вышла из него, EPSS пересек порог EPSS_MARKS. matcher пересопоставляет объекты без
# Grype и Trivy (app/match/service.py).
VULNS_GENERATION = "vulns_generation"
# Изменились заявления Canonical OpenVEX (ubuntu_vex): matcher пересчитывает решения Ubuntu
UBUNTU_GENERATION = "ubuntu_generation"
# Изменилась запись свежей CVE (CVE List или NVD: новая CVE, диапазоны версий CNA, оценка): matcher
# пересопоставляет службы последних внешних сканов (app/match/services.py), записи CNA он берет
# только за RECENT_CVE_DAYS. Старые CVE метку не меняют: CVE List присылает дельту каждые полчаса.
CVE_GENERATION = "cve_generation"
RECENT_CVE_DAYS = 120
# Изменились исправления Microsoft (msrc_fixes): matcher пересопоставляет серверы Windows (app/match/msrc.py)
MSRC_GENERATION = "msrc_generation"
# формат записей CVE List в vulns (feeds/sources.py CVELIST_FORMAT): сменился - базовый архив загружается заново
CVELIST_FORMAT_KEY = "cvelist_format"


def _recent(published: Iterable[datetime | None]) -> bool:
    """Среди записанных строк есть CVE моложе RECENT_CVE_DAYS (без даты публикации - тоже)."""
    since = datetime.now(UTC) - timedelta(days=RECENT_CVE_DAYS)
    return any(p is None or p >= since for p in published)


async def bump_generation(db: AsyncSession, key: str) -> None:
    """Метка «база изменилась»: matcher по ней пересопоставляет серверы."""
    stmt = insert(AppSetting).values(key=key, value=datetime.now(UTC).isoformat())
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


async def upsert_eol(db: AsyncSession, rows: list[dict]) -> int:
    for chunk in _chunks(rows, 200):
        stmt = insert(EolProduct).values(chunk)
        ex = stmt.excluded
        await db.execute(stmt.on_conflict_do_update(
            index_elements=[EolProduct.name],
            set_={"label": ex.label, "category": ex.category, "releases": ex.releases, "updated_at": func.now()},
        ))
    return len(rows)


# ---------------------------------------------------------------- Canonical OpenVEX
_VEX_KEY = ("release", "package", "cve", "status")
_VEX_VALUES = ("version", "justification", "note")


async def upsert_ubuntu_vex(db: AsyncSession, rows: list[dict]) -> int:
    """Заявления VEX: новые вставляются, измененные переписываются, неизменные не трогаются
    (архив Canonical приходит целиком, а меняется в нем за день немного). Сколько строк изменено."""
    n = 0
    for chunk in _chunks(rows):
        uniq = list({tuple(r[k] for k in _VEX_KEY): r for r in chunk}.values())
        stmt = insert(UbuntuVex).values(uniq)
        ex = stmt.excluded
        res = await db.execute(stmt.on_conflict_do_update(
            index_elements=list(_VEX_KEY),
            set_={k: getattr(ex, k) for k in _VEX_VALUES},
            where=or_(*[getattr(UbuntuVex, k).is_distinct_from(getattr(ex, k)) for k in _VEX_VALUES]),
        ))
        n += res.rowcount or 0
    return n


async def prune_ubuntu_vex(db: AsyncSession, release: str, keep: set[tuple[str, str, str]]) -> int:
    """Удалить заявления выпуска, которых нет в свежем архиве (keep - (пакет, CVE, статус))."""
    gone = [i for i, pkg, cve, st in (await db.execute(
        select(UbuntuVex.id, UbuntuVex.package, UbuntuVex.cve, UbuntuVex.status)
        .where(UbuntuVex.release == release))).all() if (pkg, cve, st) not in keep]
    for part in _chunks(gone, 5000):
        await db.execute(delete(UbuntuVex).where(UbuntuVex.id.in_(part)))
    return len(gone)


async def drop_ubuntu_vex_releases(db: AsyncSession, keep: Iterable[str]) -> int:
    """Выпуски, которых больше нет ни на одном сервере."""
    res = await db.execute(delete(UbuntuVex).where(UbuntuVex.release.not_in(sorted(keep) or [""])))
    return res.rowcount or 0


async def ubuntu_vex_counts(db: AsyncSession) -> dict[str, int]:
    return {r: n for r, n in (await db.execute(
        select(UbuntuVex.release, func.count()).group_by(UbuntuVex.release))).all()}


# ---------------------------------------------------------------- MSRC
_MSRC_KEY = ("cve", "product", "kb")
_MSRC_VALUES = ("fixed_build", "hotpatch", "kind", "cvss", "severity", "impact", "title", "doc", "month")


async def upsert_msrc(db: AsyncSession, doc: str, rows: list[dict]) -> int:
    """Исправления одного месячного документа MSRC: новые вставляются, измененные переписываются, строки этого
    документа, которых в нем больше нет, удаляются. Сколько строк изменено (0 - метку поколения не трогать).

    Строка из нескольких документов принадлежит самому новому (month): перекачка старого месяца ее не
    переписывает и не перетягивает doc на себя."""
    n = 0
    keep: set[tuple[str, str, str]] = set()
    for chunk in _chunks(rows):
        uniq = list({tuple(r[k] for k in _MSRC_KEY): r for r in chunk}.values())
        keep.update(tuple(r[k] for k in _MSRC_KEY) for r in uniq)
        stmt = insert(MsrcFix).values(uniq)
        ex = stmt.excluded
        res = await db.execute(stmt.on_conflict_do_update(
            index_elements=list(_MSRC_KEY),
            set_={k: getattr(ex, k) for k in _MSRC_VALUES},
            where=and_(ex.month >= MsrcFix.month,
                       or_(*[getattr(MsrcFix, k).is_distinct_from(getattr(ex, k)) for k in _MSRC_VALUES])),
        ))
        n += res.rowcount or 0
    gone = [i for i, cve, product, kb in (await db.execute(
        select(MsrcFix.id, MsrcFix.cve, MsrcFix.product, MsrcFix.kb).where(MsrcFix.doc == doc))).all()
        if (cve, product, kb) not in keep]
    for part in _chunks(gone, 5000):
        await db.execute(delete(MsrcFix).where(MsrcFix.id.in_(part)))
    return n + len(gone)


async def count_msrc_doc(db: AsyncSession, doc: str, products: Iterable[str] | None = None) -> int:
    q = select(func.count()).select_from(MsrcFix).where(MsrcFix.doc == doc)
    if products is not None:
        q = q.where(MsrcFix.product.in_(sorted(products) or [""]))
    return int(await db.scalar(q) or 0)


def _frozen():
    """Строки замороженных окон снятых с поддержки продуктов (app/match/msrc.py frozen_ranges)."""
    return or_(*[and_(MsrcFix.product == product, MsrcFix.month.between(first, last))
                 for product, (first, last) in sorted(msrc_match.frozen_ranges().items())])


async def prune_msrc(db: AsyncSession, docs: Iterable[str]) -> int:
    """Документы вне окна загрузки (msrc MONTHS): их строки удаляются, кроме строк замороженных окон снятых с
    поддержки продуктов - иначе каждый месяц часть CVE необновленного сервера пропадала бы и закрывалась."""
    res = await db.execute(delete(MsrcFix).where(MsrcFix.doc.not_in(sorted(docs) or [""]), ~_frozen()))
    return res.rowcount or 0
