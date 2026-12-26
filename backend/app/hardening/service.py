"""Расчет и хранение результатов проверок защищенности.

Результат считается при приеме отчета коллектора или снимка кластера. Если
логика проверок обновилась (catalog.VERSION), результат пересчитывается из
сохраненного снимка при первом чтении.
"""

import gzip
import json
import re
from datetime import date, timedelta

from sqlalchemy import delete, func, inspect, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.collector import checks as host_checks
from app.hardening import cluster, host
from app.hardening.catalog import VERSION
from app.hardening.score import summarize
from app.models import Asset, EolProduct, HardeningResult, HardeningWaiver, HostPackage, HostSnapshot, ImageSbom
from app.sessions import utcnow

KEEP = 50
# старше последних KEEP остается по одному результату в день (последний за день) за DAILY_DAYS:
# этого хватает для изменения оценки за месяц и квартал в отчетах (сбор идет ~2 раза в сутки)
DAILY_DAYS = 120


def _eol_date(product: EolProduct | None, version: str) -> date | None:
    rel = host_checks._eol_release(product, version)
    eol_from = (rel or {}).get("eolFrom")
    try:
        return date.fromisoformat(eol_from) if eol_from else None
    except ValueError:
        return None


def _components(sbom: object) -> list:
    """Компоненты SBOM: SBOM образа - недоверенный ввод, не список (число, строка) - нет компонентов."""
    comps = sbom.get("components") if isinstance(sbom, dict) else None
    return comps if isinstance(comps, list) else []


# Имя и версия ОС из SBOM образа (недоверенный ввод) уходят в оценку защищенности (JSONB) и в текст находки:
# нулевой символ или одиночный суррогат срывали запись всего отчета сервера (22P05/22021), управляющие
# символы портили подпись. Остается печатный текст.
_OS_BAD = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def _os_text(value: object) -> str:
    return _OS_BAD.sub("", str(value or "")[:256])[:32]


def sbom_os(sbom: dict | None) -> tuple[str, str]:
    """ОС образа из SBOM CycloneDX (компонент operating-system от Syft)."""
    for c in _components(sbom):
        if isinstance(c, dict) and c.get("type") == "operating-system":
            return _os_text(c.get("name")).lower(), _os_text(c.get("version"))
    return "", ""


def os_only(sbom: dict | None) -> dict | None:
    """SBOM образа, урезанный до компонента ОС: images_os больше ничего не нужно, а разобранные SBOM
    сотни образов (сервер Kubernetes) целиком держали бы в памяти сотни мегабайт."""
    for c in _components(sbom):
        if isinstance(c, dict) and c.get("type") == "operating-system":
            return {"components": [{"type": "operating-system", "name": _os_text(c.get("name")),
                                    "version": _os_text(c.get("version"))}]}
    return None if sbom is None else {}


async def images_os(db: AsyncSession, sboms: dict[str, dict | None]) -> list[tuple[str, str, date | None]]:
    """[(образ, «debian 10», конец поддержки)] для образов с известной ОС."""
    out = []
    cache: dict[str, EolProduct | None] = {}
    for image, sbom in sorted(sboms.items()):
        name, version = sbom_os(sbom)
        if not name:
            continue
        if name not in cache:
            cache[name] = await host_checks.load_eol(db, name)
        out.append((image, f"{name} {version}".strip(), _eol_date(cache[name], version)))
    return out


async def _stored_image_sboms(db: AsyncSession, asset_id: int) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}
    for row in (await db.scalars(select(ImageSbom).where(ImageSbom.asset_id == asset_id))).all():
        try:
            out[row.image] = os_only(json.loads(gzip.decompress(row.sbom))) if row.sbom else None
        except (OSError, ValueError, RecursionError):
            out[row.image] = None
    return out


async def compute_host(db: AsyncSession, asset: Asset, snap: HostSnapshot, report=None,
                       image_list: list[tuple[str, str, date | None]] | None = None,
                       packages: set[str] | None = None) -> HardeningResult:
    """Без commit. report - разобранный отчет; иначе берется из снимка."""
    from app.collector.report import ReportIn

    if report is None:
        report = ReportIn.model_validate(snap.report)
    if packages is None:
        packages = set((await db.scalars(select(HostPackage.name).where(
            HostPackage.asset_id == asset.id, HostPackage.origin == "os"))).all())
    if image_list is None:
        image_list = await images_os(db, await _stored_image_sboms(db, asset.id))
    eol = await host_checks.load_eol(db, report.host.os.id, report)
    now = utcnow()
    ctx = host.HostContext(report=report, today=now.date(), os_eol=_eol_date(eol, host_checks.eol_version(report)),
                           packages=packages, images_os=image_list)
    res = HardeningResult(asset_id=asset.id, snapshot_id=snap.id, kind="host", version=VERSION, computed_at=now,
                          collected_at=snap.collected_at, checks=host.evaluate(ctx))
    db.add(res)
    await db.flush()
    await _prune(db, asset.id)
    return res


async def compute_cluster(db: AsyncSession, asset: Asset, snap: HostSnapshot) -> HardeningResult:
    eol = await db.get(EolProduct, "kubernetes")
    now = utcnow()
    res = HardeningResult(asset_id=asset.id, snapshot_id=snap.id, kind="cluster", version=VERSION, computed_at=now,
                          collected_at=snap.collected_at,
                          checks=cluster.evaluate(snap.report, eol.releases if eol else None, now.date()))
    db.add(res)
    await db.flush()
    await _prune(db, asset.id)
    return res


async def _prune(db: AsyncSession, asset_id: int) -> None:
    own = HardeningResult.asset_id == asset_id
    recent = select(HardeningResult.id).where(own).order_by(HardeningResult.id.desc()).limit(KEEP)
    when = func.coalesce(HardeningResult.collected_at, HardeningResult.computed_at)
    day = func.date_trunc("day", when)
    daily = (select(HardeningResult.id).ext(distinct_on(day))
             .where(own, when >= utcnow() - timedelta(days=DAILY_DAYS))
             .order_by(day, when.desc(), HardeningResult.id.desc()))
    await db.execute(delete(HardeningResult).where(own, HardeningResult.id.not_in(recent),
                                                   HardeningResult.id.not_in(daily)))


async def latest(db: AsyncSession, asset: Asset) -> HardeningResult | None:
    """Результат для последнего снимка; пересчет, если его нет или логика новее. Может делать flush."""
    q = select(HostSnapshot.id).where(HostSnapshot.asset_id == asset.id)
    # снимок самой панели (self, app/selfcheck) - SBOM компонентов, а не сервер: оценки у него нет
    q = (q.where(HostSnapshot.mode == "k8s") if asset.kind == "cluster"
         else q.where(HostSnapshot.mode.notin_(("k8s", "self"))))
    snap_id = await db.scalar(q.order_by(HostSnapshot.id.desc()).limit(1))
    if snap_id is None:
        return None
    res = await db.scalar(select(HardeningResult).where(HardeningResult.snapshot_id == snap_id)
                          .order_by(HardeningResult.id.desc()).limit(1))
    if res is not None and res.version == VERSION:
        return res
    # обычно результат уже есть: сам снимок с большим report (без SBOM) читается только для пересчета.
    # Сводки по всем объектам (обзор, отчеты) зовут это на каждый сервер
    snap = await db.get(HostSnapshot, snap_id, options=[defer(HostSnapshot.sbom)])
    if "report" in inspect(snap).unloaded:
        # снимок уже в сессии без report (reports.latest_snapshots читает только короткие факты)
        await db.refresh(snap, ["report"])
    if asset.kind == "cluster":
        return await compute_cluster(db, asset, snap)
    return await compute_host(db, asset, snap)


async def latest_many(db: AsyncSession, assets: list[Asset]) -> dict[int, HardeningResult]:
    """latest() для многих объектов: три запроса на всех вместо двух на каждого (сводки по всем объектам).
    Объект, у которого результата для последнего снимка нет или логика новее, пересчитывается через latest()."""
    want = [a for a in assets if a.kind in ("host", "cluster")]
    if not want:
        return {}
    snaps: dict[int, int] = {}
    for kind, mode in (("host", HostSnapshot.mode.notin_(("k8s", "self"))), ("cluster", HostSnapshot.mode == "k8s")):
        ids = [a.id for a in want if a.kind == kind]
        if ids:
            rows = await db.execute(select(HostSnapshot.asset_id, HostSnapshot.id)
                                    .ext(distinct_on(HostSnapshot.asset_id)).where(HostSnapshot.asset_id.in_(ids), mode)
                                    .order_by(HostSnapshot.asset_id, HostSnapshot.id.desc()))
            snaps.update(dict(rows.all()))
    if not snaps:
        return {}
    found = {r.snapshot_id: r for r in (await db.scalars(
        select(HardeningResult).ext(distinct_on(HardeningResult.snapshot_id))
        .where(HardeningResult.snapshot_id.in_(list(snaps.values())))
        .order_by(HardeningResult.snapshot_id, HardeningResult.id.desc()))).all()}
    out: dict[int, HardeningResult] = {}
    for a in want:
        if a.id not in snaps:
            continue
        res = found.get(snaps[a.id])
        if res is None or res.version != VERSION:
            res = await latest(db, a)
        if res is not None:
            out[a.id] = res
    return out


async def waivers_many(db: AsyncSession, asset_ids: list[int]) -> dict[int, dict[str, HardeningWaiver]]:
    out: dict[int, dict[str, HardeningWaiver]] = {}
    if asset_ids:
        for w in (await db.scalars(select(HardeningWaiver).where(HardeningWaiver.asset_id.in_(asset_ids)))).all():
            out.setdefault(w.asset_id, {})[w.check_id] = w
    return out


async def waivers(db: AsyncSession, asset_id: int) -> dict[str, HardeningWaiver]:
    rows = (await db.scalars(select(HardeningWaiver).where(HardeningWaiver.asset_id == asset_id))).all()
    return {w.check_id: w for w in rows}


async def summary_for(db: AsyncSession, asset: Asset) -> dict | None:
    res = await latest(db, asset)
    if res is None:
        return None
    s = summarize(res.checks, await waivers(db, asset.id))
    return {"score": s["score"], "grade": s["grade"], "failed": s["counts"]["fail"],
            "computed_at": res.computed_at, "collected_at": res.collected_at}


async def history(db: AsyncSession, asset_id: int, waived: dict) -> list[dict]:
    rows = (await db.scalars(select(HardeningResult).where(HardeningResult.asset_id == asset_id)
                             .order_by(HardeningResult.id.desc()).limit(KEEP))).all()
    seen: set[int | None] = set()
    out: list[dict] = []
    for r in rows:
        # пересчеты одного снимка (новая логика) в истории не дублируем
        if r.snapshot_id is not None and r.snapshot_id in seen:
            continue
        seen.add(r.snapshot_id)
        s = summarize(r.checks, waived)
        out.append({"at": r.collected_at or r.computed_at, "score": s["score"]})
    return list(reversed(out))
