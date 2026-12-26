"""Запись SBOM компонентов панели в снимок объекта панели (см. app/selfcheck/__init__.py)."""

import asyncio
import gzip
import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from datetime import date

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app import findings, threshold
from app.collector import checks
from app.config import get_settings
from app.hardening import service as hardening_service
from app.models import AppSetting, Asset, HostSnapshot, ImageSbom, Job
from app.selfcheck import IMAGE_PREFIX, LOCK, MODE, NAME, SPECS, SYSTEM, TARGET, Spec, image_name, sources
from app.selfcheck.sources import MAX_SBOM, Got
from app.sessions import utcnow

log = logging.getLogger("kaskan.selfcheck")


def validate(raw: bytes) -> tuple[dict, int, str]:
    """(документ, число компонентов, время генерации). ValueError - это не CycloneDX."""
    if len(raw) > MAX_SBOM:
        raise ValueError("too_large")
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise ValueError("bad_sbom") from None
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("bad_sbom")
    comps = doc.get("components") or []
    if not isinstance(comps, list):
        raise ValueError("bad_sbom")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    return doc, len(comps), str(meta.get("timestamp") or "")[:40]


async def ensure_asset(db: AsyncSession) -> Asset | None:
    """Объект панели (без commit). None - цель занята обычным объектом (тогда объекта панели нет)."""
    asset = await db.scalar(select(Asset).where(Asset.system == SYSTEM))
    if asset is not None:
        return asset
    if await db.scalar(select(Asset.id).where(Asset.kind == "host", Asset.target == TARGET)) is not None:
        log.warning("selfcheck: host %s already exists as a regular asset, panel object not created", TARGET)
        return None
    asset = Asset(name=NAME, kind="host", target=TARGET, criticality="high", tags=[], owner="", notes="",
                  verify_token=secrets.token_urlsafe(24), created_by="system", system=SYSTEM)
    db.add(asset)
    await db.flush()
    await threshold.recompute(db, [asset.id])
    log.info("selfcheck: panel asset %s created", asset.id)
    return asset


async def latest(db: AsyncSession, asset_id: int) -> HostSnapshot | None:
    return await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == asset_id, HostSnapshot.mode == MODE)
                           .order_by(HostSnapshot.id.desc()).limit(1))


@dataclass
class _Item:
    spec: Spec
    image_id: str
    sbom_gz: bytes
    packages: int
    doc: dict | None  # разобранный SBOM, если он новый (для проверки ОС образа)


async def apply(db: AsyncSession, got: dict[str, Got]) -> dict:
    """Записывает SBOM компонентов (без commit). got - только опрошенные источники: остальные
    компоненты остаются как были. Возвращает {"asset_id", "snapshot_id", "changed"}."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK})
    asset = await ensure_asset(db)
    if asset is None:
        return {"asset_id": None, "snapshot_id": None, "changed": False}
    now = utcnow()
    snap = await latest(db, asset.id)
    old_rows = {} if snap is None else {
        r.image.removeprefix(IMAGE_PREFIX): r
        for r in (await db.scalars(select(ImageSbom).where(ImageSbom.snapshot_id == snap.id))).all()}
    old_info = {c.get("name"): c for c in ((snap.report or {}).get("selfcheck") or {}).get("components") or []
                if isinstance(c, dict)} if snap is not None else {}

    items: list[_Item] = []
    comps: list[dict] = []
    for spec in SPECS:
        prev, info = old_rows.get(spec.name), dict(old_info.get(spec.name) or {})
        g = got.get(spec.name)
        doc, error = None, ""
        if g is not None and g.sbom is not None:
            # разбор, хэш и сжатие до 32 МБ - в потоке: SBOM сканера приходит запросом, цикл событий не стоит
            raw = g.sbom
            try:
                doc, count, generated = await asyncio.to_thread(validate, raw)
            except ValueError as exc:
                error = str(exc)
            else:
                image_id = "sha256:" + (await asyncio.to_thread(hashlib.sha256, raw)).hexdigest()
                if prev is not None and prev.image_id == image_id:
                    items.append(_Item(spec, image_id, prev.sbom, prev.components, None))
                else:
                    packed = await asyncio.to_thread(gzip.compress, raw, compresslevel=6, mtime=0)
                    items.append(_Item(spec, image_id, packed, count, doc))
                    info["received_at"] = now.isoformat()
                info.update(status="ok", packages=count, generated_at=generated, error="")
        elif g is not None:
            error = g.error or "no_sbom"
        if g is None or error:
            # источник не опрошен или не отдал SBOM: прошлый остается, а ошибка видна у компонента
            if prev is not None and prev.sbom is not None:
                items.append(_Item(spec, prev.image_id, prev.sbom, prev.components, None))
                info["status"] = "ok"
            else:
                info.update(status="missing", packages=0, generated_at="", received_at="")
            if g is not None:
                info["error"] = error[:200]
        if g is not None:
            info["checked_at"] = now.isoformat()
        info.update(name=spec.name, services=list(spec.services), source=spec.source)
        comps.append(info)

    report = {"selfcheck": {"version": get_settings().version, "components": comps}}
    changed = snap is None or {(i.spec.name, i.image_id) for i in items} != {
        (n, r.image_id) for n, r in old_rows.items() if r.sbom is not None}
    if not changed:
        if snap.report != report:
            snap.report = report
        return {"asset_id": asset.id, "snapshot_id": snap.id, "changed": False}

    job = Job(asset_id=asset.id, kind="collect", profile="passive", status="succeeded", requested_by="selfcheck",
              runner="selfcheck", started_at=now, finished_at=now, heartbeat_at=now, progress=100)
    db.add(job)
    await db.flush()
    new = HostSnapshot(asset_id=asset.id, job_id=job.id, mode=MODE, collected_at=now,
                       agent_version=get_settings().version[:32], hostname="", os_id="", os_version="",
                       package_count=sum(i.packages for i in items), sbom_components=0,
                       size_bytes=sum(len(i.sbom_gz) for i in items), report=report, sbom=None)
    db.add(new)
    await db.flush()
    # как у сервера: SBOM образов - только последнего снимка; прошлые снимки панели не нужны
    await db.execute(delete(ImageSbom).where(ImageSbom.asset_id == asset.id))
    for i in items:
        db.add(ImageSbom(asset_id=asset.id, snapshot_id=new.id, image_id=i.image_id, image=image_name(i.spec.name),
                         containers=list(i.spec.services), components=i.packages, error="", sbom=i.sbom_gz))
    await db.execute(delete(HostSnapshot).where(HostSnapshot.asset_id == asset.id, HostSnapshot.id != new.id))
    # образ на ОС без поддержки - находка, как у контейнеров сервера
    stats = await findings.ingest(db, job, await _eol_items(db, items, now.date()), ["host"],
                                  sources=["host"])
    job.result = {"snapshot_id": new.id, "components": len(items), "findings_stats": stats, "mode": MODE}
    asset.last_job_at = now
    log.info("selfcheck: snapshot %s with %s components", new.id, len(items))
    return {"asset_id": asset.id, "snapshot_id": new.id, "changed": True}


async def _eol_items(db: AsyncSession, items: list[_Item], today: date) -> list[dict]:
    sboms: dict[str, dict | None] = {}
    for i in items:
        doc = i.doc
        if doc is None:
            try:
                doc = json.loads(gzip.decompress(i.sbom_gz))
            except (OSError, ValueError):
                doc = None
        sboms[image_name(i.spec.name)] = doc
    return checks.image_os_findings(await hardening_service.images_os(db, sboms), today)


async def run(factory) -> bool:
    """Сбор SBOM со всех источников (кроме сканера) и запись. True - все источники ответили."""
    settings = get_settings()
    got = await sources.gather(factory, settings)
    async with factory() as db:
        res = await apply(db, got)
        await db.commit()
    log.info("selfcheck: %s", res | {"missing": sorted(k for k, g in got.items() if g.sbom is None)})
    return all(g.sbom is not None for g in got.values())


async def linked(db: AsyncSession, key: str) -> Asset | None:
    row = await db.get(AppSetting, key)
    if row is None or not row.value.isdigit():
        return None
    return await db.get(Asset, int(row.value))
