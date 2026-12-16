"""Порог показа: общий порог панели, свои значения объектов и групп, превью счетчиков (app/threshold.py).

Общий порог меняет только админ, значения объектов и групп - оператор и админ (как остальные
свойства объекта). Каждое изменение - в журнал действий и пересчет действующего уровня."""

from datetime import datetime

from fastapi import APIRouter, Request, status
from sqlalchemy import func, select

from app import asset_groups, audit, errors, selfcheck, threshold
from app.api import assets as assets_api
from app.clientip import client_ip
from app.deps import AdminDep, AuthDep, DbDep, OperatorDep
from app.models import Asset, AssetGroup
from app.schemas import AssetOut, GroupOut, ShowIn, ShowOverrideOut, ShowPreviewOut, ShowSettingsIO
from app.sessions import utcnow

router = APIRouter(tags=["threshold"])


def _reason(raw: str) -> str:
    return " ".join(raw.split())[: threshold.REASON_MAX]


def _check_until(until: datetime | None, now: datetime) -> None:
    if until is not None and until <= now:
        raise errors.fail(errors.BAD_DATE)


def _live(level: str, until: datetime | None, now: datetime) -> bool:
    return level in threshold.LEVELS and (until is None or until > now)


# ---------------------------------------------------------------- общий порог
@router.get("/show-settings", response_model=ShowSettingsIO)
async def get_settings(_: AuthDep, db: DbDep) -> ShowSettingsIO:
    s = await threshold.load_settings(db)
    return ShowSettingsIO(level=s.level, kev=s.kev)


@router.put("/show-settings", response_model=ShowSettingsIO)
async def put_settings(body: ShowSettingsIO, request: Request, auth: AdminDep, db: DbDep) -> ShowSettingsIO:
    """Общий порог для объектов без своего значения и без значения у групп."""
    await asset_groups.lock_membership(db)
    old = await threshold.load_settings(db)
    new = threshold.Settings(level=body.level, kev=body.kev)
    await threshold.save_settings(db, new)
    await threshold.recompute(db)
    await db.commit()
    if new != old:
        await audit.record(db, auth.user.username, "show_settings", "global",
                           f"{old.level} -> {new.level}, kev {'on' if new.kev else 'off'}", client_ip(request))
    return ShowSettingsIO(level=new.level, kev=new.kev)


@router.get("/show-settings/preview", response_model=ShowPreviewOut)
async def settings_preview(_: AuthDep, db: DbDep) -> ShowPreviewOut:
    """Сколько открытых находок будет видно при каждом общем пороге. Объекты со своим значением
    или значением группы считаются по нему: общий порог на них не действует."""
    now = utcnow()
    cfg = await threshold.load_settings(db)
    groups = await threshold.load_groups(db)
    own: dict[int, str] = {}
    for a in (await db.scalars(select(Asset))).all():
        r = threshold.resolve_asset(a, groups, cfg, now)
        if r.current.source != "global":
            own[a.id] = r.current.level
    rows = await threshold.open_rows(db)

    def levels(kev: bool) -> dict[str, int]:
        return {lv: threshold.count_visible(rows, lambda aid, lv=lv: own.get(aid, lv), kev)
                for lv in threshold.THRESHOLDS}

    return ShowPreviewOut(total=sum(r[-1] for r in rows), levels=levels(cfg.kev), levels_no_kev=levels(False))


@router.get("/show-overrides", response_model=list[ShowOverrideOut])
async def overrides(_: AuthDep, db: DbDep) -> list[ShowOverrideOut]:
    """Группы и объекты со своим значением (действующим): таблица на странице настроек."""
    now = utcnow()
    groups = await threshold.load_groups(db)
    per_group = dict((await db.execute(select(Asset.group_id, func.count()).where(Asset.group_id.is_not(None))
                                       .group_by(Asset.group_id))).all())
    children: dict[int, list[int]] = {}
    for g in groups.values():
        if g.parent_id is not None:
            children.setdefault(g.parent_id, []).append(g.id)

    def total(gid: int, seen: set[int]) -> int:
        if gid in seen:
            return 0
        seen.add(gid)
        return per_group.get(gid, 0) + sum(total(c, seen) for c in children.get(gid, []))

    out = [ShowOverrideOut(kind="group", id=g.id, name=g.name, level=g.level, until=g.until, reason=g.reason, by=g.by,
                           at=g.at, asset_count=total(g.id, set()))
           for g in sorted(groups.values(), key=lambda g: g.name.lower()) if _live(g.level, g.until, now)]
    rows = (await db.scalars(select(Asset).where(Asset.show_level != "").order_by(Asset.name, Asset.id))).all()
    out += [ShowOverrideOut(kind="asset", id=a.id, name=a.name, level=a.show_level, until=a.show_until,
                            reason=a.show_reason, by=a.show_by, at=a.show_at, asset_kind=a.kind,
                            group_name=groups[a.group_id].name if a.group_id in groups else "")
            for a in rows if _live(a.show_level, a.show_until, now)]
    return out


# ---------------------------------------------------------------- объект
@router.put("/assets/{asset_id}/show", response_model=AssetOut)
async def set_asset_show(asset_id: int, body: ShowIn, request: Request, auth: OperatorDep, db: DbDep) -> AssetOut:
    """Свое значение объекта: какие находки показывать (или пауза), до какого срока и почему."""
    now = utcnow()
    _check_until(body.until, now)
    await asset_groups.lock_membership(db)
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    action = "asset_show_change" if _live(asset.show_level, asset.show_until, now) else "asset_show_set"
    asset.show_level, asset.show_until, asset.show_reason = body.level, body.until, _reason(body.reason)
    asset.show_by, asset.show_at = auth.user.username[:64], now
    detail = threshold.describe(asset.show_level, asset.show_until, asset.show_reason)
    await db.flush()
    await threshold.recompute(db, [asset.id], now)
    await db.commit()
    await audit.record(db, auth.user.username, action, selfcheck.audit_target(asset), detail, client_ip(request))
    await db.refresh(asset)
    return (await assets_api._out(db, [asset]))[0]


@router.delete("/assets/{asset_id}/show", response_model=AssetOut)
async def clear_asset_show(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> AssetOut:
    """Снять свое значение: объект снова наследует от группы или общий порог."""
    await asset_groups.lock_membership(db)
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.show_level:
        detail = f"{threshold.describe(asset.show_level, asset.show_until, asset.show_reason)} (set by {asset.show_by})"
        threshold.clear(asset)
        await db.flush()
        await threshold.recompute(db, [asset.id])
        await db.commit()
        await audit.record(db, auth.user.username, "asset_show_clear", selfcheck.audit_target(asset), detail,
                           client_ip(request))
        await db.refresh(asset)
    return (await assets_api._out(db, [asset]))[0]


@router.get("/assets/{asset_id}/show/preview", response_model=ShowPreviewOut)
async def asset_preview(asset_id: int, _: AuthDep, db: DbDep) -> ShowPreviewOut:
    """Сколько открытых находок объекта будет видно на каждом уровне."""
    if await db.get(Asset, asset_id) is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    cfg = await threshold.load_settings(db)
    rows = await threshold.open_rows(db, [asset_id])
    return ShowPreviewOut(total=sum(r[-1] for r in rows),
                          levels={lv: threshold.count_visible(rows, lambda _aid, lv=lv: lv, cfg.kev)
                                  for lv in threshold.THRESHOLDS})


# ---------------------------------------------------------------- группа
async def _group_out(db, group: AssetGroup) -> GroupOut:
    out = GroupOut.model_validate(group)
    out.asset_count = await db.scalar(select(func.count()).select_from(Asset).where(Asset.group_id == group.id)) or 0
    out.show = assets_api.group_show(group, utcnow())
    return out


@router.put("/groups/{group_id}/show", response_model=GroupOut)
async def set_group_show(group_id: int, body: ShowIn, request: Request, auth: OperatorDep, db: DbDep) -> GroupOut:
    """Значение группы: действует на ее объекты и подгруппы без своего значения."""
    now = utcnow()
    _check_until(body.until, now)
    await asset_groups.lock_membership(db)
    group = await db.get(AssetGroup, group_id, with_for_update=True)
    if group is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    action = "group_show_change" if _live(group.show_level, group.show_until, now) else "group_show_set"
    group.show_level, group.show_until, group.show_reason = body.level, body.until, _reason(body.reason)
    group.show_by, group.show_at = auth.user.username[:64], now
    detail = threshold.describe(group.show_level, group.show_until, group.show_reason)
    await db.flush()
    await threshold.recompute(db, await threshold.subtree_assets(db, group_id), now)
    await db.commit()
    await audit.record(db, auth.user.username, action, group.name, detail, client_ip(request))
    return await _group_out(db, group)


@router.delete("/groups/{group_id}/show", response_model=GroupOut)
async def clear_group_show(group_id: int, request: Request, auth: OperatorDep, db: DbDep) -> GroupOut:
    await asset_groups.lock_membership(db)
    group = await db.get(AssetGroup, group_id, with_for_update=True)
    if group is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if group.show_level:
        detail = f"{threshold.describe(group.show_level, group.show_until, group.show_reason)} (set by {group.show_by})"
        threshold.clear(group)
        await db.flush()
        await threshold.recompute(db, await threshold.subtree_assets(db, group_id))
        await db.commit()
        await audit.record(db, auth.user.username, "group_show_clear", group.name, detail, client_ip(request))
    return await _group_out(db, group)


@router.get("/groups/{group_id}/show/preview", response_model=ShowPreviewOut)
async def group_preview(group_id: int, _: AuthDep, db: DbDep) -> ShowPreviewOut:
    """Счетчики по объектам, на которые действует значение группы (без своего значения и без
    более близкой группы со значением)."""
    if await db.get(AssetGroup, group_id) is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    now = utcnow()
    cfg = await threshold.load_settings(db)
    groups = await threshold.load_groups(db)
    ids = await threshold.subtree_assets(db, group_id)
    rows_a = (await db.execute(select(Asset.id, Asset.group_id, Asset.show_level, Asset.show_until)
                               .where(Asset.id.in_(ids)))).all() if ids else []
    hit = [aid for aid, gid, lv, until in rows_a
           if threshold.affected_by_group(group_id, _live(lv, until, now), gid, groups, now)]
    rows = await threshold.open_rows(db, hit)
    return ShowPreviewOut(total=sum(r[-1] for r in rows),
                          levels={lv: threshold.count_visible(rows, lambda _aid, lv=lv: lv, cfg.kev)
                                  for lv in threshold.THRESHOLDS})
