"""Самопроверка панели: состояние компонентов, сбор SBOM по кнопке и связанные объекты.

Сам объект панели - обычный объект в /api/assets (system = panel). Здесь - то, чего у обычных
объектов нет: откуда пришли SBOM компонентов, когда сопоставлены, и кнопки «проверить сервер
панели» (объект-сервер под коллектор) и «проверить адрес снаружи» (объект-сайт).
"""

import secrets
import time
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app import audit, errors, targets, threshold
from app.clientip import client_ip
from app.config import get_settings
from app.deps import AuthDep, DbDep, OperatorDep
from app.models import AppSetting, Asset, HostMatch
from app.selfcheck import HOST_KEY, SITE_KEY, SPECS, service

router = APIRouter(tags=["selfcheck"])

RUN_INTERVAL = 60  # секунд между сборами по кнопке: сбор дешевый, но не для цикла
_last_run = 0.0


def reset_limits() -> None:
    global _last_run
    _last_run = 0.0


class ComponentOut(BaseModel):
    name: str
    services: list[str]
    source: str
    status: str  # ok | missing
    packages: int = 0
    generated_at: str = ""
    received_at: str = ""
    checked_at: str = ""
    error: str = ""


class LinkedOut(BaseModel):
    id: int
    name: str
    target: str


class SelfcheckOut(BaseModel):
    enabled: bool
    asset_id: int | None
    version: str
    snapshot_at: datetime | None
    matched_at: datetime | None
    pending: bool
    error: str
    components: list[ComponentOut]
    host: LinkedOut | None
    site: LinkedOut | None
    panel_url: str


async def _status(db: AsyncSession) -> SelfcheckOut:
    settings = get_settings()
    asset = await db.scalar(select(Asset).where(Asset.system == "panel"))
    snap = await service.latest(db, asset.id) if asset else None
    hm = await db.get(HostMatch, asset.id) if asset else None
    info = {c.get("name"): c for c in ((snap.report or {}).get("selfcheck") or {}).get("components") or []
            if isinstance(c, dict)} if snap else {}
    comps = []
    for spec in SPECS:
        c = info.get(spec.name) or {}
        comps.append(ComponentOut(
            name=spec.name, services=list(spec.services), source=spec.source,
            status="ok" if c.get("status") == "ok" else "missing", packages=int(c.get("packages") or 0),
            generated_at=str(c.get("generated_at") or ""), received_at=str(c.get("received_at") or ""),
            checked_at=str(c.get("checked_at") or ""), error=str(c.get("error") or "")))
    host, site = await service.linked(db, HOST_KEY), await service.linked(db, SITE_KEY)
    return SelfcheckOut(
        enabled=settings.selfcheck, asset_id=asset.id if asset else None, version=settings.version,
        snapshot_at=snap.collected_at if snap else None, matched_at=hm.matched_at if hm else None,
        pending=bool(snap and (hm is None or hm.snapshot_id != snap.id)), error=hm.error if hm else "",
        components=comps, host=LinkedOut(id=host.id, name=host.name, target=host.target) if host else None,
        site=LinkedOut(id=site.id, name=site.name, target=site.target) if site else None,
        panel_url=settings.panel_url)


@router.get("/selfcheck", response_model=SelfcheckOut)
async def selfcheck_status(_: AuthDep, db: DbDep) -> SelfcheckOut:
    return await _status(db)


@router.post("/selfcheck/run", response_model=SelfcheckOut)
async def selfcheck_run(request: Request, auth: OperatorDep, db: DbDep) -> SelfcheckOut:
    """Собрать SBOM компонентов сейчас. Сопоставление - как обычно, matcher в течение минут."""
    global _last_run
    if not get_settings().selfcheck:
        raise errors.fail("selfcheck_disabled", status.HTTP_409_CONFLICT)
    now = time.monotonic()
    if _last_run and now - _last_run < RUN_INTERVAL:
        raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)
    _last_run = now
    username = auth.user.username
    await db.rollback()  # сбор открывает свои сессии
    await service.run(request.app.state.session_factory)
    await audit.record(db, username, "selfcheck_run", "panel", ip=client_ip(request))
    return await _status(db)


class LinkIn(BaseModel):
    # адрес панели из браузера: используется, только если KASKAN_PANEL_URL не задан
    url: str = Field(default="", max_length=255)
    name: str = Field(min_length=1, max_length=128)


class LinkOut(BaseModel):
    asset_id: int
    created: bool


async def _link(db: AsyncSession, request: Request, username: str, key: str, kind: str, body: LinkIn) -> LinkOut:
    if not get_settings().selfcheck:
        raise errors.fail("selfcheck_disabled", status.HTTP_409_CONFLICT)
    existing = await service.linked(db, key)
    if existing is not None:
        return LinkOut(asset_id=existing.id, created=False)
    url = (get_settings().panel_url or body.url).strip()
    try:
        raw = url if kind == "site" else (urlsplit(url if "://" in url else "https://" + url).hostname or "")
        parsed = targets.parse(kind, raw)
    except (targets.TargetError, ValueError) as exc:
        raise errors.fail(errors.BAD_TARGET, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc) or "bad_target") from None
    asset = await db.scalar(select(Asset).where(Asset.kind == kind, Asset.target == parsed.target))
    created = asset is None
    if created:
        # без разрешения активных проверок, даже у админа: сканировать себя панель начнет,
        # только когда админ явно разрешит это на карточке объекта
        asset = Asset(name=body.name.strip(), kind=kind, target=parsed.target, criticality="high", tags=[],
                      owner="", notes="", verify_token=secrets.token_urlsafe(24), created_by=username)
        db.add(asset)
        try:
            await db.flush()
        except IntegrityError:  # такой же объект только что добавили параллельно
            raise errors.fail(errors.ASSET_EXISTS, status.HTTP_409_CONFLICT) from None
        await threshold.recompute(db, [asset.id])
    elif asset.system:
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    stmt = insert(AppSetting).values(key=key, value=str(asset.id))
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))
    await db.commit()
    if created:
        await audit.record(db, username, "asset_create", f"{kind}:{parsed.target}", "selfcheck", client_ip(request))
    return LinkOut(asset_id=asset.id, created=created)


@router.post("/selfcheck/host", response_model=LinkOut)
async def selfcheck_host(body: LinkIn, request: Request, auth: OperatorDep, db: DbDep) -> LinkOut:
    """Сервер, на котором стоит панель: обычный объект-сервер, дальше - установка коллектора.

    Контейнер панели не видит пакеты, ядро и порты хоста, поэтому сервер проверяется
    как любой другой - агентом на нем самом."""
    try:
        return await _link(db, request, auth.user.username, HOST_KEY, "host", body)
    except HTTPException:
        await db.rollback()
        raise


@router.post("/selfcheck/site", response_model=LinkOut)
async def selfcheck_site(body: LinkIn, request: Request, auth: OperatorDep, db: DbDep) -> LinkOut:
    """Публичный адрес панели: обычный объект-сайт (порты, TLS, заголовки снаружи)."""
    try:
        return await _link(db, request, auth.user.username, SITE_KEY, "site", body)
    except HTTPException:
        await db.rollback()
        raise
