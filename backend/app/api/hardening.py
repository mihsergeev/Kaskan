"""Оценка защищенности: каталог проверок, результат по активу, принятые отклонения."""

from datetime import datetime

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app import audit, errors
from app.clientip import client_ip
from app.deps import AuthDep, DbDep, OperatorDep
from app.hardening import service
from app.hardening.catalog import CHECKS, VERSION, catalog_json, categories_json
from app.hardening.score import summarize
from app.models import Asset, HardeningWaiver
from app.sessions import utcnow

router = APIRouter(tags=["hardening"])


@router.get("/hardening/catalog")
async def catalog(_: AuthDep) -> dict:
    return {"version": VERSION, "categories": categories_json(), "checks": catalog_json()}


class WaiverOut(BaseModel):
    note: str
    created_by: str
    created_at: datetime


class CheckOut(BaseModel):
    id: str
    status: str
    evidence: str
    waiver: WaiverOut | None = None


class HardeningOut(BaseModel):
    score: int | None
    grade: str
    categories: list[dict]
    counts: dict[str, int]
    computed_at: datetime
    collected_at: datetime | None
    checks: list[CheckOut]
    history: list[dict]


async def _asset(db, asset_id: int) -> Asset:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return asset


@router.get("/assets/{asset_id}/hardening", response_model=HardeningOut | None)
async def asset_hardening(asset_id: int, _: AuthDep, db: DbDep) -> HardeningOut | None:
    asset = await _asset(db, asset_id)
    res = await service.latest(db, asset)
    if res is None:
        return None
    await db.commit()  # результат мог быть пересчитан из снимка
    waived = await service.waivers(db, asset.id)
    s = summarize(res.checks, waived)
    checks = []
    for r in res.checks:
        w = waived.get(r["id"])
        checks.append(CheckOut(id=r["id"], status=r["status"], evidence=r.get("evidence", ""),
                               waiver=WaiverOut(note=w.note, created_by=w.created_by, created_at=w.created_at)
                               if w else None))
    return HardeningOut(score=s["score"], grade=s["grade"], categories=s["categories"], counts=s["counts"],
                        computed_at=res.computed_at, collected_at=res.collected_at, checks=checks,
                        history=await service.history(db, asset.id, waived))


class WaiverIn(BaseModel):
    note: str = Field(min_length=3, max_length=500)


@router.put("/assets/{asset_id}/hardening/waivers/{check_id}", response_model=WaiverOut)
async def set_waiver(asset_id: int, check_id: str, body: WaiverIn, request: Request, auth: OperatorDep,
                     db: DbDep) -> WaiverOut:
    asset = await _asset(db, asset_id)
    if check_id not in CHECKS:
        raise errors.fail("unknown_check", status.HTTP_404_NOT_FOUND)
    values = {"note": body.note.strip(), "created_by": auth.user.username[:64], "created_at": utcnow()}
    await db.execute(insert(HardeningWaiver).values(asset_id=asset.id, check_id=check_id, **values)
                     .on_conflict_do_update(index_elements=[HardeningWaiver.asset_id, HardeningWaiver.check_id],
                                            set_=values))
    await db.commit()
    await audit.record(db, auth.user.username, "hardening_waiver_set", f"{asset.kind}:{asset.target}",
                       f"{check_id}: {values['note']}"[:500], client_ip(request))
    return WaiverOut(**values)


@router.delete("/assets/{asset_id}/hardening/waivers/{check_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_waiver(asset_id: int, check_id: str, request: Request, auth: OperatorDep, db: DbDep) -> None:
    asset = await _asset(db, asset_id)
    w = await db.get(HardeningWaiver, (asset.id, check_id))
    if w is not None:
        await db.delete(w)
        await db.commit()
        await audit.record(db, auth.user.username, "hardening_waiver_delete", f"{asset.kind}:{asset.target}",
                           check_id, client_ip(request))


class SummaryRow(BaseModel):
    asset_id: int
    name: str
    kind: str
    score: int | None
    grade: str
    failed: int
    collected_at: datetime | None


@router.get("/hardening/summary", response_model=list[SummaryRow])
async def summary(_: AuthDep, db: DbDep) -> list[SummaryRow]:
    out = []
    assets = list((await db.scalars(select(Asset).where(Asset.kind.in_(("host", "cluster")))
                                    .order_by(Asset.name))).all())
    results = await service.latest_many(db, assets)
    waived = await service.waivers_many(db, list(results))
    for asset in assets:
        res = results.get(asset.id)
        if res is not None:
            s = summarize(res.checks, waived.get(asset.id, {}))
            out.append(SummaryRow(asset_id=asset.id, name=asset.name, kind=asset.kind, score=s["score"],
                                  grade=s["grade"], failed=s["counts"]["fail"], collected_at=res.collected_at))
    await db.commit()
    return out
