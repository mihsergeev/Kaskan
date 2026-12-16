"""Правила области сканирования. Расширяют, что панели можно трогать, поэтому
меняются только администратором после повторного подтверждения."""

from fastapi import APIRouter, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import audit, errors, scope
from app.clientip import client_ip
from app.deps import AdminElevatedDep, AuthDep, DbDep
from app.models import ScopeRule
from app.schemas import ScopeRuleIn, ScopeRuleOut
from app.targets import TargetError

router = APIRouter(prefix="/scope-rules", tags=["scope"])


@router.get("", response_model=list[ScopeRuleOut])
async def list_rules(_: AuthDep, db: DbDep) -> list[ScopeRule]:
    return list((await db.scalars(select(ScopeRule).order_by(ScopeRule.kind, ScopeRule.value))).all())


@router.post("", response_model=ScopeRuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(body: ScopeRuleIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> ScopeRule:
    try:
        value = scope.parse_rule(body.kind, body.value)
    except (ValueError, TargetError) as exc:
        raise errors.fail(errors.BAD_RULE, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    rule = ScopeRule(kind=body.kind, value=value, note=body.note.strip(), created_by=auth.user.username)
    db.add(rule)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail(errors.RULE_EXISTS, status.HTTP_409_CONFLICT) from None
    await audit.record(db, auth.user.username, "scope_rule_create", f"{rule.kind}:{rule.value}", rule.note,
                       client_ip(request))
    await db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: int, request: Request, auth: AdminElevatedDep, db: DbDep) -> None:
    rule = await db.get(ScopeRule, rule_id)
    if rule is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    label = f"{rule.kind}:{rule.value}"
    await db.delete(rule)
    await db.commit()
    await audit.record(db, auth.user.username, "scope_rule_delete", label, ip=client_ip(request))
