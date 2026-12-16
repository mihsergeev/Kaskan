"""Токены API: выпуск (с подтверждением пароля), список, отзыв."""

from datetime import datetime, timedelta

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import audit, errors, tokens
from app.clientip import client_ip
from app.deps import AuthDep, DbDep, ElevatedDep
from app.models import ApiToken, User
from app.security import token_hash
from app.sessions import utcnow

router = APIRouter(prefix="/tokens", tags=["tokens"])


class TokenOut(BaseModel):
    id: int
    name: str
    prefix: str
    scopes: list[str]
    username: str
    expires_at: datetime | None
    last_used_at: datetime | None
    last_used_ip: str = ""
    created_at: datetime


class TokenCreated(BaseModel):
    token: str
    item: TokenOut


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    scopes: list[str] = Field(min_length=1, max_length=2)
    expires_days: int | None = Field(default=90, ge=1, le=365)


def _out(t: ApiToken, username: str) -> TokenOut:
    return TokenOut(id=t.id, name=t.name, prefix=t.prefix, scopes=list(t.scopes), username=username,
                    expires_at=t.expires_at, last_used_at=t.last_used_at, last_used_ip=t.last_used_ip,
                    created_at=t.created_at)


@router.get("", response_model=list[TokenOut])
async def list_tokens(auth: AuthDep, db: DbDep) -> list[TokenOut]:
    q = select(ApiToken, User.username).join(User, User.id == ApiToken.user_id).order_by(ApiToken.id)
    if auth.user.role != "admin":
        q = q.where(ApiToken.user_id == auth.user.id)
    return [_out(t, u) for t, u in (await db.execute(q)).all()]


@router.post("", response_model=TokenCreated, status_code=status.HTTP_201_CREATED)
async def create_token(body: TokenIn, request: Request, auth: ElevatedDep, db: DbDep) -> TokenCreated:
    scopes = sorted(set(body.scopes))
    if any(s not in tokens.SCOPES for s in scopes):
        raise errors.fail("bad_scope")
    if "ci" in scopes and auth.user.role == "viewer":
        raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
    if await db.scalar(select(func.count()).select_from(ApiToken).where(ApiToken.user_id == auth.user.id)) >= 20:
        raise errors.fail("too_many_tokens")
    raw = tokens.new_token()
    t = ApiToken(user_id=auth.user.id, name=body.name.strip(), prefix=raw[:8], token_hash=token_hash(raw),
                 scopes=scopes, expires_at=utcnow() + timedelta(days=body.expires_days) if body.expires_days else None)
    db.add(t)
    await db.commit()
    # Бессрочный токен выпускается только явным выбором «без срока» (по умолчанию 90 дней) и
    # после подтверждения пароля (ElevatedDep); срок пишем в журнал, чтобы такие токены было видно.
    expires = t.expires_at.date().isoformat() if t.expires_at else "never"
    await audit.record(db, auth.user.username, "token_create", f"token:{t.name}",
                       f"{','.join(scopes)}, expires {expires}", client_ip(request))
    return TokenCreated(token=raw, item=_out(t, auth.user.username))


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_token(token_id: int, request: Request, auth: AuthDep, db: DbDep) -> None:
    t = await db.get(ApiToken, token_id)
    if t is None or (t.user_id != auth.user.id and auth.user.role != "admin"):
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    await db.delete(t)
    await db.commit()
    await audit.record(db, auth.user.username, "token_revoke", f"token:{t.name}", t.prefix, client_ip(request))
