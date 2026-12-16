from typing import Annotated

from fastapi import Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app import errors, sessions, tokens
from app.clientip import client_ip
from app.db import get_session
from app.sessions import Auth

DbDep = Annotated[AsyncSession, Depends(get_session)]


async def get_auth(request: Request, db: DbDep) -> Auth:
    header = request.headers.get("authorization", "")
    if header:
        # заголовок Authorization - только токен API, кука в таком запросе не учитывается
        scheme, _, raw = header.partition(" ")
        found = await tokens.resolve(db, raw.strip(), ip=client_ip(request)) if scheme.lower() == "bearer" else None
        if found is None:
            raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)
        tok, user = found
        request.state.panel_user = user.username
        if not tokens.allowed(list(tok.scopes), request.method, request.url.path):
            raise errors.fail("token_scope", status.HTTP_403_FORBIDDEN)
        return Auth(user=user, session=None, token=tok)
    background = request.headers.get(sessions.BACKGROUND_HEADER, "") == "1"
    auth = await sessions.resolve(db, request.cookies.get(sessions.COOKIE_NAME), touch=not background)
    if auth is None:
        raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)
    # кто сделал запрос - для журнала ошибок панели (app/panel_errors.py)
    request.state.panel_user = auth.user.username
    return auth


AuthDep = Annotated[Auth, Depends(get_auth)]


def require_role(*roles: str):
    async def dep(auth: AuthDep) -> Auth:
        if auth.user.role not in roles:
            raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
        return auth

    return dep


AdminDep = Annotated[Auth, Depends(require_role("admin"))]
OperatorDep = Annotated[Auth, Depends(require_role("admin", "operator"))]


async def require_elevated(auth: AuthDep) -> Auth:
    if not auth.elevated():
        raise errors.fail(errors.ELEVATION_REQUIRED, status.HTTP_403_FORBIDDEN)
    return auth


async def require_admin_elevated(auth: AdminDep) -> Auth:
    if not auth.elevated():
        raise errors.fail(errors.ELEVATION_REQUIRED, status.HTTP_403_FORBIDDEN)
    return auth


ElevatedDep = Annotated[Auth, Depends(require_elevated)]
AdminElevatedDep = Annotated[Auth, Depends(require_admin_elevated)]
