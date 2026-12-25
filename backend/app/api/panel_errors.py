"""Журнал ошибок панели (app/panel_errors.py): прием ошибок интерфейса от любой учетки, просмотр и
отметка «разобрано» - только админ."""

import re
import time
from datetime import timedelta

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, update

from app import audit
from app import panel_errors as pe
from app.api.vulns import like_term
from app.clientip import client_ip
from app.deps import AdminDep, AuthDep, DbDep
from app.models import PanelError
from app.sessions import utcnow

router = APIRouter(prefix="/panel-errors", tags=["panel-errors"])

# ошибки интерфейса: столько записей в минуту с одной учетки, остальное молча отбрасывается
# (фронт сам ограничивает частоту, это страховка от зациклившейся вкладки)
FRONT_PER_MIN = 20
SHOWN = 300

_front_hits: dict[str, list[float]] = {}


def _hit(key: str, window: float = 60.0, limit: int = FRONT_PER_MIN) -> bool:
    now = time.monotonic()
    xs = [x for x in _front_hits.get(key, []) if now - x < window]
    if len(xs) >= limit:
        _front_hits[key] = xs
        return False
    xs.append(now)
    _front_hits[key] = xs
    if len(_front_hits) > 1000:
        _front_hits.clear()
    return True


def reset_limits() -> None:
    _front_hits.clear()


class FrontErrorIn(BaseModel):
    kind: str = Field(default="error", max_length=16)  # error | rejection | render
    message: str = Field(default="", max_length=2000)
    stack: str = Field(default="", max_length=8000)
    page: str = Field(default="", max_length=300)
    # сборка вкладки и та, что панель раздает сейчас (вкладка спрашивает /version.json перед
    # отправкой). Пусто - вкладка старее этого поля или не смогла узнать
    build: str = Field(default="", max_length=64)
    latest: str = Field(default="", max_length=64)


class ResolveIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)
    resolved: bool = True


_BUILD_RE = re.compile(r"[A-Za-z0-9._+-]{1,32}")


def _build(s: str) -> str:
    """Номер сборки от браузера - недоверенный ввод: только короткий набор безопасных символов."""
    s = (s or "").strip()
    return s if _BUILD_RE.fullmatch(s) else ""


def _first_frame(stack: str) -> str:
    """Первый кадр стека: по нему одна ошибка складывается в одну запись, а разные с одинаковым
    текстом - нет."""
    for ln in (stack or "").splitlines()[:8]:
        ln = ln.strip()
        if ln.startswith("at ") or "@" in ln:
            return ln[:200]
    return ""


@router.post("/front")
async def front_error(body: FrontErrorIn, auth: AuthDep, request: Request) -> dict:
    who = auth.user.username
    if not _hit(who):
        return {"recorded": False}
    kind = body.kind if body.kind in ("error", "rejection", "render") else "error"
    build, latest = _build(body.build), _build(body.latest)
    # вкладка открыта до выката: панель уже раздает другую сборку интерфейса
    stale = bool(build and latest and build != latest)
    rid = await pe.record(
        request.app.state.session_factory, source="interface", action=f"interface {kind}",
        message=body.message or "(без текста)", detail=body.stack, username=who, page=body.page,
        # ошибка старой вкладки - отдельная строка: ее разбирают перезагрузкой, а не правкой кода
        fp_key=f"{kind}|{'stale' if stale else ''}|{pe.mask_text(body.message, 300)}|{_first_frame(body.stack)}",
        build=build, stale=stale,
    )
    return {"recorded": rid is not None}


@router.get("")
async def list_errors(_: AdminDep, db: DbDep, state: str = "open", source: str = "", q: str = "") -> dict:
    query = select(PanelError).where(PanelError.last_at >= utcnow() - pe.KEEP - timedelta(days=1))
    if state == "open":
        query = query.where(PanelError.resolved.is_(False))
    elif state == "resolved":
        query = query.where(PanelError.resolved.is_(True))
    if source in pe.SOURCES:
        query = query.where(PanelError.source == source)
    if q.strip():
        like = f"%{like_term(q.strip()[:100])}%"
        query = query.where(or_(PanelError.message.ilike(like), PanelError.action.ilike(like),
                                PanelError.username.ilike(like), PanelError.detail.ilike(like)))
    rows = list(await db.scalars(query.order_by(PanelError.last_at.desc()).limit(SHOWN + 1)))
    return {
        "items": [pe.row_out(r) for r in rows[:SHOWN]],
        "more": len(rows) > SHOWN,
        "counts": await pe.counts(db),
        "keep_days": pe.KEEP.days,
    }


@router.post("/resolve")
async def resolve(body: ResolveIn, auth: AdminDep, db: DbDep, request: Request) -> dict:
    res = await db.execute(
        update(PanelError).where(PanelError.id.in_(body.ids)).values(
            resolved=body.resolved, resolved_at=utcnow() if body.resolved else None,
            resolved_by=auth.user.username if body.resolved else "", reopened=False))
    await db.commit()
    await audit.record(db, auth.user.username, "panel_errors_resolve" if body.resolved else "panel_errors_reopen",
                       str(len(body.ids)), ",".join(str(i) for i in body.ids[:30]), client_ip(request))
    return {"changed": res.rowcount or 0}
