"""Управление пользователями (только администратор после повторного подтверждения)."""

from fastapi import APIRouter, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app import audit, errors, sessions, tokens
from app.clientip import client_ip
from app.deps import AdminDep, AdminElevatedDep, DbDep
from app.models import AppSetting, User
from app.schemas import UiMode, UiModeIn, UserCreateIn, UserOut, UserPasswordIn, UserUpdateIn
from app.security import ahash_password

router = APIRouter(prefix="/users", tags=["users"])
# вид интерфейса для новых пользователей - настройка панели (app_settings)
settings_router = APIRouter(prefix="/settings", tags=["users"])
UI_MODE_DEFAULT_KEY = "ui_mode_default"


async def ui_mode_default(db: AsyncSession) -> UiMode:
    value = await db.scalar(select(AppSetting.value).where(AppSetting.key == UI_MODE_DEFAULT_KEY))
    return "simple" if value == "simple" else "full"


async def _get(db: AsyncSession, user_id: int, *, lock: bool = False) -> User:
    stmt = select(User).where(User.id == user_id)
    if lock:
        stmt = stmt.with_for_update()
    user = await db.scalar(stmt)
    if user is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return user


async def _ensure_other_admin(db: AsyncSession, user: User) -> None:
    """Нельзя оставить панель без активного администратора.

    Строки активных администраторов блокируются до конца транзакции: два
    параллельных понижения не должны оба увидеть «есть еще один».
    """
    if user.role != "admin" or user.disabled:
        return
    admins = (
        await db.scalars(
            select(User.id).where(User.role == "admin", User.disabled.is_(False)).with_for_update()
        )
    ).all()
    if len([a for a in admins if a != user.id]) == 0:
        raise errors.fail(errors.LAST_ADMIN, status.HTTP_409_CONFLICT)


@router.get("", response_model=list[UserOut])
async def list_users(_: AdminDep, db: DbDep) -> list[User]:
    return list((await db.scalars(select(User).order_by(User.username))).all())


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def create_user(body: UserCreateIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> User:
    if body.password.lower() == body.username.lower():
        raise errors.fail(errors.WEAK_PASSWORD)
    exists = await db.scalar(
        select(func.count()).select_from(User).where(func.lower(User.username) == body.username.lower())
    )
    if exists:
        raise errors.fail(errors.USER_EXISTS, status.HTTP_409_CONFLICT)
    ui_mode = body.ui_mode or await ui_mode_default(db)
    user = User(username=body.username, role=body.role, ui_mode=ui_mode,
                password_hash=await ahash_password(body.password))
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail(errors.USER_EXISTS, status.HTTP_409_CONFLICT) from None
    await audit.record(db, auth.user.username, "user_create", user.username, f"role={user.role}, ui_mode={ui_mode}",
                       client_ip(request))
    await db.refresh(user)
    return user


@router.patch("/{user_id}", response_model=UserOut)
async def update_user(
    user_id: int, body: UserUpdateIn, request: Request, auth: AdminElevatedDep, db: DbDep
) -> User:
    user = await _get(db, user_id, lock=True)
    if user.id == auth.user.id:
        # Себя не понижают и не выключают: так легко запереть панель снаружи.
        raise errors.fail(errors.SELF_ACTION)
    changes: dict = {}
    if body.role is not None and body.role != user.role:
        if body.role != "admin":
            await _ensure_other_admin(db, user)
        changes["role"] = body.role
    if body.disabled is not None and body.disabled != user.disabled:
        if body.disabled:
            await _ensure_other_admin(db, user)
        changes["disabled"] = body.disabled
    # вид интерфейса - только представление: сессии и токены из-за него не отзываются
    view = body.ui_mode if body.ui_mode is not None and body.ui_mode != user.ui_mode else None
    if changes:
        changes["credentials_version"] = user.credentials_version + 1
        await db.execute(update(User).where(User.id == user.id).values(**changes))
        # Новая роль или отключение действуют сразу, а не со следующего входа.
        await sessions.revoke_user(db, user.id)
        await tokens.revoke_user(db, user.id)
    if view is not None:
        await db.execute(update(User).where(User.id == user.id).values(ui_mode=view))
    if changes or view is not None:
        await db.commit()
        detail = ", ".join(f"{k}={v}" for k, v in changes.items() if k != "credentials_version")
        if view is not None:
            detail = ", ".join(filter(None, [detail, f"ui_mode={view}"]))
        await audit.record(db, auth.user.username, "user_update", user.username, detail, client_ip(request))
    else:
        await db.rollback()
    await db.refresh(user)
    return user


@router.post("/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
async def reset_password(
    user_id: int, body: UserPasswordIn, request: Request, auth: AdminElevatedDep, db: DbDep
) -> None:
    user = await _get(db, user_id, lock=True)
    if user.id == auth.user.id:
        raise errors.fail(errors.SELF_ACTION)
    if body.password.lower() == user.username.lower():
        raise errors.fail(errors.WEAK_PASSWORD)
    await db.execute(
        update(User).where(User.id == user.id).values(
            password_hash=await ahash_password(body.password),
            credentials_version=user.credentials_version + 1,
        )
    )
    await sessions.revoke_user(db, user.id)
    await tokens.revoke_user(db, user.id)
    await db.commit()
    await audit.record(db, auth.user.username, "user_password_reset", user.username, ip=client_ip(request))


@router.post("/{user_id}/reset-2fa", response_model=UserOut)
async def reset_2fa(user_id: int, request: Request, auth: AdminElevatedDep, db: DbDep) -> User:
    user = await _get(db, user_id, lock=True)
    if user.id == auth.user.id:
        raise errors.fail(errors.SELF_ACTION)
    await db.execute(
        update(User).where(User.id == user.id).values(
            totp_enabled=False, totp_secret="", totp_last_counter=0,
            credentials_version=user.credentials_version + 1,
        )
    )
    await sessions.revoke_user(db, user.id)
    await tokens.revoke_user(db, user.id)
    await db.commit()
    await audit.record(db, auth.user.username, "user_2fa_reset", user.username, ip=client_ip(request))
    await db.refresh(user)
    return user


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(user_id: int, request: Request, auth: AdminElevatedDep, db: DbDep) -> None:
    user = await _get(db, user_id, lock=True)
    if user.id == auth.user.id:
        raise errors.fail(errors.SELF_ACTION)
    await _ensure_other_admin(db, user)
    name = user.username
    await db.delete(user)
    await db.commit()
    await audit.record(db, auth.user.username, "user_delete", name, ip=client_ip(request))


@settings_router.get("/ui-mode-default", response_model=UiModeIn)
async def get_ui_mode_default(_: AdminDep, db: DbDep) -> UiModeIn:
    return UiModeIn(ui_mode=await ui_mode_default(db))


@settings_router.put("/ui-mode-default", response_model=UiModeIn)
async def set_ui_mode_default(body: UiModeIn, request: Request, auth: AdminDep, db: DbDep) -> UiModeIn:
    """Вид интерфейса для новых пользователей. Существующих не меняет."""
    await db.execute(insert(AppSetting).values(key=UI_MODE_DEFAULT_KEY, value=body.ui_mode)
                     .on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": body.ui_mode}))
    await db.commit()
    await audit.record(db, auth.user.username, "ui_mode_default_set", "settings", body.ui_mode, client_ip(request))
    return body
