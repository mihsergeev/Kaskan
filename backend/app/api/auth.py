from fastapi import APIRouter, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import audit, devicemark, errors, ratelimit, secretbox, sessions, tokens, totp
from app.clientip import client_ip
from app.deps import AuthDep, DbDep, ElevatedDep
from app.models import Session, User
from app.schemas import (
    ElevateIn,
    ElevateOut,
    LoginIn,
    MeOut,
    OtpIn,
    PasswordChangeIn,
    SessionOut,
    TwoFASetupOut,
    UiModeIn,
)
from app.security import DUMMY_HASH, ahash_password, averify_password, needs_rehash
from app.sessions import Auth, utcnow

router = APIRouter(prefix="/auth", tags=["auth"])


def _ua(request: Request) -> str:
    return request.headers.get("user-agent", "")[:255]


def _check_lock(key: str) -> None:
    if ratelimit.is_locked(key):
        raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)


def _user_key(username: str) -> str:
    """Счетчик неудач по учетке: собирает попытки со всех адресов (ratelimit.LIMITS)."""
    return "user:" + username.strip().lower()[:64]


def _tag(username: str) -> str:
    return username.strip().lower()[:64]


def _attempt(*pairs: tuple[str, str], trusted: str = "") -> list[bool]:
    """Проверка блокировки и учет попытки одним шагом, без await между ними, по всем ключам
    сразу (ключ и тег попытки). Учитывать попытку после argon2 нельзя: пачка параллельных
    запросов проходила проверку блокировки раньше, чем первый записывал неудачу, и перебор
    получал столько попыток, сколько запросов в пачке. Не неудача потом снимается (forgive),
    удача снимает только попытки с тем же тегом (forgive_tag): чужие неудачи по ключу остаются.
    Для каждого ключа - True, если эта попытка включила блокировку. trusted - ключ, блок которого
    не применяется (блок по учетке для браузера с меткой этой учетки, app/devicemark.py): попытка
    по нему все равно учитывается."""
    for key, _ in pairs:
        if key != trusted:
            _check_lock(key)
    return [ratelimit.record_failure(key, tag) for key, tag in pairs]


async def _lockouts(db: AsyncSession, name: str, ip: str, keys: list[str], flags: list[bool]) -> None:
    for key, locked in zip(keys, flags, strict=True):
        if locked:
            detail = f"{ratelimit.limit(key)}" + (" account" if key.startswith("user:") else "")
            await audit.record(db, name, "login_lockout", detail=detail, ip=ip)


def _totp_key(user: User) -> str:
    return f"totp:{user.id}"


async def _check_totp(db: AsyncSession, user: User, otp: str | None, ip: str, **values) -> bool:
    """Код 2FA со своим счетчиком неудач по учетке: верный пароль (угаданный или
    подсмотренный) не дает перебирать коды, сколько бы адресов и своих входов ни было.
    Неудача откатывает транзакцию; блокировка - в журнал."""
    key = _totp_key(user)
    name = user.username  # rollback делает объект просроченным
    if ratelimit.is_locked(key):
        if ratelimit.notice_due(key):
            await audit.record(db, name, "totp_blocked", ip=ip)
        raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)
    locked = ratelimit.record_failure(key, ip)
    if await _consume_totp(db, user, otp, **values):
        ratelimit.forgive_tag(key, ip)
        return True
    await db.rollback()
    if locked:
        await audit.record(db, name, "totp_lockout", detail=f"{ratelimit.MAX_FAILURES}", ip=ip)
    return False


async def _update_credentials(
    db: AsyncSession, user: User, *, consume_counter: int | None = None, **values
) -> bool:
    """Меняет учетные данные, только если они не изменились с момента проверки.

    Условие стоит в самом UPDATE: два параллельных запроса могли прочитать одно
    и то же состояние, и выиграть должен ровно один. Для TOTP так же
    гарантируется, что код не примут дважды.
    """
    stmt = update(User).where(
        User.id == user.id, User.credentials_version == user.credentials_version
    )
    if consume_counter is not None:
        stmt = stmt.where(User.totp_last_counter < consume_counter)
        values["totp_last_counter"] = consume_counter
    result = await db.execute(stmt.values(**values).execution_options(synchronize_session=False))
    return result.rowcount == 1


async def _consume_totp(db: AsyncSession, user: User, otp: str | None, **values) -> bool:
    counter = totp.matched_counter(secretbox.unseal(user.totp_secret, "user.totp_secret"), otp or "")
    if counter is None or counter <= user.totp_last_counter:
        return False
    return await _update_credentials(db, user, consume_counter=counter, **values)


def _me(auth: Auth) -> MeOut:
    out = MeOut.model_validate(auth.user)
    out.elevated_until = auth.session.elevated_until if auth.elevated() else None
    out.session_ip = auth.session.ip if auth.session else ""
    return out


@router.post("/login", response_model=MeOut)
async def login(body: LoginIn, request: Request, response: Response, db: DbDep) -> MeOut:
    ip = client_ip(request)
    key, ukey, tag = f"login:{ip}", _user_key(body.username), _tag(body.username)
    user = await db.scalar(select(User).where(User.username == body.username))
    # чужой перебор с разных адресов блокирует учетку, но не браузер, из которого она уже входила:
    # тому остается только лимит по адресу
    trusted = ukey if (user is not None and ratelimit.is_locked(ukey)
                       and devicemark.trusted(request, user.id, user.credentials_version)) else ""
    for k in (key, ukey):
        if k != trusted and ratelimit.is_locked(k):
            if ratelimit.notice_due(k):
                await audit.record(db, body.username, "login_blocked", detail="account" if k == ukey else "", ip=ip)
            raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)
    locked = _attempt((key, tag), (ukey, ip), trusted=trusted)

    # Хэш проверяем всегда, в том числе фиктивный: время ответа не должно
    # выдавать, существует ли логин.
    password_ok = await averify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not password_ok or user.disabled:
        await audit.record(db, body.username, "login_fail", ip=ip)
        await _lockouts(db, body.username, ip, [key, ukey], locked)
        raise errors.fail(errors.INVALID_CREDENTIALS, status.HTTP_401_UNAUTHORIZED)

    if user.totp_enabled:
        if not body.otp:
            # верный пароль без кода: так интерфейс узнает, что нужен код, это не неудача
            ratelimit.forgive(key, tag)
            ratelimit.forgive(ukey, ip)
            raise errors.fail(errors.TWOFA_REQUIRED, status.HTTP_401_UNAUTHORIZED)
        name = user.username
        if not await _check_totp(db, user, body.otp, ip):
            await audit.record(db, name, "login_2fa_fail", ip=ip)
            await _lockouts(db, name, ip, [key, ukey], locked)
            raise errors.fail(errors.TWOFA_INVALID, status.HTTP_401_UNAUTHORIZED)

    values: dict = {"last_login_at": utcnow()}
    if needs_rehash(user.password_hash):
        values["password_hash"] = await ahash_password(body.password)
    await db.execute(update(User).where(User.id == user.id).values(**values))
    token = await sessions.create(db, user, ip, _ua(request))
    await db.commit()
    # Только свои попытки: опечатки этого логина с этого адреса. Раньше удача обнуляла счетчик
    # адреса целиком, и свой вход между попытками снимал лимит перебора чужого пароля и кода.
    ratelimit.forgive_tag(key, tag)
    ratelimit.forgive_tag(ukey, ip)
    sessions.set_cookie(request, response, token)
    devicemark.set_cookie(request, response, user.id, user.credentials_version)
    await audit.record(db, user.username, "login_ok", ip=ip)
    await db.refresh(user)
    out = MeOut.model_validate(user)
    out.session_ip = ip
    return out


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, response: Response, db: DbDep) -> None:
    # Выход работает и с протухшей сессией: куку надо стереть в любом случае.
    auth = await sessions.resolve(db, request.cookies.get(sessions.COOKIE_NAME))
    if auth is not None:
        await sessions.revoke(db, auth.session.id)
        await db.commit()
        await audit.record(db, auth.user.username, "logout", ip=client_ip(request))
    sessions.clear_cookie(request, response)


@router.get("/me", response_model=MeOut)
async def me(auth: AuthDep) -> MeOut:
    return _me(auth)


@router.put("/ui-mode", response_model=MeOut)
async def set_ui_mode(body: UiModeIn, request: Request, auth: AuthDep, db: DbDep) -> MeOut:
    """Свой вид интерфейса: полный или простой. Только представление: права задает роль, сессии и токены
    не трогаем. Токены API сюда не пускает tokens.allowed (их права - чтение данных и CI)."""
    user = auth.user
    if user.ui_mode != body.ui_mode:
        await db.execute(update(User).where(User.id == user.id).values(ui_mode=body.ui_mode))
        await db.commit()
        await audit.record(db, user.username, "ui_mode_set", user.username, body.ui_mode, client_ip(request))
        await db.refresh(user)
    return _me(auth)


@router.post("/elevate", response_model=ElevateOut)
async def elevate(body: ElevateIn, request: Request, auth: AuthDep, db: DbDep) -> ElevateOut:
    """Повторное подтверждение личности перед чувствительными действиями.

    Угнанной сессии недостаточно, чтобы завести себе администратора или
    выключить 2FA: нужен пароль, а при включенной 2FA еще и свежий код.
    """
    ip = client_ip(request)
    user = auth.user
    key, ukey, tag = f"elevate:{ip}", _user_key(user.username), _tag(user.username)
    trusted = ukey if devicemark.trusted(request, user.id, user.credentials_version) else ""
    locked = _attempt((key, tag), (ukey, ip), trusted=trusted)
    if not await averify_password(body.password, user.password_hash):
        await audit.record(db, user.username, "elevate_fail", ip=ip)
        await _lockouts(db, user.username, ip, [key, ukey], locked)
        raise errors.fail(errors.WRONG_PASSWORD)
    name = user.username
    if user.totp_enabled and not await _check_totp(db, user, body.otp, ip):
        await audit.record(db, name, "elevate_fail", detail="2fa", ip=ip)
        raise errors.fail(errors.WRONG_CODE)
    until = await sessions.elevate(db, auth.session)
    await db.commit()
    ratelimit.forgive_tag(key, tag)
    ratelimit.forgive_tag(ukey, ip)
    await audit.record(db, user.username, "elevate", ip=ip)
    return ElevateOut(elevated_until=until)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(body: PasswordChangeIn, request: Request, auth: AuthDep, db: DbDep) -> None:
    """Смена своего пароля. При включенной 2FA одного текущего пароля мало: нужен код
    (otp) или свежее подтверждение (elevate). Иначе подсмотренный пароль с открытой
    сессией давал сменить пароль и отрезать владельца от учетки."""
    ip = client_ip(request)
    user = auth.user
    need_code = user.totp_enabled and not auth.elevated()
    if need_code and not body.otp:
        raise errors.fail(errors.ELEVATION_REQUIRED, status.HTTP_403_FORBIDDEN)
    key, ukey, tag = f"elevate:{ip}", _user_key(user.username), _tag(user.username)
    locked = _attempt((key, tag), (ukey, ip))
    if not await averify_password(body.current_password, user.password_hash):
        await audit.record(db, user.username, "password_change_fail", ip=ip)
        await _lockouts(db, user.username, ip, [key, ukey], locked)
        raise errors.fail(errors.WRONG_PASSWORD)
    if body.new_password.lower() == user.username.lower():
        ratelimit.forgive(key, tag)
        ratelimit.forgive(ukey, ip)
        raise errors.fail(errors.WEAK_PASSWORD)
    name, values = user.username, {
        "password_hash": await ahash_password(body.new_password),
        "credentials_version": user.credentials_version + 1,
    }
    if need_code:
        # код и новый пароль - одним UPDATE: код не примут дважды, пароль не сменится без кода
        if not await _check_totp(db, user, body.otp, ip, **values):
            await audit.record(db, name, "password_change_fail", detail="2fa", ip=ip)
            raise errors.fail(errors.WRONG_CODE)
    elif not await _update_credentials(db, user, **values):
        ratelimit.forgive(key, tag)
        ratelimit.forgive(ukey, ip)
        raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT)
    # Пароль меняют и когда подозревают, что его узнали: все остальные сессии
    # закрываем, текущую оставляем, чтобы человек не вылетел из панели.
    await sessions.revoke_user(db, user.id, keep_id=auth.session.id)
    await tokens.revoke_user(db, user.id)
    await db.commit()
    ratelimit.forgive_tag(key, tag)
    ratelimit.forgive_tag(ukey, ip)
    await audit.record(db, name, "password_change", ip=ip)


@router.get("/sessions", response_model=list[SessionOut])
async def list_sessions(auth: AuthDep, db: DbDep) -> list[SessionOut]:
    rows = await db.scalars(
        select(Session).where(Session.user_id == auth.user.id).order_by(Session.last_seen_at.desc())
    )
    return [
        SessionOut(
            id=s.id, ip=s.ip, user_agent=s.user_agent, created_at=s.created_at,
            last_seen_at=s.last_seen_at, current=s.id == auth.session.id,
        )
        for s in rows
    ]


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_session(session_id: int, request: Request, auth: AuthDep, db: DbDep) -> None:
    target = await db.get(Session, session_id)
    if target is None or target.user_id != auth.user.id:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    await sessions.revoke(db, session_id)
    await db.commit()
    await audit.record(db, auth.user.username, "session_revoke", str(session_id), ip=client_ip(request))


@router.post("/sessions/revoke-others", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_other_sessions(request: Request, auth: AuthDep, db: DbDep) -> None:
    count = await sessions.revoke_user(db, auth.user.id, keep_id=auth.session.id)
    await db.commit()
    await audit.record(db, auth.user.username, "session_revoke_others", detail=str(count), ip=client_ip(request))


@router.post("/2fa/setup", response_model=TwoFASetupOut)
async def twofa_setup(request: Request, auth: ElevatedDep, db: DbDep) -> TwoFASetupOut:
    user = auth.user
    if user.totp_enabled:
        raise errors.fail(errors.TWOFA_ALREADY_ENABLED)
    secret = totp.random_secret()
    if not await _update_credentials(db, user, totp_secret=secretbox.seal(secret, "user.totp_secret"),
                                     totp_last_counter=0):
        raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT)
    await db.commit()
    await audit.record(db, user.username, "2fa_setup", ip=client_ip(request))
    return TwoFASetupOut(secret=secret, otpauth_uri=totp.provisioning_uri(secret, user.username))


@router.post("/2fa/enable", response_model=MeOut)
async def twofa_enable(body: OtpIn, request: Request, auth: ElevatedDep, db: DbDep) -> MeOut:
    ip = client_ip(request)
    user = auth.user
    if user.totp_enabled:
        raise errors.fail(errors.TWOFA_ALREADY_ENABLED)
    if not user.totp_secret:
        raise errors.fail(errors.TWOFA_SETUP_MISSING)
    # Код при включении одноразовый так же, как при входе: подсмотренный вместе
    # с QR код не должен оставаться годным еще полминуты.
    name = user.username
    if not await _check_totp(db, user, body.otp, ip, totp_enabled=True,
                             credentials_version=user.credentials_version + 1):
        raise errors.fail(errors.WRONG_CODE)
    await sessions.revoke_user(db, user.id, keep_id=auth.session.id)
    await db.commit()
    await audit.record(db, name, "2fa_enable", ip=ip)
    await db.refresh(user)
    return _me(auth)


@router.post("/2fa/disable", response_model=MeOut)
async def twofa_disable(request: Request, auth: ElevatedDep, db: DbDep) -> MeOut:
    # Отдельный код здесь не спрашиваем: при включенной 2FA повышение прав уже
    # приняло пароль и свежий код, а второй код подряд пришлось бы ждать 30 с.
    user = auth.user
    if not user.totp_enabled:
        raise errors.fail(errors.TWOFA_NOT_ENABLED)
    if not await _update_credentials(db, user, totp_enabled=False, totp_secret="",
                                     credentials_version=user.credentials_version + 1):
        raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT)
    await db.commit()
    await audit.record(db, user.username, "2fa_disable", ip=client_ip(request))
    await db.refresh(user)
    return _me(auth)
