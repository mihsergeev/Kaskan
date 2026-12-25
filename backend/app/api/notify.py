"""Оповещения: каналы, список наблюдения, лента событий, поверхность атаки."""

import asyncio
import secrets
from datetime import datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError

from app import (
    asset_groups,
    audit,
    errors,
    jobs,
    scan_approval,
    scope,
    secretbox,
    selfcheck,
    surface,
    targets,
    threshold,
)
from app.alerts import SEVERITY_RANK, fmt
from app.clientip import client_ip
from app.deps import AdminDep, AdminElevatedDep, AuthDep, DbDep, OperatorDep
from app.models import (
    ALERT_KINDS,
    Alert,
    AppSetting,
    Asset,
    DomainStatus,
    NotifyChannel,
    NotifyDelivery,
    SurfaceName,
    WatchTerm,
)
from app.notify import senders
from app.notify.deliver import max_alert_id
from app.notify.watch import registrable_domain, site_host
from app.sessions import utcnow

router = APIRouter(tags=["notify"])

Severity = Literal["critical", "high", "medium", "low", "info"]


class ChannelOut(BaseModel):
    id: int
    name: str
    type: str
    enabled: bool
    config: dict
    min_severity: str
    kinds: list[str]
    kev_scope: str
    mode: str
    digest_hour: int
    language: str
    last_ok_at: datetime | None
    last_error: str
    pending_action: str
    discovered: list
    created_by: str
    created_at: datetime


def _out(ch: NotifyChannel) -> ChannelOut:
    return ChannelOut(id=ch.id, name=ch.name, type=ch.type, enabled=ch.enabled,
                      config=senders.public_config(ch.type, ch.config), min_severity=ch.min_severity,
                      kinds=list(ch.kinds), kev_scope=ch.kev_scope, mode=ch.mode, digest_hour=ch.digest_hour,
                      language=ch.language,
                      last_ok_at=ch.last_ok_at, last_error=ch.last_error, pending_action=ch.pending_action,
                      discovered=ch.discovered or [], created_by=ch.created_by, created_at=ch.created_at)


class ChannelIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    type: Literal["telegram", "email", "webhook"]
    config: dict
    enabled: bool = True
    min_severity: Severity = "medium"
    kinds: list[str] = Field(default_factory=list, max_length=20)
    # KEV: mine - только CVE с наших объектов, all - все новые записи; не присылать - kev_added нет в kinds
    kev_scope: Literal["mine", "all"] = "mine"
    mode: Literal["smart", "instant", "digest"] = "smart"
    digest_hour: int = Field(default=8, ge=0, le=23)
    language: Literal["ru", "en"] = "ru"


class ChannelPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=64)
    config: dict | None = None
    enabled: bool | None = None
    min_severity: Severity | None = None
    kinds: list[str] | None = Field(default=None, max_length=20)
    kev_scope: Literal["mine", "all"] | None = None
    mode: Literal["smart", "instant", "digest"] | None = None
    digest_hour: int | None = Field(default=None, ge=0, le=23)
    language: Literal["ru", "en"] | None = None


def _check_kinds(kinds: list[str]) -> list[str]:
    bad = [k for k in kinds if k not in ALERT_KINDS]
    if bad:
        raise errors.fail("bad_alert_kind", reason=bad[0][:32])
    return sorted(set(kinds))


# Куда уходят секреты канала: токен бота - на адрес API Telegram, пароль SMTP - на сервер
# почты (и в открытую при security=none), подпись вебхука - на его адрес.
_DESTINATION = {"telegram": ("api_url",), "email": ("host", "port", "security"), "webhook": ("url",)}


def _destination_of(kind: str, cfg: dict) -> tuple:
    # сравниваем в нормальном виде: у каналов, заведенных до появления поля, его нет вовсе
    try:
        cfg = senders.validate(kind, cfg)
    except (ValueError, TypeError):
        pass
    return tuple(cfg.get(k) for k in _DESTINATION.get(kind, ()))


def _config(kind: str, cfg: dict, old: dict | None = None) -> dict:
    # Пустой секрет при изменении - «оставить как было», но только пока адресат тот же.
    # Иначе админ без знания пароля SMTP или токена бота менял сервер на свой и жал «Тест»:
    # сохраненный секрет уходил туда.
    plain_old = secretbox.unseal_channel(kind, old or {})
    given = {k for k, v in cfg.items() if k in secretbox.CHANNEL_SECRETS and v not in ("", None)}
    merged = {**plain_old, **{k: v for k, v in cfg.items() if v not in ("", None)
                              or k not in secretbox.CHANNEL_SECRETS}}
    try:
        checked = senders.validate(kind, merged)
    except (ValueError, TypeError) as exc:
        raise errors.fail(str(exc) if isinstance(exc, ValueError) else "bad_config") from None
    # возврат Telegram на официальный api.telegram.org токен никуда не уводит
    official = kind == "telegram" and not checked.get("api_url")
    if old is not None and not official and _destination_of(kind, checked) != _destination_of(kind, plain_old):
        kept = [k for k in secretbox.CHANNEL_SECRETS if plain_old.get(k) and k not in given and k != "url"]
        if kept:
            raise errors.fail("channel_secret_required")
    return secretbox.seal_channel(kind, checked)


def _destination(ch: NotifyChannel) -> str:
    """Куда канал шлет (для журнала), без секретов."""
    cfg = senders.public_config(ch.type, ch.config)
    if ch.type == "telegram":
        return f"{cfg.get('api_url') or 'https://api.telegram.org'} chat {cfg.get('chat_id') or '-'}"[:200]
    if ch.type == "email":
        return f"{cfg.get('host')}:{cfg.get('port')} {cfg.get('security')}"[:200]
    return str(cfg.get("url") or "")[:200]


@router.get("/notify/channels", response_model=list[ChannelOut])
async def list_channels(_: AdminDep, db: DbDep) -> list[ChannelOut]:
    return [_out(c) for c in (await db.scalars(select(NotifyChannel).order_by(NotifyChannel.id))).all()]


@router.post("/notify/channels", response_model=ChannelOut, status_code=status.HTTP_201_CREATED)
async def create_channel(body: ChannelIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> ChannelOut:
    if await db.scalar(select(func.count()).select_from(NotifyChannel)) >= 20:
        raise errors.fail("too_many_channels")
    ch = NotifyChannel(name=body.name.strip(), type=body.type, config=_config(body.type, body.config),
                       enabled=body.enabled, min_severity=body.min_severity, kinds=_check_kinds(body.kinds),
                       kev_scope=body.kev_scope, mode=body.mode, digest_hour=body.digest_hour, language=body.language,
                       created_by=auth.user.username[:64])
    ch.last_alert_id = ch.digest_alert_id = await max_alert_id(db)
    db.add(ch)
    await db.commit()
    await audit.record(db, auth.user.username, "notify_channel_create", f"{ch.type}:{ch.name}", "", client_ip(request))
    return _out(ch)


async def _channel(db, channel_id: int) -> NotifyChannel:
    ch = await db.get(NotifyChannel, channel_id)
    if ch is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return ch


@router.patch("/notify/channels/{channel_id}", response_model=ChannelOut)
async def update_channel(channel_id: int, body: ChannelPatch, request: Request, auth: AdminElevatedDep,
                         db: DbDep) -> ChannelOut:
    ch = await _channel(db, channel_id)
    data = body.model_dump(exclude_unset=True)
    if "config" in data and data["config"] is not None:
        ch.config = _config(ch.type, data.pop("config"), ch.config)
    if "kinds" in data and data["kinds"] is not None:
        ch.kinds = _check_kinds(data.pop("kinds"))
    if data.get("mode") and data["mode"] != ch.mode:
        # сводка после смены режима - только о новом, а не обо всем с создания канала
        ch.digest_alert_id = max(ch.digest_alert_id, ch.last_alert_id)
    for k, v in data.items():
        if v is not None:
            setattr(ch, k, v.strip() if k == "name" else v)
    if body.enabled:
        ch.fail_count, ch.next_try_at = 0, None
    await db.commit()
    await audit.record(db, auth.user.username, "notify_channel_update", f"{ch.type}:{ch.name}",
                       ", ".join(sorted(body.model_dump(exclude_unset=True))), client_ip(request))
    return _out(ch)


@router.delete("/notify/channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_channel(channel_id: int, request: Request, auth: AdminElevatedDep, db: DbDep) -> None:
    ch = await _channel(db, channel_id)
    label = f"{ch.type}:{ch.name}"
    await db.delete(ch)
    await db.commit()
    await audit.record(db, auth.user.username, "notify_channel_delete", label, "", client_ip(request))


@router.post("/notify/channels/{channel_id}/{action}", response_model=ChannelOut)
async def channel_action(channel_id: int, action: Literal["test", "discover"], request: Request,
                         auth: AdminElevatedDep, db: DbDep) -> ChannelOut:
    """Тест и поиск чатов Telegram выполняет notifier (у бэкенда нет выхода наружу).
    Оба шлют секрет канала наружу, поэтому - с подтверждением пароля и в журнал."""
    ch = await _channel(db, channel_id)
    if action == "discover" and ch.type != "telegram":
        raise errors.fail("not_telegram")
    ch.pending_action = action
    label = f"{ch.type}:{ch.name}"
    await db.commit()
    await audit.record(db, auth.user.username, f"notify_channel_{action}", label,
                       _destination(ch), client_ip(request))
    return _out(ch)


class DeliveryOut(BaseModel):
    id: int
    alert_id: int | None
    kind: str
    status: str
    error: str
    created_at: datetime


@router.get("/notify/channels/{channel_id}/deliveries", response_model=list[DeliveryOut])
async def deliveries(channel_id: int, _: AdminDep, db: DbDep) -> list[DeliveryOut]:
    rows = (await db.scalars(select(NotifyDelivery).where(NotifyDelivery.channel_id == channel_id)
                             .order_by(NotifyDelivery.id.desc()).limit(50))).all()
    return [DeliveryOut.model_validate(r, from_attributes=True) for r in rows]


# ---------------------------------------------------------------- список наблюдения
class WatchOut(BaseModel):
    id: int
    term: str
    created_by: str
    created_at: datetime


class WatchIn(BaseModel):
    term: str = Field(min_length=3, max_length=100)


@router.get("/notify/watch", response_model=list[WatchOut])
async def list_watch(_: AuthDep, db: DbDep) -> list[WatchOut]:
    rows = (await db.scalars(select(WatchTerm).order_by(WatchTerm.term))).all()
    return [WatchOut.model_validate(r, from_attributes=True) for r in rows]


@router.post("/notify/watch", response_model=WatchOut, status_code=status.HTTP_201_CREATED)
async def add_watch(body: WatchIn, request: Request, auth: OperatorDep, db: DbDep) -> WatchOut:
    term = " ".join(body.term.split())
    # радар экранирует слово в LIKE (notify.watch.like_escape), «_» - обычный символ (mod_ssl); «%» и обратная косая
    # черта в слове не нужны, а косая черта в конце слова раньше роняла проход радара (22025)
    if "%" in term or "\\" in term:
        raise errors.fail("bad_term")
    if await db.scalar(select(func.count()).select_from(WatchTerm)) >= 200:
        raise errors.fail("too_many_terms")
    w = WatchTerm(term=term, created_by=auth.user.username[:64])
    db.add(w)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail("duplicate", status.HTTP_409_CONFLICT) from None
    await audit.record(db, auth.user.username, "watch_add", term, "", client_ip(request))
    return WatchOut.model_validate(w, from_attributes=True)


@router.delete("/notify/watch/{term_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_watch(term_id: int, request: Request, auth: OperatorDep, db: DbDep) -> None:
    w = await db.get(WatchTerm, term_id)
    if w is not None:
        await db.delete(w)
        await db.commit()
        await audit.record(db, auth.user.username, "watch_delete", w.term, "", client_ip(request))


# ---------------------------------------------------------------- лента событий
class AlertOut(BaseModel):
    id: int
    kind: str
    severity: str
    asset_id: int | None
    asset_name: str = ""
    text_ru: str
    text_en: str
    link: str
    details: dict
    # скрыто порогом показа или паузой объекта: событие не рассылалось
    muted: bool = False
    created_at: datetime


@router.get("/alerts", response_model=list[AlertOut])
async def list_alerts(_: AuthDep, db: DbDep, asset_id: int | None = None,
                      kind: str | None = Query(None, max_length=32),
                      severity: Severity | None = None, before_id: int | None = None,
                      limit: int = Query(100, ge=1, le=500)) -> list[AlertOut]:
    q = select(Alert, Asset.name).outerjoin(Asset, Asset.id == Alert.asset_id)
    if asset_id is not None:
        q = q.where(Alert.asset_id == asset_id)
    if kind:
        q = q.where(Alert.kind == kind)
    if severity:
        q = q.where(Alert.severity.in_([s for s, r in SEVERITY_RANK.items() if r >= SEVERITY_RANK[severity]]))
    if before_id:
        q = q.where(Alert.id < before_id)
    rows = (await db.execute(q.order_by(Alert.id.desc()).limit(limit))).all()
    return [AlertOut(**{c: getattr(a, c) for c in ("id", "kind", "severity", "asset_id", "text_ru", "text_en",
                                                     "link", "details", "muted", "created_at")},
                    asset_name=name or "")
            for a, name in rows]


# ---------------------------------------------------------------- поверхность атаки сайта и кластера
# Имена из журналов сертификатов (сайт) и из маршрутов Ingress/HTTPRoute (кластер) сами не сканируются:
# админ видит, куда каждое резолвится, и добавляет нужные обычными объектами-сайтами (одобренными его
# действием). Сам DNS и прием имен кластера - app/surface.py.
SURFACE_LIMIT = 500
RESOLVE_KEY = "surface_resolve:"  # + id объекта: когда имена резолвили кнопкой (не чаще RESOLVE_EVERY)
RESOLVE_EVERY = timedelta(seconds=60)
ADD_MAX = 50
ADD_DNS_CONCURRENCY = 16
DnsState = Literal["public", "private", "forbidden", "none", "error"]
SkipReason = Literal["not_in_surface", "exists", "internal", "forbidden", "no_address", "invalid", "not_public"]
NotPublic = Literal["", "wildcard", "ip", "internal"]


class SurfaceDnsOut(BaseModel):
    state: DnsState
    # только у public, до 4; у private и forbidden адреса не отдаются - только класс
    addresses: list[str] = Field(default_factory=list)
    cname: str = ""


class SurfaceAssetRef(BaseModel):
    id: int
    name: str


class SurfaceNameOut(BaseModel):
    name: str
    first_seen_at: datetime
    last_seen_at: datetime
    source: Literal["ct", "k8s"] = "ct"  # журналы сертификатов или маршруты кластера
    namespace: str = ""  # k8s: первое по алфавиту пространство имен маршрута
    routes: list[str] = Field(default_factory=list)  # k8s: до 5 маршрутов "HTTPRoute ns/name"
    # не публичное имя (не резолвится и не добавляется): wildcard, ip, internal; "" - публичное
    not_public: NotPublic = ""
    dns: SurfaceDnsOut | None = None  # null - еще не резолвилось
    resolved_at: datetime | None = None
    asset: SurfaceAssetRef | None = None  # уже есть объект-сайт с этим именем


class SurfaceOut(BaseModel):
    asset_kind: str = "site"  # site - имена из журналов сертификатов, cluster - из маршрутов кластера
    domain: str | None
    expires_at: datetime | None = None
    registrar: str = ""
    checked_at: datetime | None = None
    error: str = ""
    names: list[SurfaceNameOut]
    can_add: bool = False  # текущий пользователь - админ: может добавить имена объектами


def _surface_names(asset_id: int):
    return (select(SurfaceName).where(SurfaceName.asset_id == asset_id)
            .order_by(SurfaceName.first_seen_at.desc(), SurfaceName.name).limit(SURFACE_LIMIT))


async def _surface_out(db, asset: Asset, role: str) -> SurfaceOut:
    domain = registrable_domain(site_host(asset)) if asset.kind == "site" else None
    names = (await db.scalars(_surface_names(asset.id))).all()
    sites = await surface.sites_by_host(db, [n.name for n in names])
    st = await db.get(DomainStatus, domain) if domain else None
    out = []
    for n in names:
        dns_info = surface.dns_out(n)
        site = sites.get(n.name)
        out.append(SurfaceNameOut(
            name=n.name, first_seen_at=n.first_seen_at, last_seen_at=n.last_seen_at,
            source=n.source if n.source in ("ct", "k8s") else "ct", namespace=n.namespace or "",
            routes=[str(r) for r in (n.routes or [])][:surface.MAX_ROUTES],
            not_public=n.not_public if n.not_public in ("wildcard", "ip", "internal") else "",
            dns=SurfaceDnsOut(**dns_info) if dns_info else None, resolved_at=n.resolved_at,
            asset=SurfaceAssetRef(id=site[0], name=site[1]) if site else None))
    return SurfaceOut(asset_kind=asset.kind, domain=domain, expires_at=st.expires_at if st else None,
                      registrar=st.registrar if st else "",
                      checked_at=st.checked_at if st else None, error=st.error if st else "",
                      names=out, can_add=role == "admin")


async def _asset_or_404(db, asset_id: int) -> Asset:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return asset


@router.get("/assets/{asset_id}/surface", response_model=SurfaceOut)
async def asset_surface(asset_id: int, auth: AuthDep, db: DbDep) -> SurfaceOut:
    return await _surface_out(db, await _asset_or_404(db, asset_id), auth.user.role)


@router.post("/assets/{asset_id}/surface/resolve", response_model=SurfaceOut)
async def resolve_surface(asset_id: int, auth: OperatorDep, db: DbDep) -> SurfaceOut:
    """Резолвить имена объекта сейчас (до 500): только запросы к резолверу DNS, к именам соединений нет.
    Непубличные имена кластера (.test, .local, wildcard) не резолвятся. Не чаще раза в минуту на объект -
    отметка в app_settings, атомарно и для параллельных запросов."""
    asset = await _asset_or_404(db, asset_id)
    now = utcnow()
    stamp = now.isoformat(timespec="microseconds")
    claimed = await db.scalar(
        insert(AppSetting).values(key=f"{RESOLVE_KEY}{asset.id}", value=stamp)
        .on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stamp},
                               where=AppSetting.value < (now - RESOLVE_EVERY).isoformat(timespec="microseconds"))
        .returning(AppSetting.key))
    if claimed is None:
        await db.rollback()
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, errors.RATE_LIMITED,
                            {"Retry-After": str(int(RESOLVE_EVERY.total_seconds()))})
    names = list((await db.scalars(select(SurfaceName.name).where(SurfaceName.asset_id == asset.id,
                                                                  SurfaceName.not_public == "")
                                   .order_by(SurfaceName.first_seen_at.desc(), SurfaceName.name)
                                   .limit(SURFACE_LIMIT))).all())
    await db.commit()  # отметка сохранена; DNS (до минуты) идет без открытой транзакции
    got = await surface.resolve_all(names)
    if got:
        done = utcnow()
        rows = (await db.scalars(select(SurfaceName).where(SurfaceName.asset_id == asset.id,
                                                           SurfaceName.name.in_(list(got))))).all()
        for row in rows:
            surface.apply(row, got[row.name], done)
        await db.commit()
    return await _surface_out(db, asset, auth.user.role)


class SurfaceAddIn(BaseModel):
    names: list[Annotated[str, Field(max_length=255)]] = Field(min_length=1, max_length=ADD_MAX)
    # поставить созданным объектам стандартный внешний скан (как «Проверить сейчас»)
    scan: bool = True


class SurfaceCreated(BaseModel):
    name: str
    id: int
    # queued - скан в очереди, skipped:<код> - не поставлен (код как у POST /assets/{id}/jobs), null - не просили
    scan: str | None = None


class SurfaceSkipped(BaseModel):
    name: str
    reason: SkipReason


class SurfaceAddOut(BaseModel):
    created: list[SurfaceCreated]
    skipped: list[SurfaceSkipped]


def _surface_host(raw: str) -> targets.Parsed:
    """Имя поверхности -> цель сайта https://<имя>, как из формы. Только голое имя хоста."""
    host = targets.normalize_hostname(raw)
    if host != raw.strip().lower().rstrip("."):
        raise targets.TargetError("bad_hostname")  # схема, порт, путь, юникод - это не имя из журналов
    return targets.parse("site", f"https://{host}")


@router.post("/assets/{asset_id}/surface/add", response_model=SurfaceAddOut)
async def add_surface(asset_id: int, body: SurfaceAddIn, request: Request, auth: AdminElevatedDep,
                      db: DbDep) -> SurfaceAddOut:
    """Добавить отмеченные имена поверхности объектами-сайтами.

    Как создание сайта админом (POST /api/assets): объект одобрен его действием, поэтому - с подтверждением
    пароля, как «Разрешить проверки». Внутренней сети нет -
    имя с частным адресом пропускается (такой объект добавляют формой с галочкой внутренней сети).
    Родитель - сайт (имена из журналов сертификатов) или кластер (имена из маршрутов). Непубличное имя
    кластера (wildcard, .test, .local) не добавляется. Группа, критичность, владелец и метки - как у
    родителя. Адрес проверяется по свежему DNS."""
    parent = await _asset_or_404(db, asset_id)
    username, ip = auth.user.username, client_ip(request)
    skipped: list[SurfaceSkipped] = []
    wanted: dict[str, targets.Parsed] = {}
    # имена из списка объекта, которые не добавляются: wildcard, IP, внутренние зоны
    keys = {raw.strip().lower().rstrip(".") for raw in body.names}
    hidden = set(await db.scalars(select(SurfaceName.name).where(
        SurfaceName.asset_id == parent.id, SurfaceName.name.in_(list(keys)), SurfaceName.not_public != "")))
    routes: dict[str, list[str]] = {}
    for raw in body.names:
        key = raw.strip().lower().rstrip(".")
        if key in hidden:
            if all(x.name != key for x in skipped):
                skipped.append(SurfaceSkipped(name=key, reason="not_public"))
            continue
        try:
            parsed = _surface_host(raw)
        except targets.TargetError:
            skipped.append(SurfaceSkipped(name=fmt.field(raw, 255), reason="invalid"))
            continue
        wanted.setdefault(parsed.host or "", parsed)
    known: set[str] = set()
    if wanted:
        for name, refs in (await db.execute(select(SurfaceName.name, SurfaceName.routes).where(
                SurfaceName.asset_id == parent.id, SurfaceName.name.in_(list(wanted))))).all():
            known.add(name)
            routes[name] = [str(r) for r in (refs or [])]
    sites = await surface.sites_by_host(db, wanted)
    checks: list[tuple[str, targets.Parsed]] = []
    for name, parsed in wanted.items():
        if name not in known:
            skipped.append(SurfaceSkipped(name=name, reason="not_in_surface"))
        elif name in sites:
            skipped.append(SurfaceSkipped(name=name, reason="exists"))
        else:
            checks.append((name, parsed))

    sem = asyncio.Semaphore(ADD_DNS_CONCURRENCY)

    async def address_problem(parsed: targets.Parsed) -> str:
        async with sem:
            resolved = await scan_approval.addresses(parsed)  # свежий DNS, как у формы добавления
        if scope.is_forbidden(parsed, resolved):
            return "forbidden"
        if scope.is_internal(parsed, resolved):
            return "internal"
        return "" if resolved else "no_address"

    problems = await asyncio.gather(*(address_problem(p) for _, p in checks))
    ready: list[tuple[str, targets.Parsed]] = []
    for (name, parsed), problem in zip(checks, problems, strict=True):
        if problem:
            skipped.append(SurfaceSkipped(name=name, reason=problem))
        else:
            ready.append((name, parsed))

    made: list[Asset] = []
    if ready:
        await asset_groups.lock_membership(db)
        # группа родителя - как сейчас (после блокировки ее уже не удалят до конца транзакции)
        group_id = await db.scalar(select(Asset.group_id).where(Asset.id == parent.id))
        cluster = parent.kind == "cluster"
        for name, parsed in ready:
            if cluster:
                via = ", ".join(routes.get(name, [])[:surface.MAX_ROUTES])
                note = f"Добавлен из маршрутов кластера {parent.name}" + (f": {via}" if via else "")
            else:
                note = f"Добавлен из журналов сертификатов сайта {parent.name}"
            asset = Asset(name=name[:128], kind="site", target=parsed.target, criticality=parent.criticality,
                          group_id=group_id, tags=list(parent.tags or []), owner=parent.owner, notes=note,
                          verify_token=secrets.token_urlsafe(24), created_by=username)
            scan_approval.approve(asset, username, False)
            try:
                async with db.begin_nested():
                    db.add(asset)
                    await db.flush()
            except IntegrityError:
                skipped.append(SurfaceSkipped(name=name, reason="exists"))  # добавили параллельно
                continue
            made.append(asset)
        if made:
            await threshold.recompute(db, [a.id for a in made])  # порог группы или общий
            origin = selfcheck.audit_target(parent)
            found_in = "cluster routes of" if cluster else "certificate logs of"
            for a in made:
                label = selfcheck.audit_target(a)
                audit.stage(db, username, "asset_create", label, f"{found_in} {origin}", ip)
                audit.stage(db, username, "asset_scan_approve", label, "create", ip)
        await db.commit()

    scans: dict[int, str] = {}
    if body.scan and made:
        rules = await jobs.load_rules(db)
        for a in made:
            # тот же путь, что «Проверить сейчас»: область по свежему DNS, пауза, одна активная задача
            try:
                async with db.begin_nested():
                    job_id = await jobs.enqueue(db, a, "external", "standard", username, rules=rules)
            except jobs.JobError as exc:
                scans[a.id] = f"skipped:{exc.code}"
                continue
            scans[a.id] = "queued"
            audit.stage(db, username, "job_create", f"{a.kind}:{a.target}", f"external/standard #{job_id}", ip)
        await db.commit()
    return SurfaceAddOut(
        created=[SurfaceCreated(name=a.name, id=a.id, scan=scans.get(a.id) if body.scan else None) for a in made],
        skipped=skipped)

