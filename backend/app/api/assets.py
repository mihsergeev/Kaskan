"""Группы и активы, допуск к активным проверкам, подтверждение владения."""

import asyncio
import secrets

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import any_, case, delete, func, literal, select, update
from sqlalchemy.dialects.postgresql import distinct_on, insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app import (
    asset_facts,
    asset_groups,
    audit,
    errors,
    jobs,
    scan_approval,
    scope,
    selfcheck,
    targets,
    threshold,
    verify,
    vuln_overview,
)
from app.api.vulns import like_term
from app.clientip import client_ip
from app.deps import AdminDep, AdminElevatedDep, AuthDep, DbDep, OperatorDep
from app.models import Asset, AssetGroup, ClusterAccess, Finding, HostConnection, Job
from app.schemas import (
    ActiveTestsIn,
    AssetBulkIn,
    AssetBulkOut,
    AssetIn,
    AssetOut,
    AssetPatch,
    AssetShowOut,
    AssetVulnOut,
    GroupIn,
    GroupOut,
    GroupPatch,
    ScanApprovalIn,
    ScopeCheckOut,
    ShowValueOut,
    TargetCheckIn,
    TargetCheckOut,
    TargetCheckResult,
    VerifyIn,
    VerifyInfo,
)
from app.sessions import Auth, utcnow

router = APIRouter(tags=["assets"])


# ---------------------------------------------------------------- группы
@router.get("/groups", response_model=list[GroupOut])
async def list_groups(_: AuthDep, db: DbDep) -> list[GroupOut]:
    rows = await db.execute(
        select(AssetGroup, func.count(Asset.id))
        .outerjoin(Asset, Asset.group_id == AssetGroup.id)
        .group_by(AssetGroup.id).order_by(AssetGroup.name)
    )
    # по вкладкам списка объектов: объект самой панели - отдельная вкладка
    tab = case((Asset.system == "panel", literal("panel")), else_=Asset.kind)
    by_kind: dict[int, dict[str, int]] = {}
    for group_id, kind, n in await db.execute(
        select(Asset.group_id, tab, func.count()).where(Asset.group_id.is_not(None)).group_by(Asset.group_id, tab)
    ):
        by_kind.setdefault(group_id, {})[kind] = n
    now = utcnow()
    return [
        GroupOut(id=g.id, name=g.name, description=g.description, parent_id=g.parent_id, asset_count=n,
                 kind_counts=by_kind.get(g.id, {}), show=group_show(g, now))
        for g, n in rows.all()
    ]


def group_show(g: AssetGroup, now) -> ShowValueOut | None:
    """Свое значение порога группы, если оно действует (истекшее - как нет)."""
    if g.show_level not in threshold.LEVELS or (g.show_until is not None and g.show_until <= now):
        return None
    return ShowValueOut(level=g.show_level, until=g.show_until, reason=g.show_reason, by=g.show_by, at=g.show_at)


@router.post("/groups", response_model=GroupOut, status_code=status.HTTP_201_CREATED)
async def create_group(body: GroupIn, request: Request, auth: OperatorDep, db: DbDep) -> GroupOut:
    await asset_groups.lock_membership(db)
    await _check_group(db, body.parent_id)
    group = AssetGroup(name=body.name.strip(), description=body.description.strip(), parent_id=body.parent_id)
    db.add(group)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail(errors.GROUP_EXISTS, status.HTTP_409_CONFLICT) from None
    result = GroupOut.model_validate(group)
    await audit.record(db, auth.user.username, "group_create", result.name, ip=client_ip(request))
    return result


@router.patch("/groups/{group_id}", response_model=GroupOut)
async def update_group(group_id: int, body: GroupPatch, request: Request, auth: OperatorDep, db: DbDep) -> GroupOut:
    await asset_groups.lock_membership(db)
    group = await db.get(AssetGroup, group_id)
    if group is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if "parent_id" in body.model_fields_set and body.parent_id != group.parent_id:
        await _check_group(db, body.parent_id)
        if body.parent_id is not None:
            tree = asset_groups.subtree(group_id)
            if await db.scalar(select(tree.c.id).where(tree.c.id == body.parent_id)) is not None:
                raise errors.fail(errors.GROUP_CYCLE, status.HTTP_409_CONFLICT)
        group.parent_id = body.parent_id
        # порог показа наследуется по дереву: у объектов поддерева мог смениться источник
        await db.flush()
        await threshold.recompute(db, await threshold.subtree_assets(db, group_id))
    if body.name is not None:
        group.name = body.name.strip()
    if body.description is not None:
        group.description = body.description.strip()
    try:
        count = await db.scalar(select(func.count()).select_from(Asset).where(Asset.group_id == group_id))
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail(errors.GROUP_EXISTS, status.HTTP_409_CONFLICT) from None
    result = GroupOut.model_validate(group)
    result.asset_count = count or 0
    result.show = group_show(group, utcnow())
    await audit.record(db, auth.user.username, "group_update", result.name, ip=client_ip(request))
    return result


@router.delete("/groups/{group_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_group(group_id: int, request: Request, auth: OperatorDep, db: DbDep) -> None:
    await asset_groups.lock_membership(db)
    group = await db.get(AssetGroup, group_id)
    if group is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    name = group.name
    moved = await threshold.subtree_assets(db, group_id)
    await db.execute(update(AssetGroup).where(AssetGroup.parent_id == group_id).values(parent_id=group.parent_id))
    await db.execute(update(Asset).where(Asset.group_id == group_id).values(group_id=group.parent_id))
    await db.delete(group)
    await db.flush()
    # порог показа группы больше не действует на ее объекты и подгруппы
    await threshold.recompute(db, moved)
    await db.commit()
    await audit.record(db, auth.user.username, "group_delete", name, ip=client_ip(request))


# ---------------------------------------------------------------- активы
def scope_hint(asset: Asset, rules: scope.Rules) -> str:
    """Допуск к активным проверкам без DNS - для метки в шапке и списке.

    Для имени адреса неизвестны: окончательно решает проверка при запуске по свежему DNS."""
    try:
        parsed = targets.parse_asset(asset)
    except targets.TargetError:
        return "none"
    # подтверждение владения - с его сроком (verify.VERIFY_TTL), как при запуске скана (jobs)
    verified = verify.is_verified(asset)
    if parsed.host is not None and parsed.ip is None:
        if asset.scan_approved:
            return "approved"
        if rules.covers_host(parsed.host):
            return "rule"
        return "verified" if verified else "none"
    decision = scope.decide(parsed, "standard", verified, rules, approved=asset.scan_approved,
                            allow_internal=asset.allow_internal)
    if not decision.allowed:
        return "none"
    if asset.scan_approved:
        return "approved"
    covered = (rules.covers_network(parsed.network) if parsed.network is not None
               else parsed.ip is not None and rules.covers_ip(parsed.ip))
    return "rule" if covered else "verified"


def _internal(asset: Asset) -> bool:
    try:
        return scope.is_internal(targets.parse_asset(asset))
    except targets.TargetError:
        return False


def asset_show(r: threshold.Resolved) -> AssetShowOut:
    cur, inh = r.current, r.inherited
    return AssetShowOut(level=cur.level, source=cur.source, until=cur.until, reason=cur.reason, by=cur.by, at=cur.at,
                        group_id=cur.group_id, group_name=cur.group_name, inherited=inh.level,
                        inherited_source=inh.source, inherited_group_name=inh.group_name,
                        inherited_until=inh.until)


async def _out(db: AsyncSession, assets: list[Asset]) -> list[AssetOut]:
    rules = await jobs.load_rules(db)
    now = utcnow()
    cfg = await threshold.load_settings(db)
    groups = await threshold.load_groups(db)
    ids = [a.id for a in assets]
    last: dict[int, tuple[str, str, str]] = {}
    if ids:
        rows = await db.execute(
            select(Job.asset_id, Job.status, Job.kind, Job.profile).where(Job.asset_id.in_(ids))
            .ext(distinct_on(Job.asset_id)).order_by(Job.asset_id, Job.id.desc())
        )
        last = {asset_id: (state, kind, profile) for asset_id, state, kind, profile in rows}
    counts: dict[int, dict[str, int]] = {}
    pkg_counts: dict[int, dict[str, int]] = {}
    muted: dict[int, int] = {}
    if ids:
        # уязвимости пакетов считаются отдельно, по приоритетам: на сервере с
        # ядром Linux их тысячи, и в общих счетчиках они заслонили бы остальное.
        # Скрытое порогом показа или паузой в счетчики не входит, а считается отдельно.
        # условие видимости считается один раз на находку: группа по нему, а не два фильтра счетчиков
        hidden = threshold.hidden(now).label("hidden")
        rows = await db.execute(
            select(Finding.asset_id, Finding.source, Finding.severity, Finding.priority, hidden, func.count())
            .where(Finding.asset_id.in_(ids), Finding.status == "open")
            .group_by(Finding.asset_id, Finding.source, Finding.severity, Finding.priority, hidden)
        )
        for asset_id, source, sev, prio, is_hidden, n in rows.all():
            if is_hidden:
                muted[asset_id] = muted.get(asset_id, 0) + n
                continue
            if source in ("pkg", "image"):
                bucket = pkg_counts.setdefault(asset_id, {})
                bucket[prio or "P4"] = bucket.get(prio or "P4", 0) + n
            else:
                bucket = counts.setdefault(asset_id, {})
                bucket[sev] = bucket.get(sev, 0) + n
    facts = await asset_facts.load(db, assets)
    vuln = await vuln_overview.asset_counts(db, assets, now)
    out = []
    for a in assets:
        item = AssetOut.model_validate(a)
        item.facts = facts[a.id]
        item.scope_hint = scope_hint(a, rules)
        item.internal = _internal(a)
        if a.id in last:
            item.last_job_status, item.last_job_kind, item.last_job_profile = last[a.id]
        item.findings = counts.get(a.id, {})
        item.packages = pkg_counts.get(a.id, {})
        item.muted_open = muted.get(a.id, 0)
        item.vuln = AssetVulnOut(**vuln[a.id]) if a.id in vuln else None
        item.show = asset_show(threshold.resolve_asset(a, groups, cfg, now))
        out.append(item)
    return out


async def _get(db: AsyncSession, asset_id: int, *, lock: bool = False) -> Asset:
    """lock - строка объекта FOR UPDATE до конца транзакции: изменение объекта не должно разойтись с
    параллельным решением админа (одобрение, DAST, доступ к кластеру берут ту же блокировку)."""
    asset = await db.get(Asset, asset_id, with_for_update=lock or None, populate_existing=lock)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return asset


async def _check_group(db: AsyncSession, group_id: int | None) -> None:
    if group_id is not None and await db.get(AssetGroup, group_id) is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND, "group")


async def _group_for_asset(
    db: AsyncSession, group_id: int | None, group_name: str | None,
) -> tuple[int | None, str | None]:
    """Resolve membership under its lock and report the name only when inserted."""
    if group_name is None:
        await _check_group(db, group_id)
        return group_id, None
    inserted = await db.scalar(
        insert(AssetGroup).values(name=group_name)
        .on_conflict_do_nothing(index_elements=[AssetGroup.name]).returning(AssetGroup.id)
    )
    if inserted is not None:
        return inserted, group_name
    existing = await db.execute(select(AssetGroup.id).where(AssetGroup.name == group_name))
    return existing.scalar_one(), None


def _parse(kind: str, raw: str) -> targets.Parsed:
    try:
        return targets.parse(kind, raw)
    except targets.TargetError as exc:
        raise errors.fail(errors.BAD_TARGET, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None


def _parse_asset(asset: Asset) -> targets.Parsed:
    """Сохраненная цель, которую разбор больше не принимает (правила разбора стали строже), - 422, а не 500."""
    try:
        return targets.parse_asset(asset)
    except targets.TargetError as exc:
        raise errors.fail(errors.BAD_TARGET, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None


def _approval(auth: Auth, allow_internal: bool | None) -> bool:
    """Выдает ли запрос разрешение активных проверок (при создании объекта или смене его цели).

    Разрешение выдает только админ и, как кнопка «Разрешить проверки», с подтверждением пароля: угнанной
    сессии админа мало, чтобы открыть сканирование произвольной цели или внутренней сети. Без свежего
    подтверждения - elevation_required: интерфейс спросит пароль и повторит запрос. Объект оператора
    ждет решения админа. (Токенам API запись объектов закрыта, app/tokens.py.)"""
    if auth.user.role != "admin":
        if allow_internal:
            # разрешает активные проверки только админ: объект оператора ждет его решения
            raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
        return False
    if not auth.elevated():
        raise errors.fail(errors.ELEVATION_REQUIRED, status.HTTP_403_FORBIDDEN)
    return True


@router.get("/assets", response_model=list[AssetOut])
async def list_assets(
    _: AuthDep, db: DbDep,
    q: str | None = Query(None, max_length=100),
    kind: str | None = Query(None, max_length=16),
    group_id: int | None = None,
    tag: str | None = Query(None, max_length=32),
    ungrouped: bool = Query(False, description="Only assets without a group. Cannot be combined with group_id."),
) -> list[AssetOut]:
    if ungrouped and group_id is not None:
        raise errors.fail(errors.CONFLICT, status.HTTP_422_UNPROCESSABLE_CONTENT)
    stmt = select(Asset).order_by(Asset.name, Asset.id)
    if q and (term := like_term(q.lower())):
        like = f"%{term}%"
        stmt = stmt.where(func.lower(Asset.name).like(like) | func.lower(Asset.target).like(like))
    if kind:
        stmt = stmt.where(Asset.kind == kind)
    if group_id is not None:
        tree = asset_groups.subtree(group_id)
        stmt = stmt.where(Asset.group_id.in_(select(tree.c.id)))
    if ungrouped:
        stmt = stmt.where(Asset.group_id.is_(None))
    if tag:
        stmt = stmt.where(literal(tag) == any_(Asset.tags))
    return await _out(db, list((await db.scalars(stmt.limit(2000))).all()))


async def _allow_internal(parsed: targets.Parsed, wanted: bool | None) -> bool:
    """Внутренняя сеть сохраняется, только если цель внутренняя сейчас: иначе флаг открыл бы
    внутренние адреса имени, которое позже начнет туда указывать (DNS rebinding)."""
    return bool(wanted) and (await scan_approval.target_info(parsed)).internal


@router.post("/assets/target-check", response_model=TargetCheckOut)
async def check_targets(body: TargetCheckIn, _: AdminDep) -> TargetCheckOut:
    """Для формы добавления: какие цели во внутренней сети (имя - по свежему DNS).

    Только класс адреса, сами адреса не возвращаются."""
    sem = asyncio.Semaphore(16)

    async def one(kind: str, raw: str) -> TargetCheckResult:
        try:
            parsed = targets.parse(kind, raw)
        except targets.TargetError as exc:
            return TargetCheckResult(target="", error=str(exc))
        async with sem:
            info = await scan_approval.target_info(parsed)
        return TargetCheckResult(target=parsed.target, internal=info.internal, forbidden=info.forbidden)

    return TargetCheckOut(items=list(await asyncio.gather(*(one(i.kind, i.target) for i in body.items))))


@router.post("/assets", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
async def create_asset(body: AssetIn, request: Request, auth: OperatorDep, db: DbDep) -> AssetOut:
    parsed = _parse(body.kind, body.target)
    approve = _approval(auth, body.allow_internal)
    if body.group_id is not None and body.group_name is not None:
        raise errors.fail(errors.CONFLICT, status.HTTP_422_UNPROCESSABLE_CONTENT)
    group_id, created_group = None, None
    if body.group_id is not None or body.group_name is not None:
        await asset_groups.lock_membership(db)
        group_id, created_group = await _group_for_asset(db, body.group_id, body.group_name)
    asset = Asset(
        name=body.name.strip(), kind=body.kind, target=parsed.target, criticality=body.criticality,
        group_id=group_id, tags=sorted(set(body.tags)), owner=body.owner.strip(), notes=body.notes,
        verify_token=secrets.token_urlsafe(24), created_by=auth.user.username,
    )
    if approve:
        # объект админа (с подтверждением пароля) одобрен сразу; внутренняя сеть - только по его явной галочке
        scan_approval.approve(asset, auth.user.username, await _allow_internal(parsed, body.allow_internal))
    db.add(asset)
    try:
        await db.flush()
        await threshold.recompute(db, [asset.id])  # порог группы или общий
        await db.commit()
    except IntegrityError:
        await db.rollback()
        existing_id = await db.scalar(select(Asset.id).where(Asset.kind == body.kind, Asset.target == parsed.target))
        headers = {"X-Kaskan-Existing-Asset-Id": str(existing_id)} if existing_id is not None else None
        raise HTTPException(status.HTTP_409_CONFLICT, errors.ASSET_EXISTS, headers) from None
    ip = client_ip(request)
    if created_group is not None:
        await audit.record(db, auth.user.username, "group_create", created_group, ip=ip)
    await audit.record(db, auth.user.username, "asset_create", selfcheck.audit_target(asset), ip=ip)
    if asset.scan_approved:
        await audit.record(db, auth.user.username, "asset_scan_approve", selfcheck.audit_target(asset),
                           ", ".join(filter(None, ["create", scan_approval.describe(asset)])), ip)
    await db.refresh(asset)
    return (await _out(db, [asset]))[0]


@router.get("/assets/{asset_id}", response_model=AssetOut)
async def get_asset(asset_id: int, _: AuthDep, db: DbDep) -> AssetOut:
    return (await _out(db, [await _get(db, asset_id)]))[0]


@router.patch("/assets/{asset_id}", response_model=AssetOut)
async def update_asset(asset_id: int, body: AssetPatch, request: Request, auth: OperatorDep, db: DbDep) -> AssetOut:
    if body.group_name is not None and (body.clear_group or body.group_id is not None):
        raise errors.fail(errors.CONFLICT, status.HTTP_422_UNPROCESSABLE_CONTENT)
    assign_group = body.clear_group or body.group_id is not None or body.group_name is not None
    if body.allow_internal and auth.user.role != "admin":
        raise errors.fail(errors.FORBIDDEN, status.HTTP_403_FORBIDDEN)
    if assign_group:
        await asset_groups.lock_membership(db)
    # Строка объекта - FOR UPDATE: без блокировки смена цели A -> B, прочитавшая объект до одобрения
    # админом (approve_scans держит ту же блокировку), не видела одобрения, не снимала его и переносила
    # на цель B.
    asset = await _get(db, asset_id, lock=True)
    parsed = _parse(asset.kind, body.target) if body.target is not None else None
    if asset.system and parsed is not None and parsed.target != asset.target:
        # адрес объекта самой панели зарезервирован (app/selfcheck): по нему ничего не сканируется
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    retarget = parsed is not None and parsed.target != asset.target
    # до изменений: без подтверждения пароля админ получает elevation_required и повторяет запрос
    approve = _approval(auth, body.allow_internal) if retarget else False
    group_id, created_group = None, None
    approval: str | None = None
    active_off = ""
    if assign_group and not body.clear_group:
        group_id, created_group = await _group_for_asset(db, body.group_id, body.group_name)
    changed: list[str] = []
    if retarget:
        # Токен кластера и подключения сервера выданы под старый адрес: с новой
        # целью они ушли бы на другой сервер (оператор мог бы так увести токен
        # кластера, который задает только админ). Настраиваются заново.
        await db.execute(delete(ClusterAccess).where(ClusterAccess.asset_id == asset.id))
        await db.execute(update(HostConnection)
                         .where(HostConnection.asset_id == asset.id,
                                HostConnection.status.in_(("pending", "active")))
                         .values(status="revoked", enroll_token_hash=None, agent_token_hash=None))
        asset.target = parsed.target
        # новая цель - новое подтверждение владения
        asset.verified_method, asset.verified_at = "", None
        asset.verify_token = secrets.token_urlsafe(24)
        changed.append("target")
        # активные проверки (DAST) включали для старого адреса: для нового их включают заново
        active_off = scan_approval.disable_active(asset)
        # разрешение выдано под старый адрес: смена адреса админом (с подтверждением пароля) - новое
        # разрешение, оператором или токеном - объект снова ждет решения админа
        if approve:
            scan_approval.approve(asset, auth.user.username, await _allow_internal(parsed, body.allow_internal))
            approval = "asset_scan_approve"
        elif asset.scan_approved:
            scan_approval.revoke(asset)
            approval = "asset_scan_revoke"
    if assign_group:
        asset.group_id = group_id
        changed.append("group")
    for field in ("name", "criticality", "owner", "notes"):
        value = getattr(body, field)
        if value is not None:
            setattr(asset, field, value.strip() if field in ("name", "owner") else value)
            changed.append(field)
    if body.tags is not None:
        asset.tags = sorted(set(body.tags))
        changed.append("tags")
    asset.updated_at = utcnow()
    try:
        await db.flush()
        if assign_group:
            await threshold.recompute(db, [asset.id])  # порог показа новой группы
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise errors.fail(errors.ASSET_EXISTS, status.HTTP_409_CONFLICT) from None
    ip = client_ip(request)
    if created_group is not None:
        await audit.record(db, auth.user.username, "group_create", created_group, ip=ip)
    await audit.record(db, auth.user.username, "asset_update", selfcheck.audit_target(asset), ",".join(changed), ip)
    if approval is not None:
        await audit.record(db, auth.user.username, approval, selfcheck.audit_target(asset),
                           ", ".join(filter(None, ["target changed", scan_approval.describe(asset)])), ip)
    if active_off:
        await audit.record(db, auth.user.username, "asset_active_tests_off", selfcheck.audit_target(asset),
                           f"target changed, {active_off}", ip)
    await db.refresh(asset)
    return (await _out(db, [asset]))[0]


@router.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> None:
    asset = await _get(db, asset_id, lock=True)
    if asset.system:
        # объект самой панели создает бэкенд, и он вернулся бы при следующем старте
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    label = selfcheck.audit_target(asset)
    await db.delete(asset)  # задачи и расписания удаляются каскадом, сканер получит «стоп» на пульсе
    await db.commit()
    await audit.record(db, auth.user.username, "asset_delete", label, ip=client_ip(request))


@router.post("/assets/bulk", response_model=AssetBulkOut)
async def bulk_assets(body: AssetBulkIn, request: Request, auth: OperatorDep, db: DbDep) -> AssetBulkOut:
    """Удалить или перенести в группу несколько объектов одной транзакцией.

    Все или ничего: если хоть одного объекта нет, запрос отклоняется целиком (404 со списком).
    Журнал - по записи на объект, как у одиночных операций, в той же транзакции."""
    if body.action == "move":
        await asset_groups.lock_membership(db)
        await _check_group(db, body.group_id)
    rows = (await db.execute(
        select(Asset.id, Asset.kind, Asset.target, Asset.group_id, Asset.system)
        .where(Asset.id.in_(body.ids)).order_by(Asset.id).with_for_update()
    )).all()
    missing = sorted(set(body.ids) - {row.id for row in rows})
    if missing:
        await db.rollback()
        raise HTTPException(status.HTTP_404_NOT_FOUND, {"code": errors.NOT_FOUND, "reason": "assets", "ids": missing})
    system = [row.id for row in rows if row.system]
    if body.action == "delete" and system:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, {"code": errors.SYSTEM_ASSET, "reason": "assets", "ids": system})
    ip, username = client_ip(request), auth.user.username
    if body.action == "delete":
        affected = rows
        # задачи и расписания удаляются каскадом, сканер получит «стоп» на пульсе
        await db.execute(delete(Asset).where(Asset.id.in_(body.ids)))
        for row in affected:
            audit.stage(db, username, "asset_delete", selfcheck.audit_target(row), ip=ip)
    else:
        affected = [row for row in rows if row.group_id != body.group_id]
        if affected:
            await db.execute(update(Asset).where(Asset.id.in_([row.id for row in affected]))
                             .values(group_id=body.group_id, updated_at=utcnow()))
            await threshold.recompute(db, [row.id for row in affected])  # порог показа новой группы
        for row in affected:
            audit.stage(db, username, "asset_update", selfcheck.audit_target(row), "group", ip)
    await db.commit()
    return AssetBulkOut(affected=len(affected))


def _verify_info(asset: Asset, parsed: targets.Parsed) -> VerifyInfo:
    dns_name = parsed.host if parsed.host is not None and parsed.ip is None else None
    urls: list[str] = []
    if parsed.host is not None:
        shown = f"[{parsed.host}]" if ":" in parsed.host else parsed.host
        if parsed.scheme:
            port = "" if parsed.port in (80, 443) else f":{parsed.port}"
            urls = [f"{parsed.scheme}://{shown}{port}{verify.WELL_KNOWN}"]
        else:
            urls = [f"https://{shown}{verify.WELL_KNOWN}", f"http://{shown}{verify.WELL_KNOWN}"]
    return VerifyInfo(token=asset.verify_token, dns_name=dns_name,
                      dns_value=f"kaskan-verify={asset.verify_token}", http_urls=urls)


# ---------------------------------------------------------------- разрешение активных проверок
@router.post("/assets/{asset_id}/scan-approval", response_model=AssetOut)
async def approve_scans(asset_id: int, body: ScanApprovalIn, request: Request, auth: AdminElevatedDep,
                        db: DbDep) -> AssetOut:
    """Разрешить активные проверки объекта (и его внутреннюю сеть, если цель внутренняя)."""
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.system:
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    parsed = _parse_asset(asset)
    scan_approval.approve(asset, auth.user.username, await _allow_internal(parsed, body.allow_internal))
    await db.commit()
    await audit.record(db, auth.user.username, "asset_scan_approve", selfcheck.audit_target(asset),
                       scan_approval.describe(asset), client_ip(request))
    await db.refresh(asset)
    return (await _out(db, [asset]))[0]


@router.delete("/assets/{asset_id}/scan-approval", response_model=AssetOut)
async def revoke_scans(asset_id: int, request: Request, auth: AdminDep, db: DbDep) -> AssetOut:
    """Снять разрешение: остаются пассивные проверки (и ручные правила, если они покрывают цель)."""
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.scan_approved:
        detail = ", ".join(filter(None, [scan_approval.describe(asset), f"approved by {asset.scan_approved_by}"]))
        scan_approval.revoke(asset)
        # активные проверки (DAST) держатся на одобрении: снято одобрение - выключены и они
        active_off = scan_approval.disable_active(asset)
        if scope_hint(asset, await jobs.load_rules(db)) == "none":
            # активная проверка, выданная по снятому разрешению, не доходит до конца (глубокий
            # скан - часы): сканер получит «стоп» на пульсе. Ожидающие отсеет выдача сканеру
            await db.execute(update(Job).where(Job.asset_id == asset.id, Job.status == "running",
                                               Job.profile != "passive").values(cancel_requested=True))
        await db.commit()
        await audit.record(db, auth.user.username, "asset_scan_revoke", selfcheck.audit_target(asset), detail,
                           client_ip(request))
        if active_off:
            await audit.record(db, auth.user.username, "asset_active_tests_off", selfcheck.audit_target(asset),
                               f"approval revoked, {active_off}", client_ip(request))
        await db.refresh(asset)
    return (await _out(db, [asset]))[0]


@router.post("/assets/{asset_id}/active-tests", response_model=AssetOut)
async def set_active_tests(asset_id: int, body: ActiveTestsIn, request: Request, auth: AdminDep,
                           db: DbDep) -> AssetOut:
    """Включить или выключить активные проверки веб-приложения (DAST) объекта.

    Включить можно у сайта и сервера, которые одобрены или чье владение подтверждено; выключить - всегда.
    Повтор того же состояния ничего не меняет и в журнал не пишется. Включение (запросы с
    пейлоадами к цели) - с подтверждением пароля, выключение - без."""
    if body.enabled and not auth.elevated():
        raise errors.fail(errors.ELEVATION_REQUIRED, status.HTTP_403_FORBIDDEN)
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    action, detail = "", ""
    if body.enabled:
        why = scan_approval.active_denial(asset)
        if why == "system_asset":
            raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
        if why == "kind_not_supported":
            raise errors.fail(errors.ACTIVE_TESTS_DENIED, status.HTTP_400_BAD_REQUEST, why)
        if why:
            raise errors.fail(errors.ACTIVE_TESTS_DENIED, status.HTTP_409_CONFLICT, why)
        if not asset.active_tests:
            scan_approval.enable_active(asset, auth.user.username)
            action = "asset_active_tests_on"
            detail = "approved" if asset.scan_approved else f"verified {asset.verified_method}".strip()
    else:
        detail = scan_approval.disable_active(asset)
        action = "asset_active_tests_off" if detail else ""
    if action:
        asset.updated_at = utcnow()
        await db.commit()
        await audit.record(db, auth.user.username, action, selfcheck.audit_target(asset), detail, client_ip(request))
        await db.refresh(asset)
    return (await _out(db, [asset]))[0]


@router.get("/assets/{asset_id}/scope", response_model=ScopeCheckOut)
async def check_scope(asset_id: int, _: AuthDep, db: DbDep,
                      profile: str = Query("standard", pattern="^(passive|standard|deep)$")) -> ScopeCheckOut:
    """Можно ли сейчас проверять объект этим профилем (со свежим DNS) и как подтвердить владение."""
    asset = await _get(db, asset_id)
    try:
        parsed, decision = await jobs.decide_for(asset, profile, await jobs.load_rules(db))
    except targets.TargetError as exc:
        raise errors.fail(errors.BAD_TARGET, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    return ScopeCheckOut(profile=profile, allowed=decision.allowed, reason=decision.reason,
                         ips=decision.ips[:64], verify=_verify_info(asset, parsed))


@router.post("/assets/{asset_id}/verify", response_model=AssetOut)
async def verify_asset(asset_id: int, body: VerifyIn, request: Request, auth: OperatorDep, db: DbDep) -> AssetOut:
    asset = await _get(db, asset_id)
    parsed = _parse_asset(asset)
    if asset.kind == "network":
        raise errors.fail(errors.VERIFY_FAILED, reason="network_use_scope")
    checked_target, checked_token = asset.target, asset.verify_token
    try:
        if body.method == "dns":
            await verify.verify_dns(parsed, checked_token)
        else:
            await verify.verify_http(parsed, checked_token)
    except verify.VerifyError as exc:
        await audit.record(db, auth.user.username, "asset_verify_fail", selfcheck.audit_target(asset),
                           f"{body.method}:{exc}", client_ip(request))
        raise errors.fail(errors.VERIFY_FAILED, reason=str(exc)) from None
    # Проверка шла секунды (DNS, HTTP): за это время цель могли сменить. Подтверждение
    # относится к проверенной цели, на новую его переносить нельзя.
    asset = await db.get(Asset, asset_id, with_for_update=True, populate_existing=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.target != checked_target or asset.verify_token != checked_token:
        await db.rollback()
        raise errors.fail(errors.VERIFY_FAILED, reason="target_changed")
    asset.verified_method, asset.verified_at = body.method, utcnow()
    await db.commit()
    await audit.record(db, auth.user.username, "asset_verify", selfcheck.audit_target(asset), body.method,
                       client_ip(request))
    await db.refresh(asset)
    return (await _out(db, [asset]))[0]
