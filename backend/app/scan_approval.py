"""Разрешение активных проверок объекта и однократный перенос из правил области.

Разрешение - свойство объекта (Asset.scan_approved, allow_internal): его выдает
администратор (при создании объекта - сразу), снимает тоже он, а при удалении
объекта оно исчезает вместе с ним. Само решение по адресам - app/scope.py.

Активные проверки веб-приложения (DAST, Asset.active_tests) - отдельное включение поверх
разрешения: только у сайта и сервера, одобренного или с подтвержденным владением; снятие
одобрения и смена адреса их выключают.

migrate() один раз после обновления переносит в объекты то, что раньше давали
правила области: объект, который сейчас проходит проверку стандартного профиля,
становится одобренным (с внутренней сетью, если у него есть частные адреса), а
правила, автоматически созданные под цель одного объекта, удаляются, если без них
ничего из разрешенного не становится запрещенным. Остальные правила остаются.
"""

import asyncio
import ipaddress
import logging
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import scope, targets, verify
from app.models import AppSetting, Asset, AuditLog, ScopeRule
from app.sessions import utcnow

log = logging.getLogger("kaskan.scan_approval")

MIGRATED_KEY = "scan_approval_migrated"
SYSTEM = "system"


def narrowest_rule(parsed: targets.Parsed) -> tuple[str, str]:
    """Самое узкое правило для цели: подсеть, один адрес или имя (как правило «добавить в область»)."""
    if parsed.network is not None:
        return "cidr", str(parsed.network)
    if parsed.ip is not None:
        return "cidr", str(ipaddress.ip_network(parsed.ip))
    if parsed.host:
        return "domain", parsed.host
    raise ValueError("bad_target")


async def addresses(parsed: targets.Parsed) -> list[scope.IPAddress]:
    """Адреса имени по свежему DNS; для IP и подсети - пусто (класс виден без DNS)."""
    if parsed.host is not None and parsed.ip is None:
        return await verify.resolve(parsed.host)
    return []


@dataclass
class TargetInfo:
    internal: bool
    forbidden: bool


async def target_info(parsed: targets.Parsed) -> TargetInfo:
    resolved = await addresses(parsed)
    return TargetInfo(scope.is_internal(parsed, resolved), scope.is_forbidden(parsed, resolved))


def approve(asset: Asset, username: str, allow_internal: bool) -> None:
    asset.scan_approved = True
    asset.scan_approved_by = username[:64]
    asset.scan_approved_at = utcnow()
    asset.allow_internal = allow_internal


def revoke(asset: Asset) -> None:
    asset.scan_approved, asset.allow_internal = False, False
    asset.scan_approved_by, asset.scan_approved_at = "", None


def describe(asset: Asset) -> str:
    return "internal" if asset.allow_internal else ""


# ---------------------------------------------------------------- активные проверки (DAST)
ACTIVE_KINDS = ("site", "host")


def active_denial(asset: Asset) -> str:
    """Почему активные проверки объекта нельзя включить; "" - можно.

    kind_not_supported - не сайт и не сервер (подсеть, кластер), system_asset - объект самой панели,
    not_approved - объект не одобрен и владение не подтверждено."""
    if asset.system:
        return "system_asset"
    if asset.kind not in ACTIVE_KINDS:
        return "kind_not_supported"
    if not (asset.scan_approved or verify.is_verified(asset)):
        return "not_approved"
    return ""


def active_allowed(asset: Asset) -> bool:
    """Включены и сейчас действуют: включены админом и объект по-прежнему имеет право на активный скан."""
    return bool(asset.active_tests) and not active_denial(asset)


def enable_active(asset: Asset, username: str) -> None:
    asset.active_tests = True
    asset.active_tests_by = username[:64]
    asset.active_tests_at = utcnow()


def disable_active(asset: Asset) -> str:
    """Выключить. Возвращает подробность для журнала ("" - и так были выключены)."""
    if not asset.active_tests:
        return ""
    detail = f"enabled by {asset.active_tests_by}"
    asset.active_tests, asset.active_tests_by, asset.active_tests_at = False, "", None
    return detail


# ---------------------------------------------------------------- перенос из правил области
@dataclass
class _Item:
    asset: Asset
    parsed: targets.Parsed
    resolved: list
    unresolved: bool
    allowed_before: bool


def _decide(item: _Item, rules: scope.Rules) -> bool:
    a = item.asset
    return scope.decide(item.parsed, "standard", verify.is_verified(a), rules, item.resolved,
                        approved=a.scan_approved, allow_internal=a.allow_internal).allowed


async def migrate(db: AsyncSession) -> dict | None:
    """Однократный перенос. Без commit. None - уже выполнен; иначе счетчики.

    Отметка вставляется первой: второй экземпляр панели ждет на ней конца
    транзакции первого и пропускает перенос."""
    claimed = await db.scalar(insert(AppSetting).values(key=MIGRATED_KEY, value=utcnow().isoformat())
                              .on_conflict_do_nothing(index_elements=[AppSetting.key]).returning(AppSetting.key))
    if claimed is None:
        return None
    rule_rows = list((await db.scalars(select(ScopeRule).order_by(ScopeRule.id))).all())
    assets = list((await db.scalars(select(Asset).order_by(Asset.id))).all())
    rules = scope.Rules.from_rows(rule_rows)

    parsed: list[tuple[Asset, targets.Parsed]] = []
    for a in assets:
        try:
            parsed.append((a, targets.parse_asset(a)))
        except targets.TargetError:
            continue
    sem = asyncio.Semaphore(16)

    async def resolve(p: targets.Parsed) -> list:
        async with sem:
            return await addresses(p)

    resolved = await asyncio.gather(*(resolve(p) for _, p in parsed))
    items: list[_Item] = []
    for (a, p), res in zip(parsed, resolved, strict=True):
        is_name = p.host is not None and p.ip is None
        item = _Item(a, p, list(res), is_name and not res, False)
        # как решала панель до обновления: только правила и подтверждение владения (тогда - без срока
        # подтверждения, VERIFY_TTL появился позже: здесь он не применяется)
        item.allowed_before = scope.decide(p, "standard", a.verified_method in ("dns", "http"), rules,
                                           item.resolved).allowed
        items.append(item)

    approved = 0
    for item in items:
        a = item.asset
        if a.scan_approved:
            continue
        # доменное правило разрешает публичные адреса имени - ровно то же, что одобрение
        # без внутренней сети; DNS для этого не нужен
        by_domain = item.parsed.host is not None and item.parsed.ip is None and rules.covers_host(item.parsed.host)
        if not (item.allowed_before or by_domain):
            continue
        internal = item.allowed_before and scope.is_internal(item.parsed, item.resolved)
        approve(a, SYSTEM, internal)
        db.add(AuditLog(username=SYSTEM, action="asset_scan_approve", target=f"{a.kind}:{a.target}"[:255],
                        detail=("internal, " if internal else "") + "migrated from scope rules"))
        approved += 1

    # Правила, созданные под цель объекта (кнопкой или галочкой при создании):
    # значение - самое узкое правило цели, комментарий - название объекта.
    candidates: list[ScopeRule] = []
    by_key = {(r.kind, r.value): r for r in rule_rows}
    for item in items:
        try:
            kind, raw = narrowest_rule(item.parsed)
            value = scope.parse_rule(kind, raw)
        except (ValueError, targets.TargetError):
            continue
        rule = by_key.get((kind, value))
        if rule is not None and rule.note == item.asset.name[:255] and rule not in candidates:
            candidates.append(rule)

    # Имя, которое сейчас не резолвится, может потом указать в подсеть правила:
    # пока такие есть, правила CIDR не удаляем (доменные безопасны - их заменило одобрение).
    unresolved = any(item.unresolved for item in items)
    kept = list(rule_rows)
    removed: list[ScopeRule] = []
    for rule in candidates:
        if unresolved and rule.kind == "cidr":
            continue
        trial = scope.Rules.from_rows([r for r in kept if r is not rule])
        if all(_decide(item, trial) for item in items if item.allowed_before):
            kept.remove(rule)
            removed.append(rule)
    for rule in removed:
        await db.delete(rule)
        db.add(AuditLog(username=SYSTEM, action="scope_rule_delete", target=f"{rule.kind}:{rule.value}"[:255],
                        detail="moved to asset scan approval"))
    result = {"approved": approved, "rules_removed": len(removed), "unresolved": unresolved}
    if approved or removed:
        log.info("scan approval migration: %s", result)
    return result
