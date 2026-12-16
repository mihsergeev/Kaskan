"""Узлы проверки: TCP-порты серверов глазами чужого адреса.

Сканер панели ходит с адреса панели, а он часто в белом списке серверов: скан видит открытым
то, что для остальных закрыто. Узел проверки - тот же kaskan-agent в режиме probe на другой
машине (другой провайдер, другой адрес). Он ничего не слушает и команд не принимает: сам
спрашивает панель (POST /api/probe/poll), получает задание «эти порты этих адресов», делает
TCP connect с таймаутом и сдает результат (POST /api/probe/report): open - соединение
установлено, closed - RST, filtered - таймаут или ICMP «недоступен», error - сбой на узле.

Граница доступа:
- токен установки (kpe_) одноразовый, живет collector_enroll_minutes и годится только на
  /api/probe/enroll; токен узла (kpn_) - только на poll и report. В базе - хэши;
- цели выдает только панель и только из области: сервер (kind=host, не объект самой панели),
  которому разрешены активные проверки (app/scope.py, как скану панели), и только его
  публичные адреса - частные, CGNAT, loopback и прочие служебные узлу не отдаются, даже
  если объекту разрешена внутренняя сеть. Узел дополнительно сам отказывается от таких адресов;
- порты - слушающие на всех интерфейсах по последнему снимку агента и открытые по последнему
  скану портов; не больше MAX_PORTS на сервер и MAX_CHECKS на задание;
- результат принимается только по выданному заданию: чужие адреса и порты отбрасываются.

Периодичность: сервер выдается узлу, если узел его еще не проверял, прошло interval_hours
(настройка, по умолчанию 6 ч) или после проверки пришел новый снимок сервера или закончился
скан портов («Проверить снова» в карточке). Задание, которое узел не сдал за TASK_GRACE,
выдается заново.
"""

import hashlib
import ipaddress
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts, exposure, scope, targets
from app.config import get_settings
from app.models import AppSetting, Asset, HostSnapshot, Job, ProbeCheck, ProbeNode, ProbeResult
from app.sessions import utcnow

ENROLL_PREFIX = "kpe_"
NODE_PREFIX = "kpn_"
INTERVAL_SETTING = "probe_interval_hours"
DEFAULT_INTERVAL_HOURS = 6
MIN_INTERVAL_HOURS, MAX_INTERVAL_HOURS = 1, 168

# одно задание: серверов, адресов на сервер, портов на сервер, проверок всего
MAX_ASSETS = 32
MAX_IPS = 4
MAX_PORTS = 256
MAX_CHECKS = 2048
# параметры проверки для узла; узел дополнительно держит свои пределы (collector/probe.go)
TIMEOUT_MS = 3000
CONCURRENCY = 32
RATE = 50  # соединений в секунду
BUDGET_SECONDS = 300
TASK_GRACE = timedelta(seconds=BUDGET_SECONDS + 300)
# опрос чаще этого задания не получает (узел ходит раз в collector_poll_seconds)
MIN_POLL_GAP = timedelta(seconds=5)
STATES = ("open", "closed", "filtered", "error")


class ProbeError(ValueError):
    pass


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def is_public(ip: str) -> bool:
    """Публичный адрес: только такие узел проверяет (частные, CGNAT, служебные - нет)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return scope.ip_class(addr) == "public"


def clean_name(raw: str) -> str:
    return " ".join("".join(ch if ch.isprintable() else " " for ch in raw).split())[:64]


# ---------------------------------------------------------------- настройка
async def interval_hours(db: AsyncSession) -> int:
    row = await db.get(AppSetting, INTERVAL_SETTING)
    try:
        value = int(row.value) if row is not None else DEFAULT_INTERVAL_HOURS
    except ValueError:
        value = DEFAULT_INTERVAL_HOURS
    return min(max(value, MIN_INTERVAL_HOURS), MAX_INTERVAL_HOURS)


async def set_interval_hours(db: AsyncSession, hours: int) -> int:
    value = str(min(max(hours, MIN_INTERVAL_HOURS), MAX_INTERVAL_HOURS))
    stmt = insert(AppSetting).values(key=INTERVAL_SETTING, value=value)
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))
    return int(value)


# ---------------------------------------------------------------- токены
def issue_enroll_token(node: ProbeNode) -> str:
    token = new_token(ENROLL_PREFIX)
    node.enroll_token_hash = token_hash(token)
    node.enroll_expires_at = utcnow() + timedelta(minutes=get_settings().collector_enroll_minutes)
    return token


async def by_enroll_token(db: AsyncSession, token: str) -> ProbeNode | None:
    if not token.startswith(ENROLL_PREFIX) or len(token) > 100:
        return None
    node = await db.scalar(select(ProbeNode).where(ProbeNode.enroll_token_hash == token_hash(token))
                           .with_for_update())
    if node is None or node.status != "pending":
        return None
    if node.enroll_expires_at is None or node.enroll_expires_at < utcnow():
        return None
    return node


async def by_node_token(db: AsyncSession, token: str) -> ProbeNode | None:
    if not token.startswith(NODE_PREFIX) or len(token) > 100:
        return None
    node = await db.scalar(select(ProbeNode).where(ProbeNode.node_token_hash == token_hash(token))
                           .with_for_update())
    if node is None or node.status != "active":
        return None
    return node


def enroll(node: ProbeNode, hostname: str, remote_ip: str) -> str:
    """Установщик узла сообщил о себе: токен установки гаснет, выдается токен узла. Без commit."""
    now = utcnow()
    token = new_token(NODE_PREFIX)
    node.node_token_hash = token_hash(token)
    node.enroll_token_hash, node.enroll_expires_at = None, None
    node.status, node.last_error = "active", ""
    node.hostname = "".join(ch for ch in hostname if ch.isprintable())[:255]
    node.remote_ip = remote_ip[:64]
    node.installed_at = node.last_seen_at = now
    return token


# ---------------------------------------------------------------- состояние узла
@dataclass
class NodeState:
    code: str  # pending | not_installed | online | checking | late | silent | error
    tone: str  # ok | warn | bad | muted


def node_state(node: ProbeNode, now: datetime, poll: timedelta) -> NodeState:
    if node.status == "pending":
        if node.enroll_expires_at is not None and node.enroll_expires_at > now and node.enroll_token_hash:
            return NodeState("pending", "warn")
        return NodeState("not_installed", "muted")
    seen = node.last_seen_at
    if seen is None or now - seen > poll * 3:
        return NodeState("silent", "bad")
    if node.last_error and not node.last_error.startswith("partial:"):
        return NodeState("error", "bad")
    if now - seen > poll * 2:
        return NodeState("late", "warn")
    if node.task is not None:
        return NodeState("checking", "ok")
    return NodeState("online", "ok")


def poll_interval() -> timedelta:
    return timedelta(seconds=max(15, get_settings().collector_poll_seconds))


# ---------------------------------------------------------------- задания
async def _latest(db: AsyncSession, model_col, time_col, *where) -> dict[int, datetime]:
    rows = await db.execute(select(model_col, func.max(time_col)).where(*where).group_by(model_col))
    return {a: t for a, t in rows.all() if t is not None}


async def due_assets(db: AsyncSession, node: ProbeNode, now: datetime, interval: timedelta) -> list[Asset]:
    """Серверы, которые пора выдать узлу: еще не проверял, прошел интервал или после проверки
    пришел новый снимок либо закончился скан портов. Первыми - непроверенные, затем самые старые."""
    assets = (await db.scalars(select(Asset).where(Asset.kind == "host", Asset.system == "")
                               .order_by(Asset.id))).all()
    if not assets:
        return []
    checks = await _latest(db, ProbeCheck.asset_id, ProbeCheck.checked_at, ProbeCheck.node_id == node.id)
    snaps = await _latest(db, HostSnapshot.asset_id, HostSnapshot.received_at)
    scans = await _latest(db, Job.asset_id, Job.finished_at, Job.status == "succeeded",
                          Job.kind.in_(("discovery", "external")))
    due: list[tuple[datetime, int, Asset]] = []
    for a in assets:
        checked = checks.get(a.id)
        if checked is None:
            due.append((datetime.min.replace(tzinfo=now.tzinfo), a.id, a))
            continue
        fresh = [t for t in (snaps.get(a.id), scans.get(a.id)) if t is not None and t > checked]
        if checked + interval <= now or fresh:
            due.append((checked, a.id, a))
    due.sort(key=lambda x: (x[0], x[1]))
    return [a for _, _, a in due]


async def asset_ports(db: AsyncSession, asset: Asset) -> list[int]:
    """TCP-порты сервера для узла: слушают на всех интерфейсах по снимку + открытые по скану."""
    report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset.id)
                             .order_by(HostSnapshot.id.desc()).limit(1))
    ports = set(exposure.listen_ports(report, limit=MAX_PORTS))
    for j in (await db.scalars(select(Job).where(Job.asset_id == asset.id, Job.status == "succeeded",
                                                 Job.kind.in_(("discovery", "external")))
                               .order_by(Job.finished_at.desc().nulls_last()).limit(5))).all():
        if alerts.has_port_scan(j.result):
            ports |= {p.port for p in exposure.from_scan(j.result)}
            break
    return sorted(p for p in ports if 0 < p < 65536)[:MAX_PORTS]


async def asset_targets(db: AsyncSession, asset: Asset, rules: scope.Rules) -> list[dict]:
    """Что узлу можно проверить у сервера: публичные адреса из допуска и порты. [] - нечего."""
    from app import jobs  # локально: jobs тянет за собой планировщик и коллектор

    try:
        _, decision = await jobs.decide_for(asset, "standard", rules)
    except targets.TargetError:
        return []
    except Exception:  # noqa: BLE001 - нет DNS: в этот раз проверять нечего
        return []
    if not decision.allowed:
        return []
    ips = [ip for ip in dict.fromkeys(decision.ips) if is_public(ip)][:MAX_IPS]
    if not ips:
        return []
    ports = await asset_ports(db, asset)
    return [{"asset_id": asset.id, "ip": ip, "ports": ports} for ip in ips] if ports else []


async def _mark_checked(db: AsyncSession, node_id: int, asset_ids: list[int], now: datetime) -> None:
    if not asset_ids:
        return
    stmt = insert(ProbeCheck).values([{"node_id": node_id, "asset_id": a, "checked_at": now} for a in asset_ids])
    await db.execute(stmt.on_conflict_do_update(index_elements=[ProbeCheck.node_id, ProbeCheck.asset_id],
                                                set_={"checked_at": stmt.excluded.checked_at}))


async def next_task(db: AsyncSession, node: ProbeNode, now: datetime) -> dict | None:
    """Задание узлу или None (нечего проверять либо прежнее задание еще не сдано). Без commit."""
    if node.task is not None and node.task_issued_at is not None and node.task_issued_at + TASK_GRACE > now:
        return None
    node.task, node.task_issued_at = None, None
    from app import jobs

    interval = timedelta(hours=await interval_hours(db))
    rules = await jobs.load_rules(db)
    out: list[dict] = []
    empty: list[int] = []
    total = 0
    for asset in await due_assets(db, node, now, interval):
        found = await asset_targets(db, asset, rules)
        if not found:
            empty.append(asset.id)
            continue
        n = sum(len(t["ports"]) for t in found)
        if out and total + n > MAX_CHECKS:
            break
        out.extend(found)
        total += n
        if len({t["asset_id"] for t in out}) >= MAX_ASSETS or total >= MAX_CHECKS:
            break
    if empty:
        # проверять нечего (нет публичного адреса, портов или допуска): прежние результаты уже не о том
        await db.execute(delete(ProbeResult).where(ProbeResult.node_id == node.id, ProbeResult.asset_id.in_(empty)))
        await _mark_checked(db, node.id, empty, now)
    if not out:
        return None
    task = {"id": secrets.token_hex(8), "timeout_ms": TIMEOUT_MS, "concurrency": CONCURRENCY, "rate": RATE,
            "budget_seconds": BUDGET_SECONDS, "targets": out}
    node.task, node.task_issued_at = task, now
    return task


@dataclass
class Item:
    asset_id: int
    ip: str
    port: int
    state: str
    ms: int | None


async def store_report(db: AsyncSession, node: ProbeNode, task_id: str, items: list[Item], now: datetime) -> int:
    """Результаты узла по выданному заданию. Чужие адреса и порты отбрасываются. Без commit.
    Возвращает, сколько результатов принято."""
    task = node.task
    if not isinstance(task, dict) or not task_id or task.get("id") != task_id:
        raise ProbeError("no_task")
    allowed: set[tuple[int, str, int]] = set()
    for t in task.get("targets") or []:
        for port in t.get("ports") or []:
            allowed.add((int(t["asset_id"]), str(t["ip"]), int(port)))
    asset_ids = sorted({a for a, _, _ in allowed})
    alive = set((await db.scalars(select(Asset.id).where(Asset.id.in_(asset_ids)))).all())
    rows: dict[tuple[int, str, int], Item] = {}
    for it in items:
        key = (it.asset_id, it.ip, it.port)
        if key in allowed and it.asset_id in alive and it.state in STATES:
            rows[key] = it
    if alive:
        await db.execute(delete(ProbeResult).where(ProbeResult.node_id == node.id,
                                                   ProbeResult.asset_id.in_(sorted(alive))))
    if rows:
        await db.execute(insert(ProbeResult).values([
            {"node_id": node.id, "asset_id": it.asset_id, "ip": it.ip, "port": it.port, "state": it.state,
             "rtt_ms": it.ms, "checked_at": now} for it in rows.values()]))
    await _mark_checked(db, node.id, sorted(alive), now)
    expected = sum(1 for a, _, _ in allowed if a in alive)
    node.task, node.task_issued_at, node.last_report_at = None, None, now
    # не уложился в бюджет времени - видно в списке узлов, остальное проверится в следующий раз
    node.last_error = f"partial:{len(rows)}/{expected}" if len(rows) < expected else ""
    return len(rows)


# ---------------------------------------------------------------- для «Что видно из интернета»
async def results_for(db: AsyncSession, asset_id: int) -> tuple[list[exposure.ProbeResult], int]:
    """Результаты активных узлов по серверу и сколько узлов на связи (status=active)."""
    rows = (await db.execute(
        select(ProbeResult, ProbeNode.name, ProbeNode.remote_ip)
        .join(ProbeNode, ProbeNode.id == ProbeResult.node_id)
        .where(ProbeResult.asset_id == asset_id, ProbeNode.status == "active")
        .order_by(ProbeResult.checked_at.desc()).limit(4096)
    )).all()
    nodes = await db.scalar(select(func.count()).select_from(ProbeNode).where(ProbeNode.status == "active")) or 0
    return [exposure.ProbeResult(node=name, node_ip=ip, ip=r.ip, port=r.port, state=r.state, at=r.checked_at,
                                 ms=r.rtt_ms) for r, name, ip in rows], nodes
