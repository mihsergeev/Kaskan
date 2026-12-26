"""Очередь проверок в PostgreSQL, планировщик и сторож.

Жизненный цикл задачи: queued -> running -> succeeded | failed | cancelled.
- Постановка проверяет допуск сразу (понятный отказ в интерфейсе).
- Выдача сканеру проверяет допуск заново по свежему DNS и фиксирует в задаче
  список адресов, которые сканеру разрешено трогать.
- Сканер шлет пульс; без пульса 2 минуты задача считается потерянной.
- «Остановить все» ставит паузу: новые задачи не выдаются и не ставятся,
  очередь отменяется, выполняемым уходит запрос на отмену.
"""

import logging
import os
import time
from datetime import datetime, timedelta

from sqlalchemy import func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app import (
    alerts,
    backup,
    cdn_place,
    exposure,
    findings,
    scan_approval,
    scan_egress,
    scope,
    secretbox,
    targets,
    threshold,
    verify,
)
from app.collector import service as collector
from app.collector import status as collector_status
from app.match import health as match_health
from app.match import services as match_services
from app.models import AppSetting, Asset, ClusterAccess, HostConnection, HostSnapshot, Job, Schedule, ScopeRule
from app.sessions import utcnow

log = logging.getLogger("kaskan.jobs")

# Виды проверок и их предельное время.
JOB_KINDS: dict[str, dict] = {
    "discovery": {"max_minutes": 15},  # быстрая проверка доступности (этап 1)
    "external": {"max_minutes": 90},   # внешний скан с находками (этап 2)
    "collect": {"max_minutes": 20},    # сбор коллектором по SSH (этап 4)
    "k8s": {"max_minutes": 15},        # сбор через API Kubernetes (этап 6)
}
PROFILES = ("passive", "standard", "deep")
# порядок очереди: меньше - раньше (сбор по SSH - 50)
MANUAL_PRIORITY = 10
SCHEDULED_PRIORITY = 100
DEEP_MAX_MINUTES = 240
DEEP_WINDOW_KEY = "deep_window"
DEEP_WINDOW_DEFAULT = "01:00-05:00"  # UTC


def parse_window(value: str) -> tuple[int, int] | None:
    """«HH:MM-HH:MM» -> минуты от полуночи UTC. Окно может переходить через полночь."""
    try:
        a, b = value.strip().split("-")
        start = int(a.split(":")[0]) * 60 + int(a.split(":")[1])
        end = int(b.split(":")[0]) * 60 + int(b.split(":")[1])
    except (ValueError, IndexError):
        return None
    if not (0 <= start < 1440 and 0 <= end <= 1440) or start == end:
        return None
    return start, end


def in_window(window: tuple[int, int], now: datetime) -> bool:
    m = now.hour * 60 + now.minute
    start, end = window
    return start <= m < end if start < end else (m >= start or m < end)


async def deep_window(db: AsyncSession) -> str:
    row = await db.get(AppSetting, DEEP_WINDOW_KEY)
    return row.value if row and parse_window(row.value) else DEEP_WINDOW_DEFAULT


# Сколько задач один сканер выполняет одновременно. По умолчанию 2: на самой слабой панели (2 CPU, 8 ГБ)
# два внешних скана помещаются в лимит памяти сканера, а очередь не стоит за одним многочасовым глубоким
# сканом. Больше - на панелях с запасом CPU и памяти (вместе с KASKAN_MEM_SCANNER).
PARALLEL_KEY = "scan_parallel"
PARALLEL_DEFAULT = 2
PARALLEL_MAX = 5


async def scan_parallel(db: AsyncSession) -> int:
    row = await db.get(AppSetting, PARALLEL_KEY)
    if row is not None and row.value.isdigit() and 1 <= int(row.value) <= PARALLEL_MAX:
        return int(row.value)
    return PARALLEL_DEFAULT


async def set_scan_parallel(db: AsyncSession, value: int) -> None:
    stmt = insert(AppSetting).values(key=PARALLEL_KEY, value=str(value))
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))
HEARTBEAT_TIMEOUT = timedelta(minutes=2)
PAUSED_KEY = "scans_paused"
LOCK_ID = 7_301_001  # pg_advisory lock планировщика: один экземпляр на базу


class JobError(Exception):
    def __init__(self, code: str, reason: str = ""):
        super().__init__(code)
        self.code = code
        self.reason = reason


# ---------------------------------------------------------------- пауза
async def is_paused(db: AsyncSession) -> bool:
    row = await db.get(AppSetting, PAUSED_KEY)
    return row is not None and row.value == "1"


async def set_paused(db: AsyncSession, paused: bool) -> None:
    stmt = insert(AppSetting).values(key=PAUSED_KEY, value="1" if paused else "0")
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": stmt.excluded.value}))


# ---------------------------------------------------------------- допуск
async def load_rules(db: AsyncSession) -> scope.Rules:
    return scope.Rules.from_rows((await db.scalars(select(ScopeRule))).all())


async def decide_for(asset: Asset, profile: str, rules: scope.Rules) -> tuple[targets.Parsed, scope.Decision]:
    parsed = targets.parse_asset(asset)
    resolved: list = []
    # пассивный профиль к цели не обращается; стандартному и глубокому нужны
    # адреса, в которые имя резолвится прямо сейчас
    if profile != "passive" and parsed.host is not None and parsed.ip is None:
        resolved = await verify.resolve(parsed.host)
    # подтверждение владения действует ограниченный срок (verify.VERIFY_TTL)
    verified = verify.is_verified(asset)
    # адреса самой панели сервер и подсеть не сканируют (scope.decide, panel_address)
    own = await scan_egress.own_networks() if profile != "passive" and parsed.kind in ("host", "network") else []
    return parsed, scope.decide(parsed, profile, verified, rules, resolved,
                                approved=asset.scan_approved, allow_internal=asset.allow_internal, own=own)


# ---------------------------------------------------------------- постановка
async def enqueue(
    db: AsyncSession, asset: Asset, kind: str, profile: str, requested_by: str,
    *, schedule_id: int | None = None, rules: scope.Rules | None = None, run_now: bool = False,
) -> int:
    """Ставит задачу (без commit). Возвращает id или бросает JobError.

    run_now - глубокий скан не ждет ночного окна (ручной запуск админом); на другие профили не влияет."""
    if asset.system:
        # объект самой панели (app/selfcheck): его адрес зарезервирован, сканировать нечего
        raise JobError("system_asset")
    if kind not in JOB_KINDS or kind in ("collect", "k8s"):
        # сбор по SSH и из кластера ставится только через свои подключения
        raise JobError("bad_kind")
    if profile not in PROFILES or (profile == "deep" and kind != "external"):
        raise JobError("bad_profile")
    if await is_paused(db):
        raise JobError("scans_paused")
    _, decision = await decide_for(asset, profile, rules or await load_rules(db))
    if not decision.allowed:
        raise JobError("out_of_scope", decision.reason)
    manual = schedule_id is None
    skip_window = run_now and profile == "deep"
    stmt = (
        insert(Job)
        .values(asset_id=asset.id, kind=kind, profile=profile, requested_by=requested_by[:64],
                schedule_id=schedule_id, status="queued", skip_window=skip_window,
                # ручной запуск человеком идет раньше плановых проверок по расписанию
                priority=MANUAL_PRIORITY if manual else SCHEDULED_PRIORITY)
        .on_conflict_do_nothing(
            index_elements=[Job.asset_id, Job.kind],
            # Условие литералом: с параметрами PostgreSQL не сопоставит его
            # с частичным индексом uq_jobs_active_asset_kind.
            index_where=text("status IN ('queued', 'running')"),
        )
        .returning(Job.id)
    )
    job_id = await db.scalar(stmt)
    if job_id is not None:
        return job_id
    if manual:
        # Плановая проверка того же вида еще ждет в очереди: ручной запуск ее перехватывает -
        # свой профиль, автор и место в начале очереди. Уже идущую не трогаем.
        waiting = await db.scalar(
            select(Job).where(Job.asset_id == asset.id, Job.kind == kind, Job.status == "queued",
                              Job.schedule_id.is_not(None)).with_for_update(skip_locked=True))
        if waiting is not None:
            waiting.profile, waiting.requested_by = profile, requested_by[:64]
            waiting.schedule_id, waiting.priority = None, MANUAL_PRIORITY
            waiting.skip_window = skip_window
            await db.flush()
            return waiting.id
    raise JobError("already_active")


async def enqueue_collect(db: AsyncSession, conn: HostConnection, requested_by: str) -> int:
    """Сбор по SSH через активное подключение (без commit)."""
    if conn.mode != "ssh" or conn.status != "active":
        raise JobError("not_active")
    if await is_paused(db):
        raise JobError("scans_paused")
    stmt = (
        insert(Job)
        .values(asset_id=conn.asset_id, kind="collect", profile="passive", requested_by=requested_by[:64],
                status="queued", priority=50)
        .on_conflict_do_nothing(index_elements=[Job.asset_id, Job.kind],
                                index_where=text("status IN ('queued', 'running')"))
        .returning(Job.id)
    )
    job_id = await db.scalar(stmt)
    if job_id is None:
        raise JobError("already_active")
    return job_id


async def enqueue_k8s(db: AsyncSession, asset: Asset, requested_by: str) -> int:
    """Сбор из API Kubernetes (без commit): нужен доступ и адрес в области."""
    if asset.kind != "cluster":
        raise JobError("not_a_cluster")
    if await db.get(ClusterAccess, asset.id) is None:
        raise JobError("no_cluster_access")
    if await is_paused(db):
        raise JobError("scans_paused")
    _, decision = await decide_for(asset, "standard", await load_rules(db))
    if not decision.allowed:
        raise JobError("out_of_scope", decision.reason)
    stmt = (
        insert(Job)
        .values(asset_id=asset.id, kind="k8s", profile="standard", requested_by=requested_by[:64], status="queued")
        .on_conflict_do_nothing(index_elements=[Job.asset_id, Job.kind],
                                index_where=text("status IN ('queued', 'running')"))
        .returning(Job.id)
    )
    job_id = await db.scalar(stmt)
    if job_id is None:
        raise JobError("already_active")
    return job_id


async def collect_spec(db: AsyncSession, job: Job, asset: Asset) -> dict | str:
    """Задача сбора по SSH для сканера или код причины отказа.

    Адрес берется из актива и проверяется заново; ключи хоста пришли от
    установщика, поэтому сканер подключается только к «своему» серверу.
    """
    conn = await db.scalar(
        select(HostConnection).where(HostConnection.asset_id == asset.id, HostConnection.mode == "ssh",
                                     HostConnection.status == "active")
        .order_by(HostConnection.id.desc()).limit(1)
    )
    if conn is None:
        return "no_connection"
    if conn.expires_at is not None and conn.expires_at <= utcnow():
        return "connection_expired"
    if not conn.host_keys:
        return "no_host_keys"
    try:
        parsed = targets.parse_asset(asset)
    except targets.TargetError as exc:
        return str(exc)
    if parsed.host is None:
        return "not_a_host"
    addrs = [parsed.ip] if parsed.ip is not None else await verify.resolve(parsed.host)
    ips = [str(ip) for ip in addrs if scope.ip_class(ip) != "forbidden"][:4]
    if not ips:
        return "no_address"
    private_key, _ = await collector.ssh_keypair(db)
    known = []
    for ip in ips:
        name = ip if conn.ssh_port == 22 else f"[{ip}]:{conn.ssh_port}"
        known += [f"{name} {k}" for k in conn.host_keys]
    return {
        "id": job.id,
        "kind": "collect",
        "profile": job.profile,
        "max_seconds": JOB_KINDS["collect"]["max_minutes"] * 60,
        "asset": {"id": asset.id, "kind": asset.kind, "target": asset.target, "host": parsed.host,
                  "port": None, "scheme": None, "network": None},
        "targets": {"ips": ips},
        "collect": {"connection_id": conn.id, "user": conn.ssh_user, "port": conn.ssh_port,
                    "private_key": private_key, "known_hosts": known},
    }


async def cancel(db: AsyncSession, job: Job) -> None:
    now = utcnow()
    if job.status == "queued":
        job.status, job.finished_at, job.error = "cancelled", now, "cancelled_by_user"
    elif job.status == "running":
        job.cancel_requested = True
    else:
        raise JobError("not_active")


async def stop_all(db: AsyncSession) -> dict:
    await set_paused(db, True)
    now = utcnow()
    queued = await db.execute(
        update(Job).where(Job.status == "queued")
        .values(status="cancelled", finished_at=now, error="stopped_all")
    )
    running = await db.execute(update(Job).where(Job.status == "running").values(cancel_requested=True))
    return {"cancelled": queued.rowcount or 0, "stopping": running.rowcount or 0}


# ---------------------------------------------------------------- сканер
def _spec(job: Job, asset: Asset, parsed: targets.Parsed, decision: scope.Decision) -> dict:
    active = active_tests(job, asset)
    spec = {
        "id": job.id,
        "kind": job.kind,
        "profile": job.profile,
        "max_seconds": (DEEP_MAX_MINUTES if job.profile == "deep" else JOB_KINDS[job.kind]["max_minutes"]) * 60,
        "asset": {
            "id": asset.id,
            "kind": asset.kind,
            "target": asset.target,
            "host": parsed.host,
            "port": parsed.port,
            "scheme": parsed.scheme,
            "network": str(parsed.network) if parsed.network else None,
        },
        # Единственные адреса, которые сканеру разрешено трогать в этой задаче.
        "targets": {"ips": decision.ips},
        "active": active,
    }
    if decision.web_only:
        # сервер по имени пускает только подтвержденное владение: сканер проверяет одни веб-порты
        spec["asset"]["web_only"] = True
    # Своя служба interactsh (self-hosted OAST) для слепых активных проверок: кладем в задачу только
    # когда она настроена И это активный скан. Значения - секреты, в базе задачи их нет, уходят сканеру
    # только в spec (как токен кластера). Нет службы или скан не активный - ключа oast нет, слепые
    # проверки сканер не запускает.
    if active and (oast := oast_config()):
        spec["oast"] = oast
    return spec


def active_tests(job: Job, asset: Asset) -> bool:
    """Активные проверки веб-приложения (DAST) в этой задаче: внешний скан стандартного или глубокого
    профиля, админ включил их у объекта, и объект сейчас одобрен или владение подтверждено."""
    return job.kind == "external" and job.profile in ("standard", "deep") and scan_approval.active_allowed(asset)


def oast_config() -> dict | None:
    """Своя служба interactsh (self-hosted OAST) для слепых проверок (blind SSRF/SSTI/command
    injection/XXE): адрес сервера и токен авторизации из окружения. Оба заданы - конфиг для сканера,
    иначе None (OAST выключен, активные проверки без внешних колбэков). Значения не логируем и не
    пишем на диск - только читаем os.environ и передаем в задачу."""
    server = (os.environ.get("KASKAN_OAST_SERVER") or "").strip()
    token = (os.environ.get("KASKAN_OAST_TOKEN") or "").strip()
    return {"server": server, "token": token} if server and token else None


# сколько claim перебирает задачи (каждая - свежий DNS): последняя начатая - до 10 с сверху, а
# таймаут запроса у сканера 20 с
CLAIM_BUDGET = 5.0


async def claim(db: AsyncSession, runner: str, running: list[int] | None = None) -> dict | None:
    """Выдает сканеру следующую задачу или None. Коммитит сам.

    Один сканер выполняет до scan_parallel задач сразу. running - задачи, которые он выполняет сейчас (сканер
    шлет их в каждом запросе); без списка (старый сканер) - его задачи «в работе» по базе. Лимит - на сканер:
    на стенде их несколько, и каждому нужен свой. Две задачи одного объекта одновременно не выдаются никому:
    два скана одной цели удвоили бы нагрузку на нее и перемешали бы итоги (порты, находки)."""
    if await is_paused(db):
        return None
    runner = runner[:64]
    if running is not None:
        busy = len(set(running))
    else:
        busy = await db.scalar(select(func.count()).select_from(Job)
                               .where(Job.status == "running", Job.runner == runner)) or 0
    if busy >= await scan_parallel(db):
        await db.rollback()
        return None
    rules = await load_rules(db)
    # глубокий скан выдается только в окно времени, остальные задачи - всегда
    deep_ok = in_window(parse_window(await deep_window(db)) or parse_window(DEEP_WINDOW_DEFAULT), utcnow())
    other = aliased(Job)
    asset_busy = select(other.id).where(other.asset_id == Job.asset_id, other.status == "running").exists()
    skipped: set[int] = set()
    deadline = time.monotonic() + CLAIM_BUDGET
    for i in range(20):
        if i and time.monotonic() > deadline:
            # перед каждой задачей - DNS (до 10 с на имя): без общего срока запрос дольше таймаута
            # сканера, и выданная ему задача пропала бы (runner_lost). Остальные - со следующим запросом
            await db.rollback()
            return None
        q = select(Job).where(Job.status == "queued", ~asset_busy)
        if not deep_ok:
            q = q.where(or_(Job.profile != "deep", Job.skip_window.is_(True)))
        if skipped:
            q = q.where(Job.id.not_in(skipped))
        job = await db.scalar(q.order_by(Job.priority, Job.id).limit(1).with_for_update(skip_locked=True, of=Job))
        if job is None:
            await db.rollback()
            return None
        # Объект - под блокировкой до конца выдачи (NO KEY UPDATE: постановке новых задач не мешает). Другой сканер,
        # одновременно выбравший вторую задачу того же объекта, дождется ее и увидит, что объект уже занят.
        asset = await db.get(Asset, job.asset_id, with_for_update={"key_share": True})
        if await db.scalar(select(other.id).where(other.asset_id == job.asset_id, other.status == "running")
                           .limit(1)) is not None:
            skipped.add(job.id)
            await db.rollback()
            continue
        now = utcnow()
        if job.kind == "collect":
            spec = await collect_spec(db, job, asset)
            if isinstance(spec, str):
                job.status, job.finished_at, job.error = "failed", now, spec
                await db.commit()
                continue
            job.status, job.runner, job.started_at, job.heartbeat_at = "running", runner[:64], now, now
            job.targets = spec["targets"]
            await db.commit()
            return spec
        try:
            parsed, decision = await decide_for(asset, job.profile, rules)
        except targets.TargetError as exc:
            parsed, decision = None, scope.Decision(False, str(exc))
        if not decision.allowed:
            # Допуск мог измениться после постановки (снято разрешение, сменился DNS): задача не выполняется.
            job.status, job.finished_at = "failed", now
            job.error = f"out_of_scope:{decision.reason}"
            await db.commit()
            continue
        spec = _spec(job, asset, parsed, decision)
        if job.kind == "external" and asset.kind == "host" and not decision.web_only:
            # порты, на которых сервер слушает по последнему снимку: скан проверит и их, и карточка
            # покажет по каждой службе, доступна ли она снаружи («Что видно из интернета»)
            report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset.id)
                                     .order_by(HostSnapshot.id.desc()).limit(1))
            spec["asset"]["listen_ports"] = exposure.listen_ports(report)
        if job.kind == "k8s":
            access = await db.get(ClusterAccess, asset.id)
            if access is None:
                job.status, job.finished_at, job.error = "failed", now, "no_cluster_access"
                await db.commit()
                continue
            # токен уходит сканеру только в задаче; в базе задачи его нет
            spec["k8s"] = {"token": secretbox.unseal(access.token, "cluster.token"), "ca_pem": access.ca_pem}
        job.status, job.runner, job.started_at, job.heartbeat_at = "running", runner[:64], now, now
        job.targets = {"ips": decision.ips}
        await db.commit()
        return spec
    await db.commit()
    return None


async def heartbeat(db: AsyncSession, job_id: int, runner: str, progress: int, message: str) -> bool:
    """Обновляет пульс. True - сканер должен остановиться."""
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None or job.status != "running" or job.runner != runner:
        await db.rollback()
        return True
    job.heartbeat_at = utcnow()
    job.progress = max(0, min(100, progress))
    job.message = message[:255]
    stop = job.cancel_requested
    await db.commit()
    return stop


def _asset_host(asset: Asset | None) -> str:
    """Имя объекта (сайт или сервер по имени) для мест находок на имени; у адреса и сети - пусто."""
    if asset is None:
        return ""
    try:
        parsed = targets.parse_asset(asset)
    except targets.TargetError:
        return ""
    return parsed.host if parsed.host and parsed.ip is None else ""


async def finish(db: AsyncSession, job_id: int, runner: str, status: str, result: dict | None, error: str) -> bool:
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None or job.status != "running" or job.runner != runner:
        await db.rollback()
        return False
    now = utcnow()
    if job.cancel_requested and status == "succeeded":
        status = "cancelled"
    job.status, job.finished_at, job.heartbeat_at = status, now, now
    if result is not None and "findings" in result:
        # Находки живут в своей таблице; в результате задачи остаются счетчики.
        items = result.pop("findings") or []
        coverage = [c for c in result.get("coverage") or [] if isinstance(c, str)]
        # места, которые сканер не проверил, хотя источник покрыт (ошибка HTTP на порту, IPv6 без выхода), - для
        # всех источников или для одного (шаблоны nuclei network, упавшие на порту): их открытые находки не
        # закрываются. Старый сканер шлет только список мест, совсем старый - ничего (закрытие как раньше)
        unchecked, unchecked_by = findings.parse_unchecked(result)
        if status == "succeeded" and isinstance(items, list):
            # сайт за CDN: место находок на адресе CDN - имя сайта и порт (адреса набора меняются от скана к скану)
            asset = await db.get(Asset, job.asset_id)
            host = cdn_place.site_host(asset)
            ports = cdn_place.cdn_ports(result) if host else set()
            cdn_place.relocate(items, ports, host)
            unchecked, unchecked_by = cdn_place.unchecked_places(unchecked, unchecked_by, ports, host)
            # порты, которых этот скан не проверял (стандартный после глубокого, скан портов не уложился во время):
            # их находки не закрываются
            ips = (job.targets or {}).get("ips") if isinstance(job.targets, dict) else None
            unscanned = findings.port_scope(result, ips if isinstance(ips, list) else [], [_asset_host(asset)])
            result["findings_stats"] = await findings.ingest(db, job, items, coverage, unchecked=unchecked,
                                                             unchecked_by=unchecked_by, unscanned=unscanned,
                                                             moved=cdn_place.mover(ports, host))
        else:
            result["findings_stats"] = {"skipped": len(items) if isinstance(items, list) else 0}
    if status == "succeeded" and job.kind in ("discovery", "external") and alerts.has_port_scan(result):
        # последний скан портов любого вида: быстрая и внешняя проверки сравниваются по общим портам
        prev_rows = (await db.scalars(select(Job).where(Job.asset_id == job.asset_id,
                                                        Job.kind.in_(("discovery", "external")),
                                                        Job.status == "succeeded", Job.id != job.id)
                                      .order_by(Job.finished_at.desc().nulls_last(), Job.id.desc()).limit(5))).all()
        prev = next((j for j in prev_rows if alerts.has_port_scan(j.result)), None)
        if prev is not None:
            result["port_diff"] = await alerts.port_diff(db, job, result, prev.result, prev.kind)
    if job.kind in ("collect", "k8s") and job.result:
        # отчет уже принят через /internal/jobs/{id}/report, его итоги не теряем
        result = {**job.result, **(result or {})}
    if job.kind == "k8s" and status == "failed":
        await db.execute(update(ClusterAccess).where(ClusterAccess.asset_id == job.asset_id)
                         .values(last_error=error[:500]))
    if job.kind == "collect" and status == "failed":
        await db.execute(
            update(HostConnection)
            .where(HostConnection.asset_id == job.asset_id, HostConnection.mode == "ssh",
                   HostConnection.status == "active")
            .values(last_error=error[:500])
        )
    job.result = result
    job.error = error[:500]
    job.progress = 100 if status == "succeeded" else job.progress
    # службы внешнего скана (продукт и версия) сопоставит с CVE matcher
    match_services.queue(job)
    await db.execute(update(Asset).where(Asset.id == job.asset_id).values(last_job_at=now))
    await db.commit()
    return True


# ---------------------------------------------------------------- сторож и планировщик
async def reap(db: AsyncSession, now: datetime) -> int:
    """Потерянные и зависшие задачи. Без commit."""
    lost = await db.execute(
        update(Job).where(Job.status == "running", Job.heartbeat_at < now - HEARTBEAT_TIMEOUT)
        .values(status="failed", finished_at=now, error="runner_lost")
    )
    count = lost.rowcount or 0
    limits = [(kind, conf["max_minutes"], Job.profile != "deep") for kind, conf in JOB_KINDS.items()]
    limits.append(("external", DEEP_MAX_MINUTES, Job.profile == "deep"))
    for kind, minutes, cond in limits:
        limit = timedelta(minutes=minutes)
        await db.execute(
            update(Job).where(Job.status == "running", Job.kind == kind, cond, Job.started_at < now - limit)
            .values(cancel_requested=True)
        )
        hard = await db.execute(
            update(Job).where(Job.status == "running", Job.kind == kind, cond,
                              Job.started_at < now - limit - HEARTBEAT_TIMEOUT)
            .values(status="failed", finished_at=now, error="timeout")
        )
        count += hard.rowcount or 0
    return count


async def scheduler_tick(db: AsyncSession, now: datetime) -> int:
    """Ставит задачи по наступившим расписаниям. Без commit. Возвращает число поставленных."""
    due = (
        await db.scalars(
            select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at <= now)
            .order_by(Schedule.next_run_at).limit(100).with_for_update(skip_locked=True)
        )
    ).all()
    if not due:
        return 0
    rules = await load_rules(db)
    queued = 0
    for sch in due:
        asset = await db.get(Asset, sch.asset_id)
        try:
            await enqueue(db, asset, sch.kind, sch.profile, "scheduler", schedule_id=sch.id, rules=rules)
            sch.last_status = "ok"
            queued += 1
        except JobError as exc:
            sch.last_status = f"{exc.code}:{exc.reason}" if exc.reason else exc.code
        except targets.TargetError as exc:
            sch.last_status = str(exc)
        sch.last_run_at = now
        sch.next_run_at = next_run(sch.next_run_at, sch.interval_minutes, now)
    return queued


def next_run(prev: datetime, interval_minutes: int, now: datetime) -> datetime:
    """Следующий запуск в той же фазе, что и предыдущий: ночная проверка в 02:17 остается в 02:17,
    а не сползает на шаг планировщика каждый день. После простоя панели пропущенные запуски
    не догоняются пачкой: берется ближайший будущий запуск той же фазы."""
    every = timedelta(minutes=interval_minutes)
    nxt = prev + every
    if nxt <= now:
        nxt += every * ((now - nxt) // every + 1)
    return nxt


async def schedule_k8s(db: AsyncSession, now: datetime) -> int:
    """Плановый сбор из кластеров. После неудачи - не чаще раза в час."""
    queued = 0
    for access in (await db.scalars(select(ClusterAccess))).all():
        last = await db.scalar(select(Job).where(Job.asset_id == access.asset_id, Job.kind == "k8s")
                               .order_by(Job.id.desc()).limit(1))
        if last is not None and (last.status in ("queued", "running")
                                 or last.created_at > now - timedelta(minutes=min(access.interval_minutes, 60))):
            continue
        if access.last_ok_at is not None and access.last_ok_at > now - timedelta(minutes=access.interval_minutes):
            continue
        asset = await db.get(Asset, access.asset_id)
        try:
            await enqueue_k8s(db, asset, "scheduler")
            queued += 1
        except JobError as exc:
            access.last_error = f"{exc.code}:{exc.reason}"[:500]
    return queued


async def maintenance(db: AsyncSession, now: datetime | None = None) -> dict | None:
    """Один проход планировщика и сторожа под advisory lock. None - работает другой экземпляр."""
    now = now or utcnow()
    got = await db.scalar(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": LOCK_ID})
    if not got:
        await db.rollback()
        return None
    reaped = await reap(db, now)
    queued = 0 if await is_paused(db) else await scheduler_tick(db, now)
    expired = await findings.expire_acceptances(db, now)
    show_expired = await threshold.expire(db, now)
    hosts = await collector.maintenance(db, now, await is_paused(db))
    clusters = 0 if await is_paused(db) else await schedule_k8s(db, now)
    backups = await backup.watch(db, now)
    silent = await collector_status.watch(db, now)
    incomplete = await match_health.watch(db, now)
    await db.commit()
    return {"reaped": reaped, "queued": queued + hosts["collect_queued"] + clusters, "accept_expired": expired,
            "show_expired": show_expired, "connections_expired": hosts["expired"], "backup": backups,
            "agent_silent": silent, "match_incomplete": incomplete}
