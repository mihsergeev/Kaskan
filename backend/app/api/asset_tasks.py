"""Карточка объекта: задачи (те же группы, что в отчете), риск по задаче целиком, что видно снаружи.

Группы отчета (tasks) собраны в задачи к исправлению (fix_tasks, app/fix_tasks.py): что администратор делает
руками. Группы остаются как были - внутри своей задачи, с «принять риск» и списком находок."""

import dataclasses
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import alerts, audit, errors, exposure, findings, fix_tasks, reports, selfcheck, targets, threshold
from app import probe as probe_mod
from app import scan_egress as egress_mod
from app import tasks as tk
from app.clientip import client_ip
from app.collector.report import is_windows
from app.deps import AuthDep, DbDep, OperatorDep
from app.match import kernels
from app.models import Asset, Finding, HostConnection, HostPackage, HostSnapshot, Job
from app.schemas import UtcDatetime
from app.sessions import utcnow

router = APIRouter(tags=["assets"])

PRIO_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


class PkgItemOut(BaseModel):
    package: str
    version: str
    fix: str
    # примеры CVE (самые срочные первыми) и сколько их всего у пакета
    cves: list[str]
    total: int
    # где лежит пакет: в задаче приложения - его бинарники, в общей задаче - приложения или пути
    where: list[str] = []


class PlaceOut(BaseModel):
    """Где лежат пакеты задачи: приложение (зависимости в его бинарниках или проекте) или образ."""
    kind: str  # binary | library | project | image
    app: str
    hint: str  # distro | kaskan | snap | ospkg | env | syspy | project | npm_global | app | path ("" у образа)
    parts: list[str]
    paths: list[str]
    os_packages: list[str]
    containers: list[str]
    compose: list[str]


class HintOut(BaseModel):
    kind: str  # extra - похоже, лишний пакет | exposed - служба слушает на всех интерфейсах
    rule: str  # для extra: qemu | build | dev | vm_firmware | vm_firmware_meta | busybox | busybox_extras | legacy_net
    text: str
    note: str
    code: str


class WaitItemOut(BaseModel):
    package: str
    version: str
    cves: list[str]
    total: int
    # статус поставщика: affected | wont_fix | deferred | eol | third_party; раздел блока: waiting | vendor | eol |
    # foreign (сторонняя сборка, app/match/thirdparty.py)
    state: str
    section: str
    exposed: bool
    hints: list[HintOut]


class WaitingOut(BaseModel):
    """«Ждем исправления»: пакеты без исправления - не задача, без срока и вне счетчиков."""
    key: str
    title: str
    note: str
    count: int
    cves: int
    packages: int
    items: list[WaitItemOut]
    finding_ids: list[int]


class EvidenceOut(BaseModel):
    """Что именно найдено в одном месте группы (tasks.Evidence): данные скана, интерфейс выводит их как текст."""
    kind: str  # header | service | ciphers | missing | text | place | lib
    where: str
    name: str = ""
    value: str = ""
    fix: str = ""
    cves: list[str] = []
    total: int = 0
    items: list[str] = []
    text: str = ""
    likely: bool = False
    seen: str = ""  # service: версия скрыта, value - последняя известная от этой даты, не подтверждена


class TaskOut(BaseModel):
    key: str
    kind: str  # rule | kernel | oldkernel | os | lang | mitigate | image
    category: str  # containers | packages | network | access | rules
    level: int
    severity: str
    priority: str
    count: int
    due_at: datetime | None
    overdue: int
    title: str
    why: str
    fix: str
    code: str
    where: list[str]
    containers: int
    packages: int
    cves: int
    kernel: bool
    image: str
    items: list[PkgItemOut]
    finding_ids: list[int]
    place: PlaceOut | None = None
    # что найдено по местам группы (у находок сканов): заголовок с версией, служба с CVE, слабые шифры
    evidence: list[EvidenceOut] = []


class FixTaskOut(BaseModel):
    """Задача к исправлению: одна или несколько групп (tasks) одним действием."""
    # номер по порядку среди задач к исправлению; None - задача ниже этого уровня (P3/P4), вне счета
    number: int | None
    key: str
    kind: str  # os | panel | images | app | lang | stale | oldkernel | rule | mitigate
    section: str  # updates | cleanup | settings | nofix
    category: str  # раздел фильтра карточки (как у групп)
    level: int
    counted: bool
    # fix - к исправлению, plan - запланировать (вне счета, P3 и средние), low - низкий приоритет (P4 и ниже):
    # подзаголовки вкладки и плитки общей картины обзора (fix_tasks.FixTask.tier)
    tier: str = "fix"
    title: str
    fix: str  # как сделать (у задачи из одной группы - пусто, подробности в группе)
    code: str  # команда-подсказка: панель ее не выполняет
    items: list[str]  # что внутри коротко: образы, старые копии, «ядро Linux», приложения из пакетов ОС
    kernel: bool
    groups: list[str]  # ключи групп tasks этой задачи
    count: int
    cves: int


class TaskStats(BaseModel):
    urgent: int
    urgent_due: datetime | None
    important: int
    important_due: datetime | None
    findings: int
    packages: int
    packages_p1: int
    packages_p2: int


class TasksOut(BaseModel):
    tasks: list[TaskOut]
    # задачи к исправлению (с номерами), затем ниже уровня «к исправлению»; tasks - группы внутри них
    fix_tasks: list[FixTaskOut] = []
    stats: TaskStats
    waiting: WaitingOut | None = None
    # открытые находки, скрытые порогом показа или паузой (в задачи не входят)
    muted: int


async def _asset(db, asset_id: int) -> Asset:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return asset


def _place(p: tk.Place | None) -> PlaceOut | None:
    if p is None:
        return None
    return PlaceOut(kind=p.kind, app=p.app, hint=p.hint, parts=p.parts[:30], paths=p.paths[:tk.MAX_PLACE_PATHS],
                    os_packages=p.os_packages[:10], containers=p.containers[:50], compose=p.compose[:20])


@router.get("/assets/{asset_id}/tasks", response_model=TasksOut)
async def asset_tasks(asset_id: int, _: AuthDep, db: DbDep,
                      lang: str = Query("ru", pattern="^(ru|en)$")) -> TasksOut:
    asset = await _asset(db, asset_id)
    now = utcnow()
    groups, wait = tk.split_waiting(await reports.asset_task_groups(db, asset, now))
    ids = await reports.task_finding_ids(db, asset.id, now)
    out = []
    for g in groups:
        d = tk.describe(g, lang)
        out.append(TaskOut(
            key=g.key, kind=g.kind, category=tk.category(g), level=g.level, severity=g.severity,
            priority=g.priority, count=g.count, due_at=g.due, overdue=g.overdue, title=d["title"], why=d["why"],
            fix=d["fix"], code=d["code"], where=g.where[:50], containers=g.containers, packages=g.packages,
            cves=g.cves, kernel=g.kernel, image=g.image,
            items=[PkgItemOut(package=i.package, version=i.version, fix=i.fix, cves=i.cves[:20], total=i.total,
                              where=i.where[:20]) for i in g.items[:200]],
            finding_ids=ids.get(g.key, []),
            place=_place(g.place),
            evidence=[EvidenceOut(**dataclasses.asdict(x)) for x in g.evidence[:tk.MAX_EVIDENCE]],
        ))
    fix_out = await _fix_tasks(db, asset.id, groups, lang)
    counts = (await reports.open_counts(db, [asset.id], now)).get(asset.id, dict.fromkeys(reports.COUNT_KEYS, 0))

    def due(level: int) -> datetime | None:
        dues = [g.due for g in groups if g.level == level and g.due is not None]
        return min(dues) if dues else None

    # пакеты с исправлением: приоритет пакета - лучший среди его уязвимостей
    best: dict[str, int] = {}
    rows = (await db.execute(select(Finding.location, Finding.priority).where(
        Finding.asset_id == asset.id, Finding.status == "open", Finding.source == "pkg", Finding.fix_version != "",
        threshold.visible(now)))).all()
    for loc, prio in rows:
        # старые ядра - тот же пакет (linux), что и работающее: не считаем его дважды
        key = loc.split("@", 1)[0].removesuffix(kernels.OLD_MARK)
        best[key] = min(best.get(key, 9), PRIO_RANK.get(prio or "", 9))
    muted = await db.scalar(select(func.count()).select_from(Finding).where(
        Finding.asset_id == asset.id, Finding.status == "open", threshold.hidden(now))) or 0
    stats = TaskStats(urgent=counts["urgent"], urgent_due=due(0), important=counts["important"],
                      important_due=due(1), findings=counts["findings"] + counts["packages"], packages=len(best),
                      packages_p1=sum(1 for v in best.values() if v == 0),
                      packages_p2=sum(1 for v in best.values() if v == 1))
    waiting = None
    if wait is not None:
        head = tk.waiting_head(wait, lang)
        waiting = WaitingOut(
            key=wait.key, title=head["title"], note=head["note"], count=wait.count, cves=wait.cves,
            packages=wait.packages, finding_ids=ids.get(wait.key, []),
            items=[WaitItemOut(package=i.package, version=i.version, cves=i.cves[:20], total=i.total, state=i.state,
                               section=tk.wait_section(i), exposed=i.exposed,
                               hints=[HintOut(**h) for h in tk.item_hints(i, lang)]) for i in wait.items[:300]])
    await db.commit()
    return TasksOut(tasks=out, fix_tasks=fix_out, stats=stats, muted=muted, waiting=waiting)


async def _fix_tasks(db, asset_id: int, groups: list[tk.Group], lang: str) -> list[FixTaskOut]:
    """Группы объекта, собранные в задачи (fix_tasks.classify): к исправлению - с номерами по порядку."""
    tasks = fix_tasks.classify(groups)
    # менеджер пакетов задачи ОС: у программ Windows (winapp) - своя команда
    os_type = next((g.os_type for g in groups if g.os_type and g.kind not in (tk.WINAPP, tk.MSAPP)), "")
    if not os_type and any(t.kind == "os" for t in tasks):
        # пакеты ОС только из приложений (Docker, snapd): менеджер пакетов - по пакетам ОС снимка
        os_type = await db.scalar(select(HostPackage.type).where(HostPackage.asset_id == asset_id,
                                                                 HostPackage.origin == "os").limit(1)) or ""
    out = []
    n = 0
    for t in tasks:
        d = fix_tasks.describe(t, lang, os_type)
        if t.counted:
            n += 1
        out.append(FixTaskOut(number=n if t.counted else None, key=t.key, kind=t.kind, section=t.section,
                              category=tk.category(t.groups[0]), level=t.level, counted=t.counted, tier=t.tier,
                              title=d["title"], fix=d["fix"], code=d["code"], items=fix_tasks.items(t, lang),
                              kernel=t.kernel, groups=list(dict.fromkeys(g.key for g in t.groups)), count=t.count,
                              cves=t.cves))
    return out


class TaskStatusIn(BaseModel):
    key: str = Field(min_length=1, max_length=400)
    # находки, которые человек видел в задаче: меняются только они (новые с тех пор - нет)
    finding_ids: list[int] = Field(min_length=1, max_length=20000)
    status: Literal["accepted", "false_positive"]
    note: str = Field(default="", max_length=1000)
    accepted_until: UtcDatetime | None = None


class TaskStatusOut(BaseModel):
    changed: int


@router.post("/assets/{asset_id}/tasks/status", response_model=TaskStatusOut)
async def task_status(asset_id: int, body: TaskStatusIn, request: Request, auth: OperatorDep,
                      db: DbDep) -> TaskStatusOut:
    """«Принять риск» по задаче: тот же статус, что у находки, для всех открытых находок группы."""
    asset = await _asset(db, asset_id)
    note = body.note.strip()
    if body.status == "false_positive" and not note:
        # причина обязательна только у ложного срабатывания, у принятого риска - по желанию
        raise errors.fail(errors.NOTE_REQUIRED)
    now = utcnow()
    if body.status == "accepted" and body.accepted_until is not None and body.accepted_until <= now:
        raise errors.fail(errors.BAD_DATE)
    wanted = set((await reports.task_finding_ids(db, asset.id, now)).get(body.key, [])) & set(body.finding_ids)
    if not wanted:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    rows = (await db.scalars(select(Finding).where(Finding.id.in_(wanted), Finding.status == "open")
                             .order_by(Finding.id).with_for_update())).all()
    for f in rows:
        await findings.set_status(db, f, body.status, auth.user.username, note, body.accepted_until)
    await db.commit()
    await audit.record(db, auth.user.username, "finding_status", selfcheck.audit_target(asset)[:255],
                       f"{body.status} x{len(rows)} ({body.key[:100]}): {note[:200]}", client_ip(request))
    return TaskStatusOut(changed=len(rows))


class ProbeOut(BaseModel):
    node: str
    ip: str
    state: str  # open | closed | filtered | error
    at: datetime
    ms: int | None = None
    allowed: bool = False


class PortOut(BaseModel):
    ip: str
    port: int
    proto: str
    service: str
    product: str
    # как определена служба по скану (Server: nginx/1.18.0, баннер SSH...), "" - нет
    product_how: str = ""
    # веб-сервер узнан, версию не показывает; CDN перед службой (Cloudflare...) - по скану
    version_hidden: bool = False
    cdn: str = ""
    # extra | accepted | issues | danger | expected | unusual | closed | limited | listening | nat
    verdict: str
    findings: int
    accepted_until: datetime | None
    rules: list[str]
    # кто слушает (docker | systemd | process | ""), контейнер, юнит; служба по справочнику
    origin: str
    process: str
    container: str
    image: str
    container_port: int
    compose: str
    unit: str
    name: str
    kind: str  # web | ssh | proxy | monitoring | admin | db | docker | k8s | mail | dns | vpn | files | ...
    risk: str  # public | check | danger | ""
    # по скану снаружи: open | closed | unscanned | "" (скана не было)
    outside: str
    wanted: bool
    # по правилам фаервола глазами агента (app/exposure.py): open | allowlist | filtered |
    # docker_bypass | unknown | "" (агент старый или порта нет в его итоге)
    firewall: str = ""
    allow: list[str] = []
    allow_more: int = 0
    ifaces: list[str] = []
    via: str = ""
    fw_reason: str = ""
    # итог «Снаружи» и пометка скана (allowlisted | likely | mismatch | upstream | "")
    reach: str = ""
    scan_note: str = ""
    panel_allowed: bool = False
    # узлы проверки (app/probe.py): основной результат open | closed | filtered | "", чей и когда,
    # адрес узла в белом списке порта, пометка mismatch | upstream | "" и результаты всех узлов
    probe: str = ""
    probe_node: str = ""
    probe_at: datetime | None = None
    probe_ms: int | None = None
    probe_allowed: bool = False
    probe_note: str = ""
    probes: list[ProbeOut] = []
    # сервер за NAT, а на адресе выхода этот порт открыт (скан или узел проверки)
    nat_open: bool = False


class ScanServiceOut(BaseModel):
    ip: str
    port: int
    service: str
    product: str
    version: str
    version_hidden: bool
    cdn: str


class ScanSummaryOut(BaseModel):
    """Итог последнего скана портов (exposure.scan_summary): профиль, сколько портов проверено
    (None - старый результат без списка), прошел ли все (complete), сколько открыто и что опознано."""

    kind: str
    profile: str
    at: datetime | None
    checked: int | None
    complete: bool
    open: int
    services: list[ScanServiceOut]
    more: int


class ExposureOut(BaseModel):
    # scan - есть скан портов снаружи, host - только данные сервера (снаружи не проверялось), "" - ничего
    source: str
    # в списке есть службы по данным сервера (снимок коллектора)
    host: bool
    at: datetime | None
    job_id: int | None
    profile: str
    ports: list[PortOut]
    # лишние и опасные снаружи (extra и danger)
    extra: int
    # доступно из интернета: по итогу фаервола (открыт всем, Docker в обход), без него - по скану
    reachable: int = 0
    # агент прислал итог фаервола по портам
    firewall: bool = False
    # адреса выхода сканера панели и откуда они: setting | panel_url | ""
    egress: list[str] = []
    egress_source: str = ""
    # узлы проверки: сколько на связи и когда узел последний раз проверял этот сервер
    nodes: int = 0
    probe_at: datetime | None = None
    # итог последнего скана портов; None - скана не было
    scan: ScanSummaryOut | None = None
    # где сервер (exposure.placement): public | nat | private | "" (не известно, старый агент);
    # его адреса, адрес выхода в интернет за NAT и признак, что скан проверял не адрес сервера
    place: str = ""
    addresses: list[str] = []
    nat_ip: str = ""
    scan_foreign: bool = False
    # ОС по снимку: windows | linux | "" - для команд «Как закрыть»
    os: str = ""


class ExpectedPortIn(BaseModel):
    proto: Literal["tcp", "udp"] = "tcp"
    port: int = Field(ge=1, le=65535)
    expected: bool


MAX_EXPECTED_PORTS = 500


async def _exposure(db, asset: Asset) -> ExposureOut:
    now = utcnow()
    job = None
    for j in (await db.scalars(select(Job).where(Job.asset_id == asset.id, Job.status == "succeeded",
                                                 Job.kind.in_(("discovery", "external")))
                               .order_by(Job.finished_at.desc().nulls_last()).limit(5))).all():
        if alerts.has_port_scan(j.result):
            job = j
            break
    rows: list = []
    if job is not None:
        rows = list((await db.execute(
            select(Finding.rule_id, Finding.status, Finding.location, Finding.accepted_until)
            .where(Finding.asset_id == asset.id, Finding.status.in_(("open", "accepted")),
                   Finding.source.notin_(tk.PACKAGE_SOURCES), threshold.visible(now)))).all())
    report = None
    if asset.kind == "host":
        report = await db.scalar(select(HostSnapshot.report).where(HostSnapshot.asset_id == asset.id)
                                 .order_by(HostSnapshot.id.desc()).limit(1))
    nets, egress_source = await egress_mod.scan_egress()
    probes, nodes = await probe_mod.results_for(db, asset.id) if asset.kind == "host" else ([], 0)
    place = await _placement(db, asset, report) if report is not None else None
    ports = exposure.build(job.result if job else None, rows, report, asset.expected_ports or [], nets,
                           probes, place)[:200]
    source = "scan" if job is not None else "host" if report is not None else ""
    return ExposureOut(source=source, host=report is not None, at=job.finished_at if job else None,
                       job_id=job.id if job else None, profile=job.profile if job else "",
                       ports=[PortOut(**p.__dict__) for p in ports],
                       extra=sum(1 for p in ports if p.verdict in ("extra", "danger")),
                       reachable=sum(1 for p in ports if exposure.is_reachable(p)),
                       firewall=exposure.firewall_ports(report) is not None,
                       egress=[str(n) for n in nets][:16], egress_source=egress_source,
                       nodes=nodes, probe_at=max((r.at for r in probes), default=None),
                       scan=ScanSummaryOut(**exposure.scan_summary(job.kind, job.profile, job.result),
                                           at=job.finished_at) if job is not None else None,
                       place=place.state if place else "", addresses=place.addresses[:8] if place else [],
                       nat_ip=place.nat_ip if place else "",
                       scan_foreign=exposure.scan_foreign(job.result if job else None, place),
                       os=("windows" if is_windows(report) else "linux") if isinstance(report, dict) else "")


async def _placement(db, asset: Asset, report: dict) -> exposure.Placement:
    """Где сервер: адреса из снимка, адрес, с которого приходит агент (сначала агент, затем свежие
    подключения), и IP из цели объекта."""
    rows = (await db.execute(
        select(HostConnection.remote_ip, HostConnection.mode, HostConnection.id)
        .where(HostConnection.asset_id == asset.id, HostConnection.status == "active")
    )).all()
    ips = [r.remote_ip for r in sorted(rows, key=lambda r: (r.mode != "agent", -r.id))]
    try:
        parsed = targets.parse(asset.kind, asset.target)
    except targets.TargetError:
        parsed = None
    if parsed is not None and parsed.ip is not None:
        ips.append(str(parsed.ip))
    return exposure.placement(report, ips)


@router.get("/assets/{asset_id}/exposure", response_model=ExposureOut)
async def asset_exposure(asset_id: int, _: AuthDep, db: DbDep) -> ExposureOut:
    return await _exposure(db, await _asset(db, asset_id))


@router.put("/assets/{asset_id}/exposure/expected", response_model=ExposureOut)
async def set_expected_port(asset_id: int, body: ExpectedPortIn, request: Request, auth: OperatorDep,
                            db: DbDep) -> ExposureOut:
    """«Нужен снаружи»: порт ожидаем для этого объекта (или снять отметку). Панель на сервере
    ничего не меняет - это только пометка в карточке и отчетах."""
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.system:
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    key = exposure.port_key(body.proto, body.port)
    marks = [x for x in (asset.expected_ports or []) if x != key]
    if body.expected:
        if len(marks) >= MAX_EXPECTED_PORTS:
            raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT, "too_many_ports")
        marks.append(key)
    changed = sorted(marks) != sorted(asset.expected_ports or [])
    asset.expected_ports = sorted(marks, key=lambda x: (int(x.split("/")[1]), x))
    await db.commit()
    if changed:
        await audit.record(db, auth.user.username, "asset_port_expected" if body.expected else "asset_port_unexpected",
                           f"{asset.kind}:{asset.target}"[:255], key, client_ip(request))
    await db.refresh(asset)
    return await _exposure(db, asset)
