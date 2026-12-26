"""Узлы проверки (app/probe.py): публичные пути узла и управление в настройках.

Публичная часть (/api/probe/...) без сессии: регистрация по одноразовому токену установки,
опрос и сдача результатов по токену узла. Токен узла ничего, кроме этих двух путей, не
открывает: обычные пути проверяют сессию или токен API (app/deps.py), а kpn_ ни тем, ни другим
не является. Неверные токены упираются в лимит по адресу, тела запросов - в лимит размера.

Установщик и подписанные сборки - общие с агентом (/api/collector/install.sh, manifest, download).
"""

import json
import re
from datetime import datetime
from typing import Literal, NoReturn

from fastapi import APIRouter, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select

from app import audit, errors, ratelimit
from app import probe as probe_mod
from app.api.collector import AgentUpdateIn, read_limited
from app.clientip import client_ip
from app.collector import agent_build, service
from app.collector import dist as dist_mod
from app.config import VERSION, get_settings
from app.deps import AdminDep, AdminElevatedDep, DbDep
from app.models import ProbeNode, ProbeResult
from app.sessions import utcnow

router = APIRouter(tags=["probe"])

MAX_ENROLL_BODY = 8 * 1024
MAX_POLL_BODY = 16 * 1024
MAX_REPORT_BODY = 512 * 1024
# тело читается, когда строка узла уже под FOR UPDATE и соединение пула занято: медленная загрузка не держит их
# дольше этого (тела - килобайты)
READ_SECONDS = 30
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _bearer(request: Request) -> str:
    return request.headers.get("authorization", "").removeprefix("Bearer ").strip()


def _limit_key(request: Request) -> str:
    return "probe:" + client_ip(request)


def _check_lock(request: Request) -> None:
    if ratelimit.is_locked(_limit_key(request)):
        raise errors.fail(errors.RATE_LIMITED, status.HTTP_429_TOO_MANY_REQUESTS)


def _token_failed(request: Request) -> NoReturn:
    ratelimit.record_failure(_limit_key(request))
    raise errors.fail(errors.UNAUTHORIZED, status.HTTP_401_UNAUTHORIZED)


def _printable(text: str, limit: int) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in text)[:limit]


def _when(value: str, now: datetime) -> datetime | None:
    try:
        at = datetime.fromisoformat(value)
    except ValueError:
        return None
    return min(at, now) if at.tzinfo is not None else None


async def _json_body(request: Request, limit: int) -> dict:
    try:
        body = json.loads(await read_limited(request, limit, READ_SECONDS) or b"{}")
    except (ValueError, RecursionError):
        raise errors.fail("bad_request") from None
    if not isinstance(body, dict):
        raise errors.fail("bad_request")
    return body


# ---------------------------------------------------------------- публичная часть
class EnrollIn(BaseModel):
    hostname: str = Field(default="", max_length=255)
    arch: str = Field(default="", max_length=16)
    version: str = Field(default="", max_length=64)


@router.post("/probe/enroll")
async def enroll(request: Request, db: DbDep) -> PlainTextResponse:
    """Установщик узла (kaskan-install.sh probe): токен установки -> постоянный токен узла.
    Ответ - строки key=value, как у установщика агента."""
    _check_lock(request)
    node = await probe_mod.by_enroll_token(db, _bearer(request))
    if node is None:
        await db.rollback()
        _token_failed(request)
    try:
        body = EnrollIn.model_validate(await _json_body(request, MAX_ENROLL_BODY))
    except ValidationError:
        await db.rollback()
        raise errors.fail("bad_request") from None
    ip = client_ip(request)
    token = probe_mod.enroll(node, body.hostname, ip)
    if dist_mod.valid_version(body.version):
        node.version = body.version
    if body.arch in dist_mod.ARCHES:
        node.arch = body.arch
    node_id, name = node.id, node.name
    await db.commit()
    await audit.record(db, "installer", "probe_enroll", f"probe:{node_id}", f"{name} {ip}"[:255], ip)
    ratelimit.clear(_limit_key(request))
    answer = {"node": str(node_id), "node_token": token, "poll_seconds": str(get_settings().collector_poll_seconds)}
    return PlainTextResponse("".join(f"{k}={v}\n" for k, v in answer.items()))


class PollIn(BaseModel):
    version: str = Field(default="", max_length=32)
    hostname: str = Field(default="", max_length=255)
    build: str = Field(default="", max_length=128)
    released: str = Field(default="", max_length=64)
    arch: str = Field(default="", max_length=16)
    auto_update: bool | None = None
    update: AgentUpdateIn | None = None


def _store_poll(node: ProbeNode, body: PollIn, now: datetime) -> None:
    if dist_mod.valid_version(body.version):
        node.version = body.version
    if body.hostname:
        node.hostname = _printable(body.hostname, 255)
    node.build = body.build if _SHA256.match(body.build) else ""
    node.arch = body.arch if body.arch in dist_mod.ARCHES else node.arch
    released = _when(body.released, now) if node.build else None
    if released is None and node.build:
        released = agent_build.released_for(_dist(), node.arch, node.build)
    node.released = released
    node.auto_update = body.auto_update
    u = body.update
    if u is not None and u.status in ("pending", "ok", "rolled_back", "failed"):
        node.update_status = u.status
        node.update_error = _printable(u.error, 300)


def _dist() -> dist_mod.Dist:
    s = get_settings()
    return dist_mod.load(s.collector_dist, s.collector_pubkey)


@router.post("/probe/poll")
async def poll(request: Request, db: DbDep) -> dict:
    """Опрос узла: «на связи» и, если пора, задание проверки портов."""
    _check_lock(request)
    node = await probe_mod.by_node_token(db, _bearer(request))
    if node is None:
        await db.rollback()
        _token_failed(request)
    try:
        body = PollIn.model_validate(await _json_body(request, MAX_POLL_BODY))
    except ValidationError:
        await db.rollback()
        raise errors.fail("bad_request") from None
    now = utcnow()
    answer: dict = {"poll_seconds": get_settings().collector_poll_seconds}
    if node.last_seen_at is not None and now - node.last_seen_at < probe_mod.MIN_POLL_GAP:
        # слишком частый опрос: без задания и без лишней работы базы
        await db.rollback()
        return answer
    node.last_seen_at, node.remote_ip = now, client_ip(request)[:64]
    _store_poll(node, body, now)
    task = await probe_mod.next_task(db, node, now)
    if task is not None:
        answer["task"] = task
    await db.commit()
    return answer


class ResultIn(BaseModel):
    asset_id: int = Field(ge=1, le=2**31 - 1)
    ip: str = Field(max_length=64)
    port: int = Field(ge=1, le=65535)
    state: Literal["open", "closed", "filtered", "error"]
    ms: int | None = Field(default=None, ge=0, le=600_000)


class ReportIn(BaseModel):
    task: str = Field(max_length=32)
    results: list[ResultIn] = Field(default_factory=list, max_length=probe_mod.MAX_CHECKS)
    error: str = Field(default="", max_length=300)


@router.post("/probe/report")
async def report(request: Request, db: DbDep) -> dict:
    """Результаты узла по выданному заданию."""
    _check_lock(request)
    node = await probe_mod.by_node_token(db, _bearer(request))
    if node is None:
        await db.rollback()
        _token_failed(request)
    try:
        body = ReportIn.model_validate(await _json_body(request, MAX_REPORT_BODY))
    except ValidationError:
        await db.rollback()
        raise errors.fail("bad_request") from None
    now = utcnow()
    items = [probe_mod.Item(asset_id=r.asset_id, ip=r.ip, port=r.port, state=r.state, ms=r.ms) for r in body.results]
    try:
        accepted = await probe_mod.store_report(db, node, body.task, items, now)
    except probe_mod.ProbeError as exc:
        await db.rollback()
        raise errors.fail(str(exc), status.HTTP_409_CONFLICT) from None
    node.last_seen_at, node.remote_ip = now, client_ip(request)[:64]
    if body.error:
        node.last_error = _printable(body.error, 300)
    await db.commit()
    return {"accepted": accepted}


# ---------------------------------------------------------------- для интерфейса
class NodeOut(BaseModel):
    id: int
    name: str
    status: str
    # pending | not_installed | online | checking | late | silent | error и тон ok|warn|bad|muted
    state: str
    state_tone: str
    remote_ip: str
    hostname: str
    version: str
    build: str
    arch: str
    released: datetime | None
    # сборка относительно того, что раздает панель (app/collector/agent_build.py) и самообновление
    build_state: str = ""
    agent_state: str = ""
    available_version: str = ""
    auto_update: bool | None
    update_status: str
    update_error: str
    last_seen_at: datetime | None
    last_report_at: datetime | None
    last_error: str
    installed_at: datetime | None
    created_by: str
    created_at: datetime
    enroll_expires_at: datetime | None
    # серверов, проверенных узлом, и открытых им портов (по последним результатам)
    servers: int = 0
    open_ports: int = 0
    uninstall_command: str = ""


def _node_out(n: ProbeNode, servers: int = 0, open_ports: int = 0, url: str = "") -> NodeOut:
    st = probe_mod.node_state(n, utcnow(), probe_mod.poll_interval())
    ab = agent_build.evaluate(mode="agent", status=n.status, version=n.version, build=n.build, arch=n.arch,
                              released=n.released, auto_update=n.auto_update, update_status=n.update_status,
                              d=_dist())
    return NodeOut(
        id=n.id, name=n.name, status=n.status, state=st.code, state_tone=st.tone, remote_ip=n.remote_ip,
        hostname=n.hostname, version=n.version, build=n.build[:12], arch=n.arch, released=n.released,
        build_state=ab.build, agent_state=ab.state, available_version=ab.available_version,
        auto_update=n.auto_update, update_status=n.update_status, update_error=n.update_error,
        last_seen_at=n.last_seen_at, last_report_at=n.last_report_at, last_error=n.last_error,
        installed_at=n.installed_at, created_by=n.created_by, created_at=n.created_at,
        enroll_expires_at=n.enroll_expires_at if n.enroll_token_hash else None,
        servers=servers, open_ports=open_ports, uninstall_command=service.uninstall_command("probe", url))


class NodesOut(BaseModel):
    nodes: list[NodeOut]
    interval_hours: int
    poll_seconds: int
    enroll_minutes: int
    # подписанные сборки доступны: без них узел не поставить
    available: bool
    error: str = ""


@router.get("/probe-nodes", response_model=NodesOut)
async def list_nodes(_: AdminDep, db: DbDep, panel_url: str = "") -> NodesOut:
    """panel_url - адрес панели в браузере (если в настройках не задан): для команды удаления
    узла этой панели на сервере, где стоят узлы и других панелей."""
    nodes = (await db.scalars(select(ProbeNode).order_by(ProbeNode.id))).all()
    # серверы, по которым у узла есть результаты; ProbeCheck отмечает и серверы без публичного
    # адреса или портов (проверять было нечего), их «проверенными» не считаем
    servers = dict((await db.execute(
        select(ProbeResult.node_id, func.count(func.distinct(ProbeResult.asset_id)))
        .group_by(ProbeResult.node_id))).all())
    opened = dict((await db.execute(
        select(ProbeResult.node_id, func.count()).where(ProbeResult.state == "open")
        .group_by(ProbeResult.node_id))).all())
    s = get_settings()
    d = _dist()
    url = (s.panel_url or panel_url[:255]).rstrip("/")
    return NodesOut(nodes=[_node_out(n, servers.get(n.id, 0), opened.get(n.id, 0), url) for n in nodes],
                    interval_hours=await probe_mod.interval_hours(db), poll_seconds=s.collector_poll_seconds,
                    enroll_minutes=s.collector_enroll_minutes, available=d.ok, error=d.error)


class NodeIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    panel_url: str = Field(min_length=8, max_length=255)


class NodeCreated(BaseModel):
    node: NodeOut
    token: str
    command: str
    verified_command: str
    expires_at: datetime


def _created(node: ProbeNode, url: str, token: str) -> NodeCreated:
    return NodeCreated(node=_node_out(node, url=url), token=token,
                       command=service.install_command(url, "probe", token),
                       verified_command=service.verified_install_command(
                           url, "probe", token, dist_mod.release_download(VERSION)),
                       expires_at=node.enroll_expires_at)


def _panel_url(raw: str) -> str:
    url = (get_settings().panel_url or raw).rstrip("/")
    if not service.panel_url_ok(url):
        raise errors.fail("bad_panel_url")
    return url


@router.post("/probe-nodes", response_model=NodeCreated, status_code=status.HTTP_201_CREATED)
async def create_node(body: NodeIn, request: Request, auth: AdminElevatedDep, db: DbDep) -> NodeCreated:
    name = probe_mod.clean_name(body.name)
    if not name:
        raise errors.fail("bad_name")
    url = _panel_url(body.panel_url)
    node = ProbeNode(name=name, status="pending", created_by=auth.user.username)
    db.add(node)
    token = probe_mod.issue_enroll_token(node)
    await db.commit()
    await audit.record(db, auth.user.username, "probe_create", f"probe:{node.id}", name, client_ip(request))
    return _created(node, url, token)


async def _node(db, node_id: int) -> ProbeNode:
    node = await db.get(ProbeNode, node_id, with_for_update=True)
    if node is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return node


class ReissueIn(BaseModel):
    panel_url: str = Field(min_length=8, max_length=255)


@router.post("/probe-nodes/{node_id}/token", response_model=NodeCreated)
async def reissue_token(node_id: int, body: ReissueIn, request: Request, auth: AdminElevatedDep,
                        db: DbDep) -> NodeCreated:
    """Новая команда установки для узла, который еще не зарегистрировался."""
    node = await _node(db, node_id)
    if node.status != "pending":
        raise errors.fail(errors.NOT_ACTIVE)
    url = _panel_url(body.panel_url)
    token = probe_mod.issue_enroll_token(node)
    await db.commit()
    await audit.record(db, auth.user.username, "probe_token", f"probe:{node.id}", node.name, client_ip(request))
    return _created(node, url, token)


@router.delete("/probe-nodes/{node_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_node(node_id: int, request: Request, auth: AdminDep, db: DbDep) -> None:
    """Удаление на стороне панели: токены узла больше не действуют, его результаты удаляются.
    Службу на самом узле удаляет uninstall_command."""
    node = await _node(db, node_id)
    name = node.name
    await db.delete(node)
    await db.commit()
    await audit.record(db, auth.user.username, "probe_delete", f"probe:{node_id}", name, client_ip(request))


class SettingsIn(BaseModel):
    interval_hours: int = Field(ge=probe_mod.MIN_INTERVAL_HOURS, le=probe_mod.MAX_INTERVAL_HOURS)


class SettingsOut(BaseModel):
    interval_hours: int


@router.put("/probe-nodes/settings", response_model=SettingsOut)
async def set_settings(body: SettingsIn, request: Request, auth: AdminDep, db: DbDep) -> SettingsOut:
    value = await probe_mod.set_interval_hours(db, body.interval_hours)
    await db.commit()
    await audit.record(db, auth.user.username, "probe_settings", "settings", f"interval {value}h", client_ip(request))
    return SettingsOut(interval_hours=value)
