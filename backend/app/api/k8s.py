"""Кластеры Kubernetes: роль только на чтение, доступ панели, сбор и снимок."""

import math
import re
from datetime import datetime

from fastapi import APIRouter, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from app import audit, errors, findings, jobs, k8s, k8s_push, secretbox, surface
from app.clientip import client_ip
from app.collector import report as report_mod
from app.deps import AdminDep, AdminElevatedDep, AuthDep, DbDep, OperatorDep
from app.hardening import service as hardening_service
from app.models import Asset, ClusterAccess, EolProduct, HostConnection, HostSnapshot, Job
from app.sessions import utcnow

router = APIRouter(tags=["k8s"])

# распакованный JSON: тот же предел, что у отчета сервера (память разбора, app/collector/report.py)
MAX_RAW = report_mod.MAX_RAW
LIMITS = {"pods": 20000, "nodes": 5000, "namespaces": 5000, "network_policies": 20000,
          "cluster_role_bindings": 5000, "role_bindings": 20000, "cluster_roles": 5000,
          "service_accounts": 20000, "ingresses": 20000, "http_routes": 20000}
ROUTE_KEYS = ("ingresses", "http_routes")
ROUTE_MAX_HOSTS = 50


class RbacOut(BaseModel):
    yaml: str
    commands: list[str]
    # обновить только ClusterRole до текущих прав: agent - помощник в кластере, api - учетка панели
    role_update: dict[str, str] = Field(default_factory=dict)
    # "<вид>: forbidden" в снимке по этим видам - в кластере роль старше текущих прав
    newer_kinds: list[str] = Field(default_factory=list)


@router.get("/k8s/rbac", response_model=RbacOut)
async def rbac(_: AuthDep) -> RbacOut:
    return RbacOut(yaml=k8s.RBAC_YAML, commands=k8s.TOKEN_COMMANDS, role_update=k8s_push.role_update_commands(),
                   newer_kinds=list(k8s.NEWER_RULE_KINDS))


class AccessOut(BaseModel):
    configured: bool
    subject: str = ""
    token_fp: str = ""
    ca: str = ""
    interval_minutes: int = 720
    created_by: str = ""
    created_at: datetime | None = None
    last_ok_at: datetime | None = None
    last_error: str = ""


def _access_out(a: ClusterAccess | None) -> AccessOut:
    if a is None:
        return AccessOut(configured=False)
    try:
        ca = k8s.ca_summary(a.ca_pem)
    except k8s.AccessError:
        ca = "invalid"
    return AccessOut(configured=True, subject=a.subject, token_fp=a.token_fp, ca=ca,
                     interval_minutes=a.interval_minutes, created_by=a.created_by, created_at=a.created_at,
                     last_ok_at=a.last_ok_at, last_error=a.last_error)


async def _cluster(db: AsyncSession, asset_id: int, *, lock: bool = False) -> Asset:
    """lock - строка объекта FOR UPDATE, как у смены цели (assets.update_asset): иначе токен, заданный под цель A,
    записывался после параллельной смены цели на B (та удаляет доступ, но удалять было еще нечего), и сканер
    понес бы токен кластера на B."""
    asset = await db.get(Asset, asset_id, with_for_update=lock or None, populate_existing=lock)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.kind != "cluster":
        raise errors.fail("not_a_cluster")
    return asset


@router.get("/assets/{asset_id}/cluster-access", response_model=AccessOut)
async def get_access(asset_id: int, _: AuthDep, db: DbDep) -> AccessOut:
    await _cluster(db, asset_id)
    return _access_out(await db.get(ClusterAccess, asset_id))


class AccessIn(BaseModel):
    token: str = Field(min_length=20, max_length=8192)
    ca_pem: str = Field(default="", max_length=20000)
    interval_minutes: int = Field(default=720, ge=60, le=10080)


@router.put("/assets/{asset_id}/cluster-access", response_model=AccessOut)
async def set_access(asset_id: int, body: AccessIn, request: Request, auth: AdminElevatedDep,
                     db: DbDep) -> AccessOut:
    asset = await _cluster(db, asset_id, lock=True)
    try:
        subject = k8s.token_subject(body.token)
        k8s.ca_summary(body.ca_pem)
    except k8s.AccessError as exc:
        raise errors.fail(str(exc)) from None
    values = dict(token=secretbox.seal(body.token.strip(), "cluster.token"), ca_pem=body.ca_pem.strip(),
                  subject=subject,
                  token_fp=k8s.token_fingerprint(body.token), interval_minutes=body.interval_minutes,
                  created_by=auth.user.username, last_error="")
    stmt = insert(ClusterAccess).values(asset_id=asset.id, **values)
    await db.execute(stmt.on_conflict_do_update(index_elements=[ClusterAccess.asset_id], set_=values))
    await db.commit()
    await audit.record(db, auth.user.username, "cluster_access_set", f"cluster:{asset.target}",
                       f"{subject} {values['token_fp']}", client_ip(request))
    return _access_out(await db.get(ClusterAccess, asset_id, populate_existing=True))


@router.delete("/assets/{asset_id}/cluster-access", response_model=AccessOut)
async def delete_access(asset_id: int, request: Request, auth: AdminDep, db: DbDep) -> AccessOut:
    asset = await _cluster(db, asset_id)
    access = await db.get(ClusterAccess, asset_id)
    if access is not None:
        await db.delete(access)
        await db.commit()
        await audit.record(db, auth.user.username, "cluster_access_delete", f"cluster:{asset.target}", "",
                           client_ip(request))
    return AccessOut(configured=False)


@router.post("/assets/{asset_id}/cluster-collect")
async def collect(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> dict:
    asset = await _cluster(db, asset_id)
    try:
        job_id = await jobs.enqueue_k8s(db, asset, auth.user.username)
    except jobs.JobError as exc:
        await db.rollback()
        raise errors.fail(exc.code, status.HTTP_409_CONFLICT, exc.reason) from None
    await db.commit()
    await audit.record(db, auth.user.username, "cluster_collect", f"cluster:{asset.target}", f"#{job_id}",
                       client_ip(request))
    return {"job_id": job_id}


@router.get("/assets/{asset_id}/cluster")
async def cluster_state(asset_id: int, _: AuthDep, db: DbDep) -> dict | None:
    snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == asset_id, HostSnapshot.mode == "k8s")
                           .order_by(HostSnapshot.id.desc()).limit(1))
    if snap is None:
        return None
    return {"collected_at": snap.collected_at, "report": snap.report}


# ---------------------------------------------------------------- прием от сканера и помощника
class ReportError(ValueError):
    pass


def _clip(v, n: int) -> str:
    return "" if v is None else report_mod.clean_text(str(v)[:n])


# Поля, которые читают проверки (app/k8s.py, app/hardening/cluster.py), и их типы. Снимок - недоверенный
# ввод (сканер, помощник в кластере или чужой токен): значение не того типа отбрасывается, а не роняет
# проверки TypeError (множество из словаря, сравнение строки с числом). s:N - строка до N символов,
# b - bool, b? - bool или нет, i? - целое или нет, ls - список строк, d - словарь строк
_POD = {"namespace": "s:128", "name": "s:255", "owner": "s:255", "service_account": "s:255", "node": "s:255",
        "phase": "s:32", "host_network": "b", "host_pid": "b", "host_ipc": "b", "run_as_non_root": "b?",
        "automount_token": "b?"}
_CONTAINER = {"name": "s:255", "image": "s:500", "privileged": "b", "caps_add": "ls", "run_as_user": "i?",
              "run_as_non_root": "b?", "allow_privilege_escalation": "b?", "read_only_root": "b", "limits": "ls",
              "seccomp": "s:64"}
_VOLUME = {"name": "s:255", "host_path": "s:500", "read_only": "b"}
_SUBJECT = {"kind": "s:32", "name": "s:255", "namespace": "s:128"}
_RULE = {"verbs": "ls", "resources": "ls", "api_groups": "ls"}
_KINDS = {
    "nodes": {"name": "s:255", "kubelet_version": "s:64", "os_image": "s:128", "kernel": "s:64", "runtime": "s:64",
              "roles": "ls"},
    "namespaces": {"name": "s:128", "psa": "d"},
    "network_policies": {"namespace": "s:128", "name": "s:255"},
    "cluster_role_bindings": {"namespace": "s:128", "name": "s:255", "role": "s:255", "role_kind": "s:32"},
    "role_bindings": {"namespace": "s:128", "name": "s:255", "role": "s:255", "role_kind": "s:32"},
    "cluster_roles": {"name": "s:255"},
    "service_accounts": {"namespace": "s:128", "name": "s:255", "automount": "b"},
}
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_SKIP = object()
_ANY_DEPTH = 4


def _typed(kind: str, v):
    """Значение поля нужного типа или _SKIP."""
    if kind.startswith("s:"):
        return _clip(v, int(kind[2:])) if isinstance(v, str | int | float) and not isinstance(v, bool) else _SKIP
    if kind in ("b", "b?"):
        return v if isinstance(v, bool) or (kind == "b?" and v is None) else _SKIP
    if kind == "i?":
        return v if (isinstance(v, int) and not isinstance(v, bool) and abs(v) < 2**53) or v is None else _SKIP
    if kind == "ls":
        if isinstance(v, dict):  # limits: {"cpu": "1"} - нужны имена
            v = list(v)
        return [_clip(x, 255) for x in v[:100] if isinstance(x, str)] if isinstance(v, list) else _SKIP
    if kind == "d":
        if not isinstance(v, dict):
            return _SKIP
        return {_clip(k, 64): _clip(x, 64) for k, x in list(v.items())[:20] if isinstance(x, str)}
    return _SKIP


def _any(v, depth: int = 0):
    """Прочее значение из снимка: только типы JSON, строки чистятся, вложенность и размеры ограничены."""
    if isinstance(v, str):
        return _clip(v, 1000)
    if v is None or isinstance(v, bool | int):
        return v if not isinstance(v, int) or isinstance(v, bool) or abs(v) < 2**63 else None
    if isinstance(v, float):
        return v if math.isfinite(v) else None
    if depth >= _ANY_DEPTH:
        return None
    if isinstance(v, list):
        return [_any(x, depth + 1) for x in v[:200]]
    if isinstance(v, dict):
        return {_clip(k, 128): _any(x, depth + 1) for k, x in list(v.items())[:100]}
    return None


def _object(item: dict, spec: dict[str, str], keep_other: bool = True) -> dict:
    out = {}
    for k, v in list(item.items())[:200]:
        if k in spec:
            v = _typed(spec[k], v)
            if v is _SKIP:
                continue
        elif keep_other:
            v = _any(v, 1)
        else:
            continue
        out[_clip(k, 128)] = v
    return out


def _dicts(v, limit: int) -> list[dict]:
    return [x for x in v[:limit] if isinstance(x, dict)] if isinstance(v, list) else []


def clean_pod(pod: dict) -> dict:
    """Под из отчета: только поля, которые нужны проверкам. Значения переменных
    окружения не хранятся никогда, даже если их прислал сканер: от env остаются
    только имена переменных с секретом в открытом виде (secret_env)."""
    out = _object(pod, _POD, keep_other=False)
    containers = []
    for c in _dicts(pod.get("containers"), 50):
        cc = _object(c, _CONTAINER, keep_other=False)
        names = c.get("secret_env") if isinstance(c.get("secret_env"), list) else []
        cc["secret_env"] = sorted({n for n in names[:20] if isinstance(n, str) and _ENV_NAME.match(n)})
        containers.append(cc)
    out["containers"] = containers
    out["volumes"] = [_object(v, _VOLUME, keep_other=False) for v in _dicts(pod.get("volumes"), 50)]
    return out


def clean_route(item: dict) -> dict:
    """Маршрут (Ingress, HTTPRoute): только пространство имен, имя и до 50 строк имен хостов."""
    hosts = item.get("hosts") if isinstance(item.get("hosts"), list) else []
    return {"namespace": _clip(item.get("namespace"), 128) if isinstance(item.get("namespace"), str) else "",
            "name": _clip(item.get("name"), 255) if isinstance(item.get("name"), str) else "",
            "hosts": [_clip(h, 255) for h in hosts[:ROUTE_MAX_HOSTS] if isinstance(h, str) and h]}


def _clean_item(key: str, item: dict) -> dict:
    out = _object(item, _KINDS.get(key, {}))
    if key in ("cluster_role_bindings", "role_bindings"):
        out["subjects"] = [_object(x, _SUBJECT) for x in _dicts(item.get("subjects"), 200)]
    elif key == "cluster_roles":
        out["rules"] = [_object(x, _RULE) for x in _dicts(item.get("rules"), 200)]
    return out


def normalize(doc: dict) -> dict:
    """Отчет сканера - недоверенный ввод: известные поля нужного типа, длины и количества ограничены,
    строки без нулевого символа и одиночных суррогатов (их не примет JSONB)."""
    if not isinstance(doc, dict):
        raise ReportError("bad_json")
    version = doc.get("version")
    if version is not None and not isinstance(version, dict):
        raise ReportError("bad_version")
    version = version or {}
    out: dict = {"version": {k: _clip(version.get(k), 64) if isinstance(version.get(k), str) else ""
                             for k in ("git_version", "platform")}}
    for key, limit in LIMITS.items():
        items = doc.get(key) or []
        if not isinstance(items, list):
            raise ReportError(f"bad_{key}")
        out[key] = _dicts(items, limit)
    # поды - единственное место, где у кластера бывают секреты (env): белый список полей
    out["pods"] = [clean_pod(p) for p in out["pods"]]
    for key in ROUTE_KEYS:
        out[key] = [clean_route(r) for r in out[key]]
    for key in _KINDS:
        out[key] = [_clean_item(key, i) for i in out[key]]
    errs = doc.get("errors") or []
    if not isinstance(errs, list):
        raise ReportError("bad_errors")
    out["errors"] = [_clip(e, 300) for e in errs[:50] if isinstance(e, str | int | float) and not isinstance(e, bool)]
    return out


def prepare(body: bytes | bytearray) -> dict:
    """Распаковка с пределом, разбор и normalize. Синхронно: в пуле потоков, под report.heavy()."""
    try:
        text = report_mod.decode(report_mod.decompress(body, MAX_RAW))
        doc = report_mod.load_json(text)
    except report_mod.ReportError as exc:
        code = str(exc)
        raise ReportError("bad_gzip" if code == "not_gzip" else code) from None
    del text
    return normalize(doc)


async def store(db: AsyncSession, asset: Asset, job: Job | None, body: bytes | bytearray | None = None, *,
                conn: HostConnection | None = None, requested_by: str = "", doc: dict | None = None,
                size: int = 0) -> dict:
    """Без commit. Снимок от сканера (job - его задача) или от помощника в кластере (conn,
    job=None): разбор, находки и проверки одни и те же. Для помощника создается завершенная
    задача, чтобы находки и история сборов жили так же, как у сбора сканером. doc - снимок,
    уже разобранный prepare под report.heavy() (прием от помощника); иначе разбор здесь."""
    if doc is not None:
        return await _store(db, asset, job, doc, size, conn=conn, requested_by=requested_by)
    async with report_mod.heavy():
        doc = await run_in_threadpool(prepare, body)
        return await _store(db, asset, job, doc, len(body), conn=conn, requested_by=requested_by)


async def _store(db: AsyncSession, asset: Asset, job: Job | None, doc: dict, size: int, *,
                 conn: HostConnection | None, requested_by: str) -> dict:
    if conn is not None and not doc["version"]["git_version"]:
        # помощник всегда шлет версию API: без нее это не снимок кластера (например, отчет сервера)
        raise ReportError("not_a_cluster_report")
    now = utcnow()
    if job is None:
        job = Job(asset_id=asset.id, kind="k8s", profile="passive", status="succeeded",
                  requested_by=requested_by[:64], runner="cluster", started_at=now, finished_at=now,
                  heartbeat_at=now, progress=100)
        db.add(job)
        await db.flush()
    snap = HostSnapshot(asset_id=asset.id, job_id=job.id, mode="k8s", collected_at=now,
                        connection_id=conn.id if conn is not None else None,
                        agent_version=conn.agent_version[:32] if conn is not None else "",
                        hostname=_clip(asset.target, 255), os_id="kubernetes",
                        os_version=doc["version"]["git_version"][:64], size_bytes=size, report=doc)
    db.add(snap)
    await db.flush()
    eol = await db.get(EolProduct, "kubernetes")
    items = k8s.findings(doc, eol.releases if eol else None, now.date())
    stats = await findings.ingest(db, job, items, [k8s.SOURCE], sources=[k8s.SOURCE], limit=20000)
    await hardening_service.compute_cluster(db, asset, snap)
    # имена приложений из маршрутов - кандидаты в объекты-сайты на вкладке «Поверхность атаки»
    surface_stats = await surface.sync_cluster(db, asset.id, doc, now)
    await db.execute(update(ClusterAccess).where(ClusterAccess.asset_id == asset.id)
                     .values(last_ok_at=now, last_error=""))
    # снимков кластера держим 10
    ids = (await db.scalars(select(HostSnapshot.id).where(HostSnapshot.asset_id == asset.id,
                                                          HostSnapshot.mode == "k8s")
                            .order_by(HostSnapshot.id.desc()))).all()
    if len(ids) > 10:
        await db.execute(delete(HostSnapshot).where(HostSnapshot.id.in_(ids[10:])))
    counts = {k: len(doc[k]) for k in LIMITS}
    job.result = {"snapshot_id": snap.id, "counts": counts, "findings_stats": stats, "errors": doc["errors"][:10],
                  "surface": surface_stats}
    if conn is not None:
        job.result["mode"] = "cluster"
        conn.last_report_at = conn.last_seen_at = now
        report_mod.finish_request(conn, conn.collect_started_at)
        conn.last_error = ""
        await db.execute(update(Asset).where(Asset.id == asset.id).values(last_job_at=now))
    return job.result
