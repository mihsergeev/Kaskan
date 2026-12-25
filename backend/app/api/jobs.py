"""Задачи проверок, расписания, стоп-кран."""

from datetime import timedelta

from fastapi import APIRouter, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert

from app import audit, errors, jobs, schedule_hint, targets
from app.clientip import client_ip
from app.deps import AdminDep, AuthDep, DbDep, OperatorDep
from app.models import AppSetting, Asset, Job, Schedule
from app.schemas import (
    JobDetailOut,
    JobIn,
    JobOut,
    QueueStateOut,
    ScheduleHintItem,
    ScheduleHintOut,
    ScheduleIn,
    ScheduleOut,
    SchedulePatch,
)
from app.sessions import utcnow

router = APIRouter(tags=["jobs"])


def _job_error(exc: jobs.JobError):
    codes = {
        "out_of_scope": status.HTTP_403_FORBIDDEN,
        "already_active": status.HTTP_409_CONFLICT,
        "scans_paused": status.HTTP_409_CONFLICT,
        "not_active": status.HTTP_409_CONFLICT,
        "system_asset": status.HTTP_409_CONFLICT,
    }
    return errors.fail(exc.code, codes.get(exc.code, status.HTTP_400_BAD_REQUEST), exc.reason)


async def _asset(db, asset_id: int) -> Asset:
    asset = await db.get(Asset, asset_id)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    return asset


# ---------------------------------------------------------------- задачи
@router.post("/assets/{asset_id}/jobs", response_model=JobOut, status_code=status.HTTP_201_CREATED)
async def create_job(asset_id: int, body: JobIn, request: Request, auth: OperatorDep, db: DbDep) -> JobOut:
    # глубокий скан вне ночного окна - как «Запустить сейчас» у задачи в очереди: окно задает админ,
    # и обходит его только админ. Оператору выбор не показывается, его глубокий скан ждет окна
    run_now = body.run_now and body.profile == "deep"
    if run_now and auth.user.role != "admin":
        raise errors.fail(errors.RUN_NOW_ADMIN_ONLY, status.HTTP_403_FORBIDDEN)
    asset = await _asset(db, asset_id)
    try:
        job_id = await jobs.enqueue(db, asset, body.kind, body.profile, auth.user.username, run_now=run_now)
    except jobs.JobError as exc:
        await db.rollback()
        raise _job_error(exc) from None
    except targets.TargetError as exc:
        # сохраненная цель, которую разбор больше не принимает: 422, а не 500
        await db.rollback()
        raise errors.fail(errors.BAD_TARGET, status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
    await db.commit()
    await audit.record(db, auth.user.username, "job_create", f"{asset.kind}:{asset.target}",
                       f"{body.kind}/{body.profile} #{job_id}", client_ip(request))
    if run_now:
        await audit.record(db, auth.user.username, "job_run_now", f"#{job_id}", "at launch", client_ip(request))
    job = await db.get(Job, job_id)
    out = JobOut.model_validate(job)
    out.asset_name = asset.name
    return out


@router.get("/jobs", response_model=list[JobOut])
async def list_jobs(
    _: AuthDep, db: DbDep,
    asset_id: int | None = None,
    status_: str | None = Query(None, alias="status", pattern="^(active|queued|running|succeeded|failed|cancelled)$"),
    limit: int = Query(100, ge=1, le=500),
    before_id: int | None = Query(None, ge=1),
) -> list[JobOut]:
    stmt = select(Job, Asset.name).join(Asset, Asset.id == Job.asset_id).order_by(Job.id.desc()).limit(limit)
    if asset_id is not None:
        stmt = stmt.where(Job.asset_id == asset_id)
    if status_ == "active":
        stmt = stmt.where(Job.status.in_(("queued", "running")))
    elif status_:
        stmt = stmt.where(Job.status == status_)
    if before_id is not None:
        stmt = stmt.where(Job.id < before_id)
    out = []
    for job, name in (await db.execute(stmt)).all():
        item = JobOut.model_validate(job)
        item.asset_name = name
        out.append(item)
    return out


@router.get("/jobs/state", response_model=QueueStateOut)
async def queue_state(_: AuthDep, db: DbDep) -> QueueStateOut:
    rows = {st: n for st, n in (await db.execute(
        select(Job.status, func.count()).where(Job.status.in_(("queued", "running"))).group_by(Job.status)
    )).all()}
    return QueueStateOut(paused=await jobs.is_paused(db), queued=rows.get("queued", 0), running=rows.get("running", 0),
                         parallel=await jobs.scan_parallel(db))


@router.post("/jobs/stop-all", response_model=QueueStateOut)
async def stop_all(request: Request, auth: AdminDep, db: DbDep) -> QueueStateOut:
    """Стоп-кран: пауза, отмена очереди, запрос остановки выполняемых. Без подтверждения пароля -
    это аварийная кнопка, и она только останавливает."""
    counts = await jobs.stop_all(db)
    await db.commit()
    await audit.record(db, auth.user.username, "scans_stop_all", detail=str(counts), ip=client_ip(request))
    return await queue_state(auth, db)


@router.post("/jobs/resume", response_model=QueueStateOut)
async def resume(request: Request, auth: AdminDep, db: DbDep) -> QueueStateOut:
    await jobs.set_paused(db, False)
    await db.commit()
    await audit.record(db, auth.user.username, "scans_resume", ip=client_ip(request))
    return await queue_state(auth, db)


@router.get("/jobs/{job_id}", response_model=JobDetailOut)
async def get_job(job_id: int, _: AuthDep, db: DbDep) -> JobDetailOut:
    row = (await db.execute(select(Job, Asset.name).join(Asset, Asset.id == Job.asset_id)
                            .where(Job.id == job_id))).first()
    if row is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    out = JobDetailOut.model_validate(row[0])
    out.asset_name = row[1]
    return out


@router.post("/jobs/{job_id}/cancel", response_model=JobOut)
async def cancel_job(job_id: int, request: Request, auth: OperatorDep, db: DbDep) -> JobOut:
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    try:
        await jobs.cancel(db, job)
    except jobs.JobError as exc:
        await db.rollback()
        raise _job_error(exc) from None
    await db.commit()
    await audit.record(db, auth.user.username, "job_cancel", f"#{job.id}", ip=client_ip(request))
    return JobOut.model_validate(job)


@router.post("/jobs/{job_id}/run-now", response_model=JobOut)
async def run_now(job_id: int, request: Request, auth: AdminDep, db: DbDep) -> JobOut:
    """Глубокий скан из очереди - сразу, не дожидаясь окна. Окно задает админ, поэтому
    и обходит его только админ; проверка области при выдаче сканеру остается прежней."""
    job = await db.get(Job, job_id, with_for_update=True)
    if job is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if job.status != "queued" or job.profile != "deep":
        await db.rollback()
        raise errors.fail(errors.NOT_WAITING, status.HTTP_409_CONFLICT)
    job.skip_window = True
    await db.commit()
    await audit.record(db, auth.user.username, "job_run_now", f"#{job.id}", ip=client_ip(request))
    await db.refresh(job)
    return JobOut.model_validate(job)


# ---------------------------------------------------------------- расписания
def _check_profile(kind: str, profile: str) -> None:
    """Глубокий профиль - только у внешнего скана, как при постановке задачи (jobs.enqueue). Иначе
    расписание создавалось молча, а каждый его запуск отказывал с bad_profile."""
    if profile == "deep" and kind != "external":
        raise errors.fail("bad_profile")


async def _schedule_out(db, sch: Schedule) -> ScheduleOut:
    out = ScheduleOut.model_validate(sch)
    asset = await db.get(Asset, sch.asset_id)
    out.asset_name = asset.name if asset else ""
    return out


@router.get("/schedules", response_model=list[ScheduleOut])
async def list_schedules(_: AuthDep, db: DbDep, asset_id: int | None = None) -> list[ScheduleOut]:
    stmt = select(Schedule, Asset.name).join(Asset, Asset.id == Schedule.asset_id).order_by(Schedule.next_run_at)
    if asset_id is not None:
        stmt = stmt.where(Schedule.asset_id == asset_id)
    out = []
    for sch, name in (await db.execute(stmt)).all():
        item = ScheduleOut.model_validate(sch)
        item.asset_name = name
        out.append(item)
    return out


@router.post("/schedules", response_model=ScheduleOut, status_code=status.HTTP_201_CREATED)
async def create_schedule(body: ScheduleIn, request: Request, auth: OperatorDep, db: DbDep) -> ScheduleOut:
    _check_profile(body.kind, body.profile)
    asset = await _asset(db, body.asset_id)
    if asset.system:
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    sch = Schedule(asset_id=asset.id, kind=body.kind, profile=body.profile, interval_minutes=body.interval_minutes,
                   enabled=body.enabled, created_by=auth.user.username,
                   # первый запуск через минуту, а не сразу: успеть передумать
                   next_run_at=utcnow() + timedelta(minutes=1))
    db.add(sch)
    await db.commit()
    await audit.record(db, auth.user.username, "schedule_create", f"{asset.kind}:{asset.target}",
                       f"{body.kind}/{body.profile} every {body.interval_minutes}m", client_ip(request))
    return await _schedule_out(db, sch)


@router.patch("/schedules/{schedule_id}", response_model=ScheduleOut)
async def update_schedule(schedule_id: int, body: SchedulePatch, request: Request, auth: OperatorDep,
                          db: DbDep) -> ScheduleOut:
    sch = await db.get(Schedule, schedule_id)
    if sch is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if body.profile is not None:
        _check_profile(sch.kind, body.profile)
        sch.profile = body.profile
    if body.interval_minutes is not None:
        sch.interval_minutes = body.interval_minutes
        sch.next_run_at = min(sch.next_run_at, utcnow() + timedelta(minutes=body.interval_minutes))
    if body.enabled is not None:
        if body.enabled and not sch.enabled:
            sch.next_run_at = utcnow() + timedelta(minutes=1)
        sch.enabled = body.enabled
    await db.commit()
    await audit.record(db, auth.user.username, "schedule_update", f"#{sch.id}",
                       body.model_dump_json(exclude_none=True), client_ip(request))
    return await _schedule_out(db, sch)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(schedule_id: int, request: Request, auth: OperatorDep, db: DbDep) -> None:
    sch = await db.get(Schedule, schedule_id)
    if sch is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    await db.delete(sch)
    await db.commit()
    await audit.record(db, auth.user.username, "schedule_delete", f"#{schedule_id}", ip=client_ip(request))


# ---------------------------------------------------------------- рекомендуемое расписание
def _hint_out(st: schedule_hint.State) -> ScheduleHintOut:
    return ScheduleHintOut(
        show=st.show, why=st.why, active_allowed=st.active, active_reason=st.reason, window=st.window,
        items=[ScheduleHintItem(kind=i.kind, profile=i.profile, interval_minutes=i.interval_minutes,
                                next_run_at=i.next_run_at, exists=(i.kind, i.profile) in st.existing)
               for i in st.items])


@router.get("/assets/{asset_id}/schedules/recommended", response_model=ScheduleHintOut)
async def get_recommended(asset_id: int, _: AuthDep, db: DbDep) -> ScheduleHintOut:
    """Показывать ли предложение внешних проверок по расписанию и что именно будет создано."""
    asset = await _asset(db, asset_id)
    return _hint_out(await schedule_hint.state(db, asset, utcnow()))


@router.post("/assets/{asset_id}/schedules/recommended", response_model=list[ScheduleOut])
async def apply_recommended(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> list[ScheduleOut]:
    """Создать рекомендуемые расписания: пассивная раз в сутки, стандартная раз в неделю (если
    активные проверки разрешены). Расписание с тем же видом и профилем второй раз не создается.
    Возвращает созданные (пусто - все уже были)."""
    # блокировка объекта: двойной клик не создаст дублей
    asset = await db.get(Asset, asset_id, with_for_update=True)
    if asset is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if asset.system:
        await db.rollback()
        raise errors.fail(errors.SYSTEM_ASSET, status.HTTP_409_CONFLICT)
    st = await schedule_hint.state(db, asset, utcnow())
    created = []
    for item in st.items:
        if (item.kind, item.profile) in st.existing:
            continue
        sch = Schedule(asset_id=asset.id, kind=item.kind, profile=item.profile,
                       interval_minutes=item.interval_minutes, enabled=True, created_by=auth.user.username,
                       next_run_at=item.next_run_at)
        db.add(sch)
        created.append(sch)
    await db.commit()
    detail = ", ".join(f"{s.kind}/{s.profile} every {s.interval_minutes}m at {s.next_run_at:%a %H:%M} UTC"
                       for s in created) or "nothing new"
    if not st.active:
        detail += f"; standard skipped: {st.reason or 'not_allowed'}"
    await audit.record(db, auth.user.username, "schedule_recommended", f"{asset.kind}:{asset.target}", detail,
                       client_ip(request))
    return [await _schedule_out(db, s) for s in created]


@router.post("/assets/{asset_id}/schedules/recommended/dismiss", response_model=ScheduleHintOut)
async def dismiss_recommended(asset_id: int, request: Request, auth: OperatorDep, db: DbDep) -> ScheduleHintOut:
    """«Не нужно»: предложение для объекта больше не показывается."""
    asset = await _asset(db, asset_id)
    if asset.schedule_hint_dismissed_at is None:
        asset.schedule_hint_dismissed_at = utcnow()
        await db.commit()
        await audit.record(db, auth.user.username, "schedule_hint_dismiss", f"{asset.kind}:{asset.target}",
                           ip=client_ip(request))
    return _hint_out(await schedule_hint.state(db, asset, utcnow()))


# ---------------------------------------------------------------- окно глубокого скана
class DeepWindow(BaseModel):
    window: str = Field(min_length=11, max_length=11, pattern=r"^\d{2}:\d{2}-\d{2}:\d{2}$")


@router.get("/settings/deep-window", response_model=DeepWindow)
async def get_deep_window(_: AuthDep, db: DbDep) -> DeepWindow:
    return DeepWindow(window=await jobs.deep_window(db))


@router.put("/settings/deep-window", response_model=DeepWindow)
async def set_deep_window(body: DeepWindow, request: Request, auth: AdminDep, db: DbDep) -> DeepWindow:
    if jobs.parse_window(body.window) is None:
        raise errors.fail("bad_window")
    await db.execute(insert(AppSetting).values(key=jobs.DEEP_WINDOW_KEY, value=body.window)
                     .on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": body.window}))
    await db.commit()
    await audit.record(db, auth.user.username, "deep_window_set", "settings", body.window, client_ip(request))
    return body


# ---------------------------------------------------------------- одновременные проверки
class ScanParallel(BaseModel):
    value: int = Field(ge=1, le=jobs.PARALLEL_MAX)


@router.get("/settings/scan-parallel", response_model=ScanParallel)
async def get_scan_parallel(_: AuthDep, db: DbDep) -> ScanParallel:
    return ScanParallel(value=await jobs.scan_parallel(db))


@router.put("/settings/scan-parallel", response_model=ScanParallel)
async def set_scan_parallel(body: ScanParallel, request: Request, auth: AdminDep, db: DbDep) -> ScanParallel:
    """Сканер узнает новое значение со следующим запросом задачи, без перезапуска. Уменьшение не
    останавливает уже идущие задачи: новые не выдаются, пока их не станет меньше."""
    await jobs.set_scan_parallel(db, body.value)
    await db.commit()
    await audit.record(db, auth.user.username, "scan_parallel_set", "settings", str(body.value), client_ip(request))
    return body
