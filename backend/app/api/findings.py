"""Находки: список, сводка, карточка, смена статуса человеком, «исправлено поставщиком»."""

from datetime import timedelta

from fastapi import APIRouter, Query, Request, status
from sqlalchemy import and_, case, func, or_, select

from app import audit, errors, findings, k8s_mitigation, provenance, shared_place, threshold, vendor_fix
from app.api.vulns import briefs, like_term
from app.clientip import client_ip
from app.deps import AuthDep, DbDep, OperatorDep
from app.models import Asset, Finding, FindingEvent, HostPackage
from app.schemas import (
    FindingDetailOut,
    FindingEventOut,
    FindingOut,
    FindingStatusIn,
    FindingSummaryOut,
    VendorFixIn,
    VendorFixOut,
)
from app.sessions import utcnow

router = APIRouter(prefix="/findings", tags=["findings"])

SEVERITY_RANK = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}, value=Finding.severity, else_=5
)
PACKAGE_SOURCES = ("pkg", "image")
PRIORITY_RANK = case({"P1": 1, "P2": 2, "P3": 3, "P4": 4}, value=Finding.priority, else_=5)


@router.get("", response_model=list[FindingOut])
async def list_findings(
    _: AuthDep, db: DbDep,
    status_: str = Query("open", alias="status", pattern="^(open|fixed|accepted|false_positive|not_affected|all)$"),
    severity: str | None = Query(None, pattern="^[a-z,]{1,60}$"),
    asset_id: int | None = None,
    source: str | None = Query(None, max_length=32),
    exclude_source: str | None = Query(None, max_length=32),
    kind: str | None = Query(None, pattern="^(findings|packages)$"),
    priority: str | None = Query(None, pattern="^(P[1-4],?){1,4}$"),
    needs_review: bool | None = None,
    overdue: bool | None = None,
    sort: str = Query("severity", pattern="^(severity|priority)$"),
    q: str | None = Query(None, max_length=100),
    muted: bool = Query(False, description="Include findings hidden by the display threshold (marked muted=true)."),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=100_000),
) -> list[FindingOut]:
    hidden = threshold.hidden()
    stmt = select(Finding, Asset.name, hidden.label("muted")).join(Asset, Asset.id == Finding.asset_id)
    if not muted:
        # находки ниже порога показа объекта (или на паузе) по умолчанию не показываются
        stmt = stmt.where(~hidden)
    if status_ != "all":
        stmt = stmt.where(Finding.status == status_)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity.split(",")))
    if asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if source:
        stmt = stmt.where(Finding.source == source)
    if exclude_source:
        stmt = stmt.where(Finding.source != exclude_source)
    # findings - находки сканов и конфигурации, packages - уязвимости пакетов хоста и образов
    if kind == "findings":
        stmt = stmt.where(Finding.source.notin_(PACKAGE_SOURCES))
    elif kind == "packages":
        stmt = stmt.where(Finding.source.in_(PACKAGE_SOURCES))
    if priority:
        stmt = stmt.where(Finding.priority.in_(priority.rstrip(",").split(",")))
    if needs_review is not None:
        stmt = stmt.where(Finding.needs_review.is_(needs_review))
    if overdue:
        # как в сводке: срок исправления прошел
        stmt = stmt.where(Finding.due_at < utcnow())
    term = like_term(q or "")
    if term:
        like = f"%{term.lower()}%"
        stmt = stmt.where(or_(func.lower(Finding.title).like(like, escape="\\"),
                              func.lower(Finding.location).like(like, escape="\\"),
                              func.lower(Finding.rule_id).like(like, escape="\\"),
                              func.lower(Asset.name).like(like, escape="\\"),
                              func.array_to_string(Finding.cves, " ").ilike(like, escape="\\")))
    if sort == "priority":
        stmt = stmt.order_by(PRIORITY_RANK, SEVERITY_RANK, Finding.due_at.nulls_last(), Finding.id)
    else:
        stmt = stmt.order_by(SEVERITY_RANK, Finding.last_seen_at.desc(), Finding.id)
    stmt = stmt.limit(limit).offset(offset)
    out = []
    fingerprints: dict[int, str] = {}
    for f, name, is_muted in (await db.execute(stmt)).all():
        item = FindingOut.model_validate(f)
        item.asset_name = name
        item.muted = bool(is_muted)
        fingerprints[f.id] = f.fingerprint
        out.append(item)
    # та же находка общей службы у других объектов: пометка и ключ, по которому интерфейс сводит строки
    await shared_place.annotate(db, out, fingerprints, muted=muted)
    return out


@router.get("/summary", response_model=FindingSummaryOut)
async def summary(_: AuthDep, db: DbDep, asset_id: int | None = None) -> FindingSummaryOut:
    # скрытое порогом показа или паузой в счетчики не входит, его число - отдельно (muted)
    visible = threshold.visible()
    base = (select(Finding.status, Finding.severity, func.count())
            .where(Finding.source.notin_(PACKAGE_SOURCES), visible)
            .group_by(Finding.status, Finding.severity))
    if asset_id is not None:
        base = base.where(Finding.asset_id == asset_id)
    open_counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    accepted = false_positive = 0
    # «не затронуто» по VEX (компоненты самой панели) - пакеты образов, считаются отдельно
    na_stmt = select(func.count()).select_from(Finding).where(Finding.status == "not_affected", visible)
    if asset_id is not None:
        na_stmt = na_stmt.where(Finding.asset_id == asset_id)
    not_affected = await db.scalar(na_stmt)
    for st, sev, n in (await db.execute(base)).all():
        if st == "open":
            open_counts[sev] = n
        elif st == "accepted":
            accepted += n
        elif st == "false_positive":
            false_positive += n
    fixed_stmt = select(func.count()).select_from(Finding).where(
        Finding.status == "fixed", Finding.fixed_at >= utcnow() - timedelta(days=30),
        Finding.source.notin_(PACKAGE_SOURCES), visible)
    if asset_id is not None:
        fixed_stmt = fixed_stmt.where(Finding.asset_id == asset_id)
    pkg = (select(Finding.priority, func.count(), func.count().filter(Finding.due_at < utcnow()),
                  func.count().filter(Finding.needs_review.is_(True)))
           .where(Finding.source.in_(PACKAGE_SOURCES), Finding.status == "open", visible)
           .group_by(Finding.priority))
    if asset_id is not None:
        pkg = pkg.where(Finding.asset_id == asset_id)
    muted_stmt = select(func.count()).select_from(Finding).where(Finding.status == "open", threshold.hidden())
    if asset_id is not None:
        muted_stmt = muted_stmt.where(Finding.asset_id == asset_id)
    packages: dict[str, int] = {}
    overdue = review = 0
    for prio, n, late, rev in (await db.execute(pkg)).all():
        packages[prio or "P4"] = packages.get(prio or "P4", 0) + n
        overdue += late
        review += rev
    return FindingSummaryOut(open=open_counts, accepted=accepted, false_positive=false_positive,
                             not_affected=not_affected or 0,
                             fixed_30d=await db.scalar(fixed_stmt) or 0, packages=packages,
                             packages_overdue=overdue, packages_review=review,
                             muted=await db.scalar(muted_stmt) or 0)


async def _detail(db, finding_id: int) -> FindingDetailOut:
    row = (await db.execute(select(Finding, Asset.name).join(Asset, Asset.id == Finding.asset_id)
                            .where(Finding.id == finding_id))).first()
    if row is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    out = FindingDetailOut.model_validate(row[0])
    out.asset_name = row[1]
    events = (await db.scalars(select(FindingEvent).where(FindingEvent.finding_id == finding_id)
                               .order_by(FindingEvent.id.desc()).limit(100))).all()
    out.events = [FindingEventOut.model_validate(e) for e in events]
    out.vulns = await briefs(db, out.cves)
    out.paths = await _paths(db, row[0])
    out.copies = await provenance.finding_copies(db, row[0])
    out.mitigation = k8s_mitigation.assess(row[0], out.paths)
    out.same_package_open = await _same_package_open(db, row[0])
    out.related = await shared_place.related(db, row[0])
    return out


def _same_package(f: Finding):
    """Другие уязвимости того же пакета (того же места) на объекте."""
    return (Finding.asset_id == f.asset_id, Finding.source == f.source, Finding.location == f.location,
            Finding.id != f.id)


async def _same_package_open(db, f: Finding) -> int:
    if f.source != vendor_fix.SOURCE or not f.location:
        return 0
    return await db.scalar(select(func.count()).select_from(Finding)
                           .where(*_same_package(f), Finding.status == "open")) or 0


async def _paths(db, f: Finding) -> list[str]:
    """Где лежат копии пакета языка с этой находкой (SBOM последнего снимка). Решение Ubuntu закрыло
    часть копий - только уязвимые (basis.open_paths): в карточке остается путь к уязвимой копии."""
    if f.source != "pkg" or "@" not in f.location or f.location.startswith(("deb:", "apk:", "rpm:")):
        return []
    ptype, _, rest = f.location.partition(":")
    name, _, version = rest.rpartition("@")
    paths = sorted(set((await db.scalars(select(HostPackage.location).where(
        HostPackage.asset_id == f.asset_id, HostPackage.origin == "sbom", HostPackage.type == ptype,
        HostPackage.name == name, HostPackage.version == version, HostPackage.location != "")
        .limit(200))).all()))
    only = (f.basis or {}).get("open_paths") if f.status == "open" else None
    return [p for p in paths if not only or p in only][:50]


@router.get("/{finding_id}", response_model=FindingDetailOut)
async def get_finding(finding_id: int, _: AuthDep, db: DbDep) -> FindingDetailOut:
    return await _detail(db, finding_id)


def status_change_allowed(f: Finding, new: str) -> bool:
    """Решения человека. Открытую - принять риск или отметить ложной. Принятую или ложную - открыть снова
    или сменить решение (в том числе срок и причину). Исправленную (решил скан) - только отметить заранее:
    вернется - останется принятой или ложной; «снова открыть» ее нельзя, это решает следующий скан.
    «Не затронуто» решением «исправлено поставщиком» (решение человека) - открыть снова или сменить
    решение; «не затронуто» по VEX или решению Ubuntu ставит и снимает matcher - человеку не менять:
    его решение тут же перезаписал бы следующий прогон."""
    if f.status == "open":
        return new in ("accepted", "false_positive")
    if f.status in ("accepted", "false_positive"):
        return new in ("open", "accepted", "false_positive")
    if f.status == "fixed":
        return new in ("accepted", "false_positive")
    if f.status == findings.NOT_AFFECTED:
        return f.decision is not None
    return False


@router.post("/{finding_id}/status", response_model=FindingDetailOut)
async def change_status(finding_id: int, body: FindingStatusIn, request: Request, auth: OperatorDep,
                        db: DbDep) -> FindingDetailOut:
    f = await db.get(Finding, finding_id, with_for_update=True)
    if f is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if body.status == "false_positive" and not body.note.strip():
        # «ложное срабатывание» без пояснения потом не проверить; у принятого риска
        # причина по желанию: решение, кто и когда его принял, и так в истории
        raise errors.fail(errors.NOTE_REQUIRED)
    if body.status == "accepted" and body.accepted_until is not None and body.accepted_until <= utcnow():
        raise errors.fail(errors.BAD_DATE)
    if not status_change_allowed(f, body.status):
        raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT, f"{f.status}->{body.status}")
    await findings.set_status(db, f, body.status, auth.user.username, body.note.strip(), body.accepted_until)
    await db.commit()
    await audit.record(db, auth.user.username, "finding_status", f"#{f.id}", f"{body.status}: {body.note[:200]}",
                       client_ip(request))
    return await _detail(db, finding_id)


@router.post("/{finding_id}/vendor-fix", response_model=VendorFixOut)
async def vendor_fix_decision(finding_id: int, body: VendorFixIn, request: Request, auth: OperatorDep,
                              db: DbDep) -> VendorFixOut:
    """«Исправлено поставщиком» с доказательством и привязкой к установленной сборке (app/vendor_fix.py).

    same_package - то же решение для других открытых уязвимостей этого пакета на объекте."""
    reason, url, artifact = body.reason.strip(), body.url.strip(), body.artifact.strip()
    if why := vendor_fix.check_input(reason, url, artifact):
        raise errors.fail(errors.BAD_EVIDENCE, reason=why)
    f = await db.get(Finding, finding_id)
    if f is None:
        raise errors.fail(errors.NOT_FOUND, status.HTTP_404_NOT_FOUND)
    if why := vendor_fix.blocked(f):
        raise errors.fail(errors.BAD_EVIDENCE, status.HTTP_409_CONFLICT, reason=why)
    found = (await vendor_fix.copies(db, f.asset_id, [f.location]))[f.location]
    if why := vendor_fix.check_copies(found, body.accept_changed):
        raise errors.fail(errors.BAD_EVIDENCE, status.HTTP_409_CONFLICT, reason=why)
    # блокировки - в порядке id, как у приема находок (findings.ingest)
    cond = Finding.id == f.id
    if body.same_package:
        cond = or_(cond, and_(*_same_package(f), Finding.status == "open"))
    rows = (await db.scalars(select(Finding).where(cond).order_by(Finding.id).with_for_update()
                             .execution_options(populate_existing=True))).all()
    now = utcnow()
    applied = 0
    for row in rows:
        if vendor_fix.blocked(row) or (row.id != f.id and row.status != "open"):
            continue  # пока ждали блокировку, находку закрыл скан или решил другой человек
        vendor_fix.apply(db, row, user=auth.user.username, reason=reason, url=url, artifact=artifact, found=found,
                         now=now, accept_changed=body.accept_changed)
        applied += 1
    if not applied:
        raise errors.fail(errors.CONFLICT, status.HTTP_409_CONFLICT)
    await db.commit()
    await audit.record(db, auth.user.username, "finding_status", f"#{f.id}",
                       f"{vendor_fix.KIND} x{applied}: {reason[:150]} {url[:100]} {artifact[:60]}".strip(),
                       client_ip(request))
    return VendorFixOut(applied=applied, finding=await _detail(db, finding_id))
