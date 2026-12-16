"""Проверки SBOM из CI в matcher: Grype и Trivy по присланному SBOM, приоритеты, вердикт.

Результат в находки не попадает: сборка еще не выкачена ни на один актив.
"""

import logging

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.match import merge
from app.match.service import _run_external
from app.models import CiCheck, Vuln
from app.sessions import utcnow

log = logging.getLogger("kaskan.match")
PRIO_RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
KEEP = 500
TOP = 50
NO_SBOM = [defer(CiCheck.sbom)]  # SBOM на записи результата уже не нужен


async def evaluate(db: AsyncSession, c: CiCheck, results: dict, errors: dict) -> None:
    ok = {e for e in ("grype", "trivy") if e in results and e not in errors}
    if not ok:
        c.status, c.error = "failed", ("; ".join(f"{k}: {v}" for k, v in errors.items()) or "no engines")[:500]
        return
    merged = merge.merge(results, ok)
    cve_ids = list({m.vuln_id for m in merged if m.vuln_id.startswith("CVE-")})
    vulns: dict[str, dict] = {}
    for i in range(0, len(cve_ids), 2000):
        for v in (await db.scalars(select(Vuln).where(Vuln.id.in_(cve_ids[i:i + 2000])))).all():
            vulns[v.id] = {"severity": v.severity, "cvss_score": v.cvss_score, "kev": v.kev, "epss": v.epss,
                           "exploits": bool(v.exploits), "title": v.title, "description": v.description}
    items = []
    for m in merged:
        f = merge.finding(m, vulns.get(m.vuln_id), exposed=False, criticality="medium",
                          display=f"{m.name} {m.version}")
        items.append({"id": m.vuln_id, "package": m.name, "version": m.version, "fix": m.fix or "",
                      "type": m.type, "severity": f["severity"], "priority": f.get("priority", ""),
                      "kev": bool((vulns.get(m.vuln_id) or {}).get("kev")), "engines": list(m.engines)})
    items.sort(key=lambda x: (PRIO_RANK.get(x["priority"], 9), x["id"]))
    counts: dict[str, int] = {}
    for it in items:
        counts[it["priority"] or "-"] = counts.get(it["priority"] or "-", 0) + 1
    limit = PRIO_RANK[c.fail_on]
    blocking = [it for it in items if PRIO_RANK.get(it["priority"], 9) <= limit]
    c.verdict = "stop" if blocking else "ok"
    c.status = "done"
    c.result = {"total": len(items), "counts": counts, "blocking": len(blocking), "engines": sorted(ok),
                "errors": errors, "top": items[:TOP]}


async def tick(factory) -> int:
    """Берет проверки из очереди по одной; два экземпляра matcher не возьмут одну и ту же.

    Транзакция не открыта, пока работают Grype и Trivy: проверка забирается короткой
    транзакцией (status=running), движки идут без соединения с БД, результат пишется
    второй короткой транзакцией, если проверка за это время не исчезла."""
    done = 0
    for _ in range(5):
        async with factory() as db:
            c = await db.scalar(select(CiCheck).where(CiCheck.status == "queued").order_by(CiCheck.id)
                                .limit(1).with_for_update(skip_locked=True))
            if c is None:
                await db.rollback()
                break
            c.status = "running"
            check_id, sbom = c.id, c.sbom
            await db.commit()
        failure = ""
        try:
            results, errors = await _run_external(sbom, {})
        except Exception as exc:  # noqa: BLE001
            log.exception("ci check %s failed", check_id)
            results, errors, failure = {}, {}, f"{type(exc).__name__}"
        del sbom
        async with factory() as db:
            c = await db.get(CiCheck, check_id, with_for_update=True, options=NO_SBOM)
            if c is None or c.status != "running":
                await db.rollback()  # проверку удалили, пока работали движки
                continue
            if not failure:
                try:
                    await evaluate(db, c, results, errors)
                except Exception as exc:  # noqa: BLE001
                    log.exception("ci check %s failed", check_id)
                    await db.rollback()
                    c = await db.get(CiCheck, check_id, with_for_update=True, options=NO_SBOM)
                    if c is None:
                        continue
                    failure = f"{type(exc).__name__}"
            if failure:
                c.status, c.error = "failed", failure[:500]
            c.finished_at = utcnow()
            # SBOM нужен только движкам: проверка завершена, повторно ее не запускают и SBOM не отдают
            c.sbom = None
            log.info("ci check %s %s: %s %s", c.id, c.project, c.status, c.verdict)
            # старые проверки (и их SBOM) не копим
            edge = await db.scalar(select(CiCheck.id).order_by(CiCheck.id.desc()).offset(KEEP).limit(1))
            if edge:
                await db.execute(delete(CiCheck).where(CiCheck.id <= edge))
            await db.commit()
            done += 1
    return done
