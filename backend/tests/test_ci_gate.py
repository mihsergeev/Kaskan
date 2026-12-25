"""Проверка SBOM из CI (app/match/ci.py): вердикт только по полным данным и зависшие проверки.

Раньше при упавшем движке вердикт «можно» (200) выносился по результату второго, а проверка, которую matcher
не довел до конца (упал посреди нее), навсегда оставалась в running и занимала очередь пользователя. Данные
синтетические.
"""

import dataclasses
import datetime as dt

from sqlalchemy import delete, select

from app.match import ci
from app.match.osv_engine import Match
from app.models import CiCheck, Vuln
from app.sessions import utcnow


def _m(vid: str, name: str, fix: str, sev: str, engine: str = "grype") -> Match:
    return Match(engine=engine, vuln_id=vid, aliases=[], pkg_key=f"npm:{name}@1.0.0", name=name, version="1.0.0",
                 type="npm", fix=fix, severity=sev, cvss=None)


async def test_engine_failure_gives_no_ok_verdict(app, admin, factory):
    async with factory() as db:
        db.add(Vuln(id="CVE-2099-9301", title="RCE", kev=True, severity="critical", cvss_score=9.8))
        partial = CiCheck(project="ci-gate", fail_on="P2", status="running", format="cyclonedx")
        blocked = CiCheck(project="ci-gate", fail_on="P2", status="running", format="cyclonedx")
        db.add_all([partial, blocked])
        await db.flush()
        minor = _m("CVE-2099-9302", "left-pad", "1.0.1", "medium")
        # Trivy упал, Grype не нашел ничего блокирующего: «можно» по половине данных не выносится
        await ci.evaluate(db, partial, {"grype": [minor]}, {"trivy": "exit 1: db corrupted"})
        assert partial.status == "failed" and partial.verdict == ""
        assert partial.error == "incomplete: trivy: exit 1: db corrupted"
        assert partial.result["incomplete"] is True and partial.result["engines"] == ["grype"]
        assert partial.result["total"] == 1 and partial.result["errors"] == {"trivy": "exit 1: db corrupted"}
        # то, что нашел работающий движок, - «стоп» и при неполных данных
        kev = _m("CVE-2099-9301", "evil-lib", "2.0.0", "critical")
        await ci.evaluate(db, blocked, {"grype": [kev], "trivy": []}, {"trivy": "timeout"})
        assert blocked.status == "done" and blocked.verdict == "stop" and blocked.result["incomplete"] is True
        await db.commit()
        ids = partial.id, blocked.id
    try:
        r = await admin.get(f"/api/ci/checks/{ids[0]}")
        assert r.status_code == 502 and r.json()["error"].startswith("incomplete:")
        assert (await admin.get(f"/api/ci/checks/{ids[1]}")).status_code == 409
    finally:
        async with factory() as db:
            await db.execute(delete(CiCheck).where(CiCheck.id.in_(ids)))  # ci_checks между тестами не очищается
            await db.execute(delete(Vuln).where(Vuln.id == "CVE-2099-9301"))
            await db.commit()


async def test_complete_result_still_ok(app, factory):
    async with factory() as db:
        c = CiCheck(project="ci-gate", fail_on="P1", status="running", format="cyclonedx")
        db.add(c)
        await db.flush()
        minor = _m("CVE-2099-9303", "left-pad", "1.0.1", "medium")
        await ci.evaluate(db, c, {"grype": [minor], "trivy": [dataclasses.replace(minor, engine="trivy")]}, {})
        assert c.status == "done" and c.verdict == "ok" and c.result["incomplete"] is False
        await db.rollback()


async def test_stuck_running_check_fails(app, factory, monkeypatch):
    """Проверка в running дольше ci.STALE (matcher упал посреди нее) завершается ошибкой и освобождает очередь;
    идущая сейчас - не трогается. У проверок, взятых до 0075, started_at нет - по created_at."""
    now = utcnow()

    async def fake_external(sbom, b2s):
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(ci, "_run_external", fake_external)
    async with factory() as db:
        stuck = CiCheck(project="ci-stuck", fail_on="P2", status="running", format="cyclonedx", sbom=b"x",
                        started_at=now - dt.timedelta(hours=2))
        legacy = CiCheck(project="ci-stuck", fail_on="P2", status="running", format="cyclonedx", sbom=b"x",
                         created_at=now - dt.timedelta(hours=3))
        busy = CiCheck(project="ci-stuck", fail_on="P2", status="running", format="cyclonedx", sbom=b"x",
                       started_at=now - dt.timedelta(minutes=5))
        queued = CiCheck(project="ci-stuck", fail_on="P2", status="queued", format="cyclonedx", sbom=b"x")
        db.add_all([stuck, legacy, busy, queued])
        await db.commit()
        ids = [stuck.id, legacy.id, busy.id, queued.id]
    try:
        # взята и проверена та, что в очереди (и, может быть, оставленные в очереди другими тестами)
        assert await ci.tick(factory) >= 1
        async with factory() as db:
            got = {c.id: c for c in (await db.scalars(select(CiCheck).where(CiCheck.id.in_(ids)))).all()}
            for i in ids[:2]:
                assert got[i].status == "failed" and got[i].error == ci.STALE_ERROR and got[i].sbom is None
                assert got[i].finished_at is not None
            assert got[ids[2]].status == "running" and got[ids[2]].sbom == b"x"
            assert got[ids[3]].status == "done" and got[ids[3]].started_at is not None
    finally:
        async with factory() as db:
            await db.execute(delete(CiCheck).where(CiCheck.id.in_(ids)))
            await db.commit()
