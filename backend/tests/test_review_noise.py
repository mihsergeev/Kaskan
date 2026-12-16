"""«На разборе» без шума: метка только там, где второй движок мог найти уязвимость, и где от этого что-то зависит."""

import datetime as dt

from app.match import merge, service
from app.match.osv_engine import Match
from app.models import EolProduct
from app.sessions import utcnow
from tests.test_db_roles import denied, roles  # noqa: F401 - фикстура ролей базы

ALL = {"osv", "grype", "trivy"}


def _m(engine, name="linux", ptype="deb", vid="CVE-2099-8001", fix="", state="wont-fix"):
    return Match(engine=engine, vuln_id=vid, pkg_key=f"{ptype}:{name}", name=name, version="1", type=ptype,
                 fix=fix, fix_state=state)


def _one(results, osv_os=True):
    out = merge.merge(results, ALL, osv_os=osv_os)
    assert len(out) == 1
    return out[0]


def test_kernel_found_by_grype_only():
    # ядро на поддерживаемой Ubuntu: OSV должен был его найти - на разборе (Trivy ядро не проверяет)
    assert _one({"grype": [_m("grype")]}).needs_review
    # Ubuntu вне стандартной поддержки: OSV выпуск больше не покрывает, Trivy - ядро; второго движка нет
    assert not _one({"grype": [_m("grype")]}, osv_os=False).needs_review


def test_other_os_package_still_checked_by_trivy():
    # не ядро: Trivy пакет видит, расхождение остается на разборе и вне поддержки
    m = _one({"grype": [_m("grype", name="openssl")]}, osv_os=False)
    assert set(merge.covering(m, ALL, False)) == {"grype", "trivy"} and m.needs_review
    # пакеты языков OSV покрывает всегда: конец поддержки ОС их не касается
    lang = _one({"grype": [_m("grype", name="requests", ptype="python")]}, osv_os=False)
    assert set(merge.covering(lang, ALL, False)) == ALL


def _finding(m, **vuln):
    return merge.finding(m, {"severity": "high", "cvss_score": 7.5, **vuln}, exposed=False, criticality="medium",
                         display=m.name)


def test_p4_without_fix_is_not_under_review():
    m = _one({"grype": [_m("grype", name="openssl")]})
    f = _finding(m)
    assert (f["priority"], f["needs_review"]) == ("P4", False)
    # опасное без исправления (KEV) - задача «ограничьте доступ», расхождение важно
    f = _finding(m, kev=True)
    assert (f["priority"], f["needs_review"]) == ("P1", True)
    # с исправлением - будет задача обновить, проверить стоит
    fixed = _one({"grype": [_m("grype", name="openssl", fix="3.0.2-1", state="fixed")]})
    assert _finding(fixed)["needs_review"]


async def test_osv_covers_os_by_end_of_standard_support(app, factory):
    today = utcnow().date()
    async with factory() as db:
        db.add(EolProduct(name="ubuntu", releases=[
            {"name": "20.04", "eolFrom": (today - dt.timedelta(days=30)).isoformat()},
            {"name": "22.04", "eolFrom": (today + dt.timedelta(days=300)).isoformat()},
            {"name": "26.04", "eolFrom": None},
        ]))
        await db.commit()
        assert not await service.osv_covers_os(db, "ubuntu", "20.04")
        assert await service.osv_covers_os(db, "ubuntu", "22.04")
        assert await service.osv_covers_os(db, "ubuntu", "26.04")
        # нет данных о выпуске или не Ubuntu - считаем, что покрывает (как раньше)
        assert await service.osv_covers_os(db, "ubuntu", "18.04")
        assert await service.osv_covers_os(db, "debian", "11")
        assert await service.osv_covers_os(db, "ubuntu", "")


async def test_matcher_role_reads_eol_only(app, factory, roles):  # noqa: F811
    async with roles["matcher"]() as db:
        assert await service.osv_covers_os(db, "ubuntu", "20.04")
    await denied(roles["matcher"], "INSERT INTO eol_products (name) VALUES ('x')")
