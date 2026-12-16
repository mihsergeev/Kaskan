"""Пакет ОС сторонней сборки: «нет исправления» дистрибутива сверяется с записью апстрима (app/match/thirdparty.py).

Регрессия рабочей панели (15.12): Ubuntu 24.04, nginx 1.30.9-1~noble из nginx.org. Grype по трекеру Ubuntu выдал 7 CVE
«затронуто, исправления нет» (P4, «Ждем исправления»), а по записям CNA (F5) все 7 исправлены апстримом в
1.30.8/1.30.9. Здесь те же строки версий записи F5, id CVE синтетические, адреса документационные.
"""

import pytest
from sqlalchemy import select

from app.match import merge, service, services, thirdparty, ubuntu
from app.match.osv_engine import Match
from app.match.versions import third_party_build
from app.models import Finding, Vuln
from tests.conftest import make_asset
from tests.test_collector import make_report
from tests.test_ubuntu_decisions import HostMatch_delete, deb, engines_return, events, findings, post

NGINX = "1.30.9-1~noble"
PLUS = {"vendor": "F5", "product": "NGINX Plus", "versions": ["37.1.0 .. <37.3.2.1", "R33 .. <*"]}


def _f5(*versions: str) -> list:
    return [{"vendor": "F5", "product": "NGINX Open Source", "versions": list(versions)}, PLUS]


# как у семи CVE на рабочей панели: ветка 1.30 исправлена в 1.30.8 или 1.30.9, старые ветки - «.. <*»
FIXED_UPSTREAM = {
    "CVE-2099-132779": _f5("1.31.0 .. <1.31.10", "1.30.0 .. <1.30.8", "1.21.4 .. <*"),
    "CVE-2099-137663": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "0.8.21 .. <*"),
    "CVE-2099-141128": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "1.13.0 .. <*"),
    "CVE-2099-141132": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "1.23.0 .. <*"),
    "CVE-2099-141133": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "0.7.44 .. <*"),
    "CVE-2099-141135": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "1.25.0 .. <*"),
    "CVE-2099-141138": _f5("1.31.0 .. <1.31.11", "1.30.0 .. <1.30.9", "1.21.4 .. <*"),
}
AFFECTED_UPSTREAM = ("CVE-2099-150001", _f5("1.31.0 .. <1.31.12", "1.30.0 .. <1.30.10", "1.21.0 .. <*"))
NO_RECORD = "CVE-2099-150002"  # у CVE нет записи CNA о nginx
ARCHIVE = "CVE-2099-150003"  # пакет из архива Ubuntu: решение Ubuntu о нем


# ---------------------------------------------------------------- чистые функции
@pytest.mark.parametrize(("version", "third"), [
    ("1.30.9-1~noble", True), ("1.30.9-1~bookworm", True), ("1:1.30.9-1~noble", True), ("1.30.9-1.el9.ngx", True),
    ("8.3.14-1+ubuntu24.04.1+deb.sury.org+1", True), ("2.10.1-4ubuntu1.5~ppa1", True),
    ("5:27.3.1-1~ubuntu.24.04~noble", True), ("8.3.14-1.el9.remi", True),
    # архив дистрибутива и его бэкпорты, локальная пересборка его исходника, без признаков - не сторонние
    ("1.24.0-2ubuntu7.21", False), ("1.2-3~ubuntu24.04.1", False), ("1.22.1-9+deb12u3", False),
    ("1.2-3~deb12u1", False), ("1.2-3~bpo12+1", False), ("2:21.0.0-0ubuntu1~cloud0", False),
    ("1.24.0-2ubuntu7.21+local1", False), ("1.20.1-1.el9", False), ("1.30-1", False), ("2.4", False),
])
def test_third_party_build(version, third):
    assert third_party_build(version) is third


def test_product_and_cna_known():
    assert thirdparty.product("nginx") == "nginx" and thirdparty.product("apache2") == "apache_httpd"
    assert thirdparty.product("php8.3") == "php" and thirdparty.product("mariadb-10.11") == "mariadb"
    assert thirdparty.product("libxml2") == ""
    assert services.cna_known(["1.30.0 .. <1.30.9"]) and services.cna_known(["1.26.2 (fixed)"])
    # одни «не затронута»: про другие версии запись молчит (раньше по ней выходило «не затронута» для любой)
    assert not services.cna_known(["1.30.9 (unaffected)"])
    # строки, которые cna_hit не понимает: «не затронута» по ним - не ответ
    assert not services.cna_known(["R33 .. <*", "all versions"])


def _m(vid: str, version: str = NGINX, fix: str = "", ptype: str = "deb") -> merge.Merged:
    return merge.Merged(vuln_id=vid, pkg_key=f"{ptype}:nginx", name="nginx", version=version, type=ptype, fix=fix,
                        fix_state="affected", engines=["grype"])


def test_judge_by_upstream_record():
    for vid, aff in FIXED_UPSTREAM.items():
        d = thirdparty.judge(_m(vid), aff)
        assert d.kind == "not_affected" and "upstream nginx 1.30.9 is not affected" in d.note, vid
    d = thirdparty.judge(_m(AFFECTED_UPSTREAM[0]), AFFECTED_UPSTREAM[1])
    assert (d.kind, d.fix) == ("affected", "1.30.10")
    # затронута старая сборка той же ветки
    assert thirdparty.judge(_m("CVE-2099-132779", "1.30.7-1~noble"), FIXED_UPSTREAM["CVE-2099-132779"]).kind == \
        "affected"
    for aff in (None, [], [PLUS], [{"product": "NGINX Open Source", "versions": ["all versions"]}]):
        assert thirdparty.judge(_m(NO_RECORD), aff).kind == "unknown", aff
    assert thirdparty.judge(_m("CVE-2099-141138", "1.30.9-1.el9.ngx", ptype="rpm"),
                            FIXED_UPSTREAM["CVE-2099-141138"]).kind == "not_affected"
    # кандидаты: сторонняя сборка пакета ОС без исправления от дистрибутива
    assert thirdparty.candidate(_m(NO_RECORD))
    assert not thirdparty.candidate(_m(NO_RECORD, fix="1.30.10-1~noble"))
    assert not thirdparty.candidate(_m(NO_RECORD, "1.24.0-2ubuntu7.21"))
    lib = merge.Merged(vuln_id=NO_RECORD, pkg_key="python:nginx@1.30.9", name="nginx", version="1.30.9-1~noble",
                       type="python")
    assert not thirdparty.candidate(lib)


def test_finding_items():
    m = _m("CVE-2099-141138")
    thirdparty.apply(m, thirdparty.judge(m, FIXED_UPSTREAM["CVE-2099-141138"]))
    it = merge.finding(m, None, exposed=True, criticality="medium", display="nginx")
    assert it["upstream"] and it["fix_state"] == "third_party" and "no fix (affected)" not in it["evidence"]
    m = _m(NO_RECORD)
    thirdparty.apply(m, thirdparty.judge(m, None))
    it = merge.finding(m, None, exposed=True, criticality="medium", display="nginx")
    assert not it["upstream"] and it["fix_state"] == "third_party" and it["priority"] == "P4"
    assert "does not apply" in it["evidence"] and "Third-party build" in it["remediation"]
    m = _m(AFFECTED_UPSTREAM[0])
    thirdparty.apply(m, thirdparty.judge(m, AFFECTED_UPSTREAM[1]))
    it = merge.finding(m, {"severity": "medium"}, exposed=False, criticality="medium", display="nginx")
    assert it["fix_version"] == "1.30.10" and it["fix_state"] == "" and it["priority"] == "P3"


def test_ubuntu_affected_does_not_cover_third_party_build():
    rec = ubuntu.Record("vex", "VEX", "affected", version="1.24.0-2ubuntu7.21")
    v = ubuntu.judge(NGINX, [rec])
    assert v.verdict == "unknown" and v.status == "affected" and "third-party build" in v.reason
    assert ubuntu.judge("1.24.0-2ubuntu7.21", [rec]).verdict == "vulnerable"


# ---------------------------------------------------------------- сопоставление целиком
def _report(nginx: str = NGINX) -> dict:
    rep = make_report()
    rep["host"]["os"] = {"id": "ubuntu", "version_id": "24.04", "version_codename": "noble",
                         "pretty_name": "Ubuntu 24.04 LTS"}
    rep["packages"] = [deb("nginx", nginx, "nginx"), deb("libxml2", "2.9.14+dfsg-1.3ubuntu3", "libxml2")]
    comps = [{"type": "library", "name": "nginx", "version": nginx,
              "properties": [{"name": "syft:package:type", "value": "deb"}]}]
    rep["sbom"] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}
    rep["sbom_stats"] = {"format": "CycloneDX", "components": 1, "by_type": {"deb": 1}}
    return rep


def _grype(nginx: str):
    def found():
        out = [Match(engine="grype", vuln_id=v, pkg_key="deb:nginx", name="nginx", version=nginx, type="deb",
                     fix_state="not-fixed", severity="medium")
               for v in [*FIXED_UPSTREAM, AFFECTED_UPSTREAM[0], NO_RECORD]]
        out.append(Match(engine="grype", vuln_id=ARCHIVE, pkg_key="deb:libxml2", name="libxml2",
                         version="2.9.14+dfsg-1.3ubuntu3", type="deb", fix_state="not-fixed", severity="medium"))
        return out
    return found


async def test_nginx_org_build(app, admin, factory, monkeypatch):
    async with factory() as db:
        for vid, aff in [*FIXED_UPSTREAM.items(), AFFECTED_UPSTREAM]:
            db.add(Vuln(id=vid, assigner="f5", severity="medium", cvss_score=6.9, affected=aff))
        db.add(Vuln(id=NO_RECORD, severity="medium", affected=[]))
        await db.commit()
    engines_return(monkeypatch, _grype(NGINX))
    a = await make_asset(admin)
    await post(admin, a["id"], _report())
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    # семь CVE, исправленных апстримом: «не затронуто» по записи CNA, не в «Ждем исправления»
    for vid in FIXED_UPSTREAM:
        f = fs[("deb:nginx", vid)]
        assert f.status == "not_affected" and f.status_by == "CNA", (vid, f.status, f.evidence)
        assert "not affected" in f.status_note and "not from the distribution archive" in f.status_note
    f = fs[("deb:nginx", AFFECTED_UPSTREAM[0])]
    assert f.status == "open" and f.fix_version == "1.30.10" and f.fix_state == "" and "per the CNA record" in \
        f.evidence
    f = fs[("deb:nginx", NO_RECORD)]
    assert f.status == "open" and f.fix_state == "third_party" and f.priority == "P4" and not f.fix_version
    f = fs[("deb:libxml2", ARCHIVE)]
    assert f.status == "open" and f.fix_state == "affected"

    tasks = (await admin.get(f"/api/assets/{a['id']}/tasks")).json()
    items = {i["package"]: i for i in tasks["waiting"]["items"]}
    assert items["nginx"]["section"] == "foreign" and items["nginx"]["state"] == "third_party"
    assert items["nginx"]["total"] == 1  # только CVE без записи апстрима
    assert items["libxml2"]["section"] == "waiting"

    # тот же снимок еще раз: решение держится, лишних событий нет
    async with factory() as db:
        await db.execute(HostMatch_delete(a["id"]))
        await db.commit()
    assert await service.tick(factory) == 1
    first = fs[("deb:nginx", "CVE-2099-132779")]
    assert [k for k, _u, _n in await events(factory, first.id)].count("status:open->not_affected") == 1

    # откат на 1.30.7: CVE, исправленная апстримом в 1.30.8, снова открыта и с версией исправления
    engines_return(monkeypatch, _grype("1.30.7-1~noble"))
    await post(admin, a["id"], _report("1.30.7-1~noble"))
    assert await service.tick(factory) == 1
    async with factory() as db:
        f = await db.scalar(select(Finding).where(Finding.id == first.id))
    assert f.status == "open" and f.fix_version == "1.30.8"
    ev = await events(factory, first.id)
    assert ev[-1][0] == "status:not_affected->open" and "upstream no longer says not affected" in ev[-1][2]
