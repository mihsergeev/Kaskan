"""Решения Ubuntu для установленной копии компонента (app/match/ubuntu.py).

Сценарии приемки на синтетических снимках Ubuntu 26.04: метапакет-переключатель coreutils,
две копии jaraco.context с разными владельцами, setuptools со статусом Vulnerable, исправление ->
повторный скан -> откат -> отзыв основания, старый снимок без владельцев, сторонние копии с
похожей версией, неполный фид, другой хост. Данные синтетические, адреса документационные.
"""

import gzip
import io
import json
import lzma
import tarfile
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.collector import report as collector_report
from app.feeds import parse, sources, store
from app.match import engines, service, ubuntu
from app.match.osv_engine import Match
from app.models import AppSetting, Finding, FindingEvent, HostPackage, HostSnapshot, UbuntuVex
from tests.conftest import make_asset
from tests.test_collector import make_report
from tests.test_match import _load_osv, _osv_doc

ECO = "Ubuntu:26.04:LTS"
SYS = "/usr/lib/python3/dist-packages"
JARACO = f"{SYS}/jaraco.context-6.0.1.dist-info/METADATA"
VENDORED = f"{SYS}/setuptools/_vendor/jaraco.context-5.3.0.dist-info/METADATA"
VENDORED_SAME = f"{SYS}/setuptools/_vendor/jaraco.context-6.0.1.dist-info/METADATA"
VENV = "/opt/app/venv/lib/python3.14/site-packages/jaraco.context-6.0.1.dist-info/METADATA"
JWT = f"{SYS}/PyJWT-2.10.1.dist-info/METADATA"
SETUPTOOLS = f"{SYS}/setuptools-78.1.1.dist-info/METADATA"


def deb(name, version, source="", source_version=""):
    p = {"name": name, "version": version, "arch": "amd64", "type": "deb"}
    if source:
        p["source"] = source
        p["source_version"] = source_version or version
    return p


def comp(name, version, path, ptype="python"):
    return {"type": "library", "name": name, "version": version,
            "properties": [{"name": "syft:package:type", "value": ptype},
                           {"name": "syft:location:0:path", "value": path}]}


def ubuntu_report(packages, components, owners=None, checked=True):
    rep = make_report()
    rep["host"]["os"] = {"id": "ubuntu", "version_id": "26.04", "version_codename": "resolute",
                         "pretty_name": "Ubuntu 26.04 LTS"}
    rep["host"]["kernel"] = {"release": "7.0.0-28-generic", "installed": ["7.0.0-28-generic"]}
    rep["packages"] = packages
    rep["sbom"] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    rep["sbom_stats"] = {"format": "CycloneDX", "components": len(components), "by_type": {"python": len(components)}}
    if owners is not None:
        rep["file_owners"] = {"checked": checked, "paths": len(components), "owners": owners}
    return rep


def m(engine, vuln, pkg_key, name, version, ptype, fix=""):
    return Match(engine=engine, vuln_id=vuln, pkg_key=pkg_key, name=name, version=version, type=ptype, fix=fix,
                 fix_state="fixed" if fix else "", severity="high")


def lang(vuln, name, version, fix="99.0"):
    """Находка Grype и Trivy по upstream-версии пакета языка: о ревизии Ubuntu они не знают."""
    key = f"python:{name}@{version}"
    return [m(e, vuln, key, name, version, "python", fix) for e in ("grype", "trivy")]


def engines_return(monkeypatch, matches_fn):
    calls = []

    async def fake(sbom, b2s):
        calls.append(1)
        found = matches_fn()
        return {"grype": [x for x in found if x.engine == "grype"],
                "trivy": [x for x in found if x.engine == "trivy"]}, {}

    monkeypatch.setattr(service, "_run_external", fake)
    monkeypatch.setattr(engines, "db_version", lambda engine: f"{engine}-db-1")
    return calls


async def rule(factory, value="on"):
    async with factory() as db:
        row = await db.get(AppSetting, ubuntu.RULE_KEY)
        if row is None:
            db.add(AppSetting(key=ubuntu.RULE_KEY, value=value))
        else:
            row.value = value
        await db.commit()


async def vex(factory, rows):
    async with factory() as db:
        await store.upsert_ubuntu_vex(db, [{"release": "26.04", "justification": "", "note": "", **r} for r in rows])
        await store.bump_generation(db, store.UBUNTU_GENERATION)
        await db.commit()


async def post(admin, asset_id, rep):
    r = await admin.post(f"/api/assets/{asset_id}/report", content=gzip.compress(json.dumps(rep).encode()))
    assert r.status_code == 200, r.text


async def findings(factory, asset_id):
    async with factory() as db:
        rows = (await db.scalars(select(Finding).where(Finding.asset_id == asset_id, Finding.source == "pkg"))).all()
        return {(f.location, f.rule_id): f for f in rows}


async def events(factory, finding_id):
    async with factory() as db:
        return [(e.kind, e.username, e.note) for e in (await db.scalars(
            select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.id))).all()]


# ---------------------------------------------------------------- чистые функции
def test_judge_versions_conflicts_and_foreign_builds():
    osv_fixed = ubuntu.Record("osv", "UBUNTU-CVE-2099-1", "ranges", doc={"r": [{"i": "0", "f": "2.10.1-4ubuntu1.3"}]})
    usn = ubuntu.Record("osv", "USN-9001-1", "ranges", doc={"r": [{"i": "0", "f": "2.10.1-4ubuntu1.3"}]})
    v = ubuntu.judge("2.10.1-4ubuntu1.5", [osv_fixed, usn])
    assert (v.verdict, v.fixed, v.advisory) == ("fixed", "2.10.1-4ubuntu1.3", "USN-9001-1")  # бюллетень USN - первым
    v = ubuntu.judge("2.10.1-4ubuntu1.1", [osv_fixed])
    assert v.verdict == "vulnerable" and v.fixed == "2.10.1-4ubuntu1.3"
    # epoch и тильда: 1:1.0~rc1 новее 0:9.9, 1.0~rc1 старше 1.0
    assert ubuntu.judge("1:1.0~rc1", [ubuntu.Record("vex", "VEX", "fixed", version="9.9")]).verdict == "fixed"
    assert ubuntu.judge("1.0~rc1", [ubuntu.Record("vex", "VEX", "fixed", version="1.0")]).verdict == "vulnerable"
    # «не затронуто» - для оцененной сборки и новее, более старая не подтверждена
    na = ubuntu.Record("vex", "VEX", "not_affected", version="6.0.1-2", note="vulnerable_code_not_present")
    assert ubuntu.judge("6.0.1-2", [na]).verdict == "not_affected"
    assert ubuntu.judge("6.0.1-1", [na]).verdict == "unknown"
    # Vulnerable и Needs evaluation держат находку открытой, конфликт записей - тоже
    assert ubuntu.judge("1.0", [ubuntu.Record("vex", "VEX", "affected")]).verdict == "vulnerable"
    assert ubuntu.judge("1.0", [ubuntu.Record("vex", "VEX", "under_investigation")]).verdict == "pending"
    unfixed = ubuntu.Record("osv", "UBUNTU-CVE-2099-2", "ranges", doc={"r": [{"i": "0"}]})
    conflict = ubuntu.judge("6.0.1-2", [na, unfixed])
    assert conflict.verdict == "vulnerable" and "conflicting" in conflict.reason
    # сторонняя пересборка той же upstream-версии: dpkg считает ее новее, но патча Ubuntu в ней может не быть
    foreign = ubuntu.judge("2.10.1-4+ppa1", [osv_fixed])
    assert foreign.verdict == "unknown" and "local or third-party rebuild" in foreign.reason
    assert ubuntu.judge("2.10.1-4ubuntu1.3+esm1", [osv_fixed]).verdict == "fixed"
    # локальная пересборка исправленной ревизии Ubuntu (+local1): dpkg считает ее новее, но без доверенного
    # манифеста это не исправление Ubuntu - ни fixed, ни not_affected (handoff 29.11, правило 4)
    for local in ("2.10.1-4ubuntu1.5+local1", "2.10.1-4ubuntu1.5~ppa1", "2.10.1-4ubuntu1.5+b1"):
        v = ubuntu.judge(local, [osv_fixed])
        assert v.verdict == "unknown" and "local or third-party rebuild" in v.reason, local
    assert ubuntu.judge("6.0.1-2+local1", [na]).verdict == "unknown"
    # а уязвимую локальную сборку видно как уязвимую
    assert ubuntu.judge("2.10.1-4ubuntu1.1+local1", [osv_fixed]).verdict == "vulnerable"


def test_archive_build_revisions():
    for v in ("2.10.1-4ubuntu1.5", "78.1.1-0.1build1", "6.0.1-2", "1:2.53.0-1ubuntu1.1", "9.7-3ubuntu2.1",
              "1.2-1ubuntu0.1~24.04.1", "20260816ubuntu0.26.04.2", "0.0.0~ubuntu25", "2.78+ubuntu26.04",
              "2.10.1-4ubuntu1.3+esm1", "2.19.2+dfsg-1", "7.0.0-28.28", "1.0~rc1"):
        assert ubuntu.archive_build(v), v
    for v in ("78.1.1-0.1build1+local1", "25.5.0-5ubuntu0.2+local1", "2.19.2+dfsg-1local1", "1.0-1~ppa1",
              "1.0-1ubuntu1~ppa2", "1.0-2+b1", "1.0-1+custom", "1.0-1ubuntu1+local", "2.78+local1"):
        assert not ubuntu.archive_build(v), v
    assert ubuntu.release_label("26.04") == "26.04 LTS" and ubuntu.release_label("25.10") == "25.10"


def test_parse_canonical_openvex():
    doc = {"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
        {"vulnerability": {"name": "CVE-2099-23949"}, "status": "not_affected",
         "justification": "vulnerable_code_not_present", "impact_statement": "related, not affected",
         "products": [{"@id": "pkg:deb/ubuntu/jaraco.context@6.0.1-2?arch=source&distro=resolute"},
                      {"@id": "pkg:deb/ubuntu/python3-jaraco.context@6.0.1-2?arch=amd64&distro=resolute"},
                      {"@id": "pkg:deb/ubuntu/jaraco.context@4.3.0-1?arch=source&distro=noble"},
                      {"@id": "pkg:deb/ubuntu/jaraco.context@6.0.1-2%2Besm1?arch=source&distro=esm-apps/resolute"},
                      {"@id": "pkg:deb/ubuntu/linux@7.0.0-28.28?arch=source&distro=resolute"},
                      {"@id": "javascript:alert(1)"}]},
        {"vulnerability": {"name": "CVE-2099-59890"}, "status": "affected",
         "products": [{"@id": "pkg:deb/ubuntu/setuptools@78.1.1-0.1build1?arch=source&distro=resolute"}]},
        {"vulnerability": {"name": "not-a-cve"}, "status": "fixed",
         "products": [{"@id": "pkg:deb/ubuntu/x@1?arch=source&distro=resolute"}]},
        {"vulnerability": {"name": "CVE-2099-1"}, "status": "bogus",
         "products": [{"@id": "pkg:deb/ubuntu/x@1?arch=source&distro=resolute"}]},
    ]}
    rows = parse.parse_ubuntu_vex(doc, {"resolute": "26.04"}, skip=ubuntu.is_kernel_source)
    assert rows == [
        {"release": "26.04", "package": "jaraco.context", "cve": "CVE-2099-23949", "status": "not_affected",
         "version": "6.0.1-2", "justification": "vulnerable_code_not_present", "note": "related, not affected"},
        {"release": "26.04", "package": "setuptools", "cve": "CVE-2099-59890", "status": "affected",
         "version": "78.1.1-0.1build1", "justification": "", "note": ""},
    ]


def _vex_archive(path, docs):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for i, doc in enumerate(docs):
            data = json.dumps(doc).encode()
            info = tarfile.TarInfo(f"vex/cve/2099/CVE-2099-{i}.json")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    path.write_bytes(lzma.compress(raw.getvalue()))


def _vex_doc(cve, pkg, status, version, distro="resolute"):
    return {"statements": [{"vulnerability": {"name": cve}, "status": status,
                            "products": [{"@id": f"pkg:deb/ubuntu/{pkg}@{version}?arch=source&distro={distro}"}]}]}


async def test_vex_feed_guards_against_truncated_archive(app, admin, factory, monkeypatch, tmp_path):
    """Неполный фид не закрывает находки массово: обрезанный архив и потеря половины заявлений -
    ошибка источника, прежние данные остаются."""
    a = await make_asset(admin)
    await post(admin, a["id"], ubuntu_report([deb("python3-jwt", "2.10.1-4ubuntu1.5", "pyjwt")], []))
    docs = [_vex_doc(f"CVE-2099-{1000 + i}", "pyjwt", "fixed", "2.10.1-4ubuntu1.2") for i in range(1, 41)]
    docs.append(_vex_doc("CVE-2099-9999", "pyjwt", "fixed", "1.0", distro="noble"))
    archive = tmp_path / "vex.tar.xz"
    _vex_archive(archive, docs)

    async def fake_download(ctx, url, name):
        return archive

    class Http:
        stamp = "v1"

        async def head(self, url, **kw):
            return SimpleNamespace(status_code=200, headers={"etag": self.stamp})

    monkeypatch.setattr(sources, "download", fake_download)
    monkeypatch.setattr(sources, "UBUNTU_VEX_MIN_DOCS", 10)
    http = Http()
    ctx = sources.Ctx(factory=factory, http=http, workdir=tmp_path, cursor="", settings=None)
    n, cursor = await sources.ubuntu_vex(ctx)
    assert n == 40 and json.loads(cursor) == {"stamp": "v1", "releases": ["26.04"]}
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(UbuntuVex)) == 40
        gen = (await db.get(AppSetting, store.UBUNTU_GENERATION)).value
    # архив не менялся - прохода нет
    assert (await sources.ubuntu_vex(sources.Ctx(factory=factory, http=http, workdir=tmp_path, cursor=cursor,
                                                 settings=None)))[0] == 0
    # новый архив без большей части заявлений - ошибка, база прежняя
    http.stamp = "v2"
    _vex_archive(archive, docs[:12])
    with pytest.raises(sources.FeedError):
        await sources.ubuntu_vex(sources.Ctx(factory=factory, http=http, workdir=tmp_path, cursor=cursor,
                                             settings=None))
    # архив обрезан совсем
    _vex_archive(archive, docs[:3])
    with pytest.raises(sources.FeedError):
        await sources.ubuntu_vex(sources.Ctx(factory=factory, http=http, workdir=tmp_path, cursor=cursor,
                                             settings=None))
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(UbuntuVex)) == 40
        assert (await db.get(AppSetting, store.UBUNTU_GENERATION)).value == gen
    # отозванное заявление уходит, остальные не переписываются
    _vex_archive(archive, docs[1:])
    n, _ = await sources.ubuntu_vex(sources.Ctx(factory=factory, http=http, workdir=tmp_path, cursor=cursor,
                                                settings=None))
    assert n == 1


# ---------------------------------------------------------------- прием отчета
async def test_report_stores_file_owners(app, admin, factory):
    a = await make_asset(admin)
    rep = ubuntu_report(
        [deb("python3-jaraco.context", "6.0.1-2", "jaraco.context"), deb("python3-setuptools", "78.1.1-0.1build1",
                                                                         "setuptools")],
        [comp("jaraco.context", "6.0.1", JARACO), comp("jaraco.context", "5.3.0", VENDORED),
         comp("jaraco.context", "6.0.1", VENV), comp("ghost", "1.0", f"{SYS}/ghost-1.0.dist-info/METADATA")],
        owners={JARACO: "python3-jaraco.context", VENDORED: "python3-setuptools:amd64",
                f"{SYS}/ghost-1.0.dist-info/METADATA": "python3-ghost"})
    await post(admin, a["id"], rep)
    async with factory() as db:
        rows = {r.location: r for r in (await db.scalars(select(HostPackage).where(
            HostPackage.asset_id == a["id"], HostPackage.origin == "sbom"))).all()}
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == a["id"]))
    assert (rows[JARACO].owner, rows[JARACO].owner_source, rows[JARACO].owner_source_version) == (
        "python3-jaraco.context", "jaraco.context", "6.0.1-2")
    assert rows[VENDORED].owner == "python3-setuptools" and rows[VENDORED].owner_source == "setuptools"
    assert rows[VENV].owner == ""
    # владелец, которого нет среди установленных deb, связь не подтверждает
    assert rows[f"{SYS}/ghost-1.0.dist-info/METADATA"].owner == ""
    # в отчете снимка - только сводка, сами пути уже в host_packages
    assert snap.report["file_owners"] == {"checked": True, "paths": 4, "error": ""}
    assert collector_report.sbom_packages(rep["sbom"])[0]["owner"] == ""


# ---------------------------------------------------------------- сценарии приемки
COREUTILS = [deb("coreutils", "9.7-3ubuntu2.1+0.0.0~ubuntu25", "coreutils-from", "0.0.0~ubuntu25"),
             deb("gnu-coreutils", "9.7-3ubuntu2.1", "coreutils")]
COREUTILS_CVES = ("CVE-2099-5278", "CVE-2099-56391")


def _coreutils_matches():
    # Grype сверил бинарный coreutils по имени с бюллетенями исходного coreutils
    return [m(e, c, "deb:coreutils-from", "coreutils-from", "0.0.0~ubuntu25", "deb", "9.7-3ubuntu2.1")
            for c in COREUTILS_CVES for e in ("grype", "trivy")]


async def test_coreutils_switch_metapackage(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, _coreutils_matches)
    await _load_osv(factory, [_osv_doc(f"UBUNTU-{c}", c, ECO, "coreutils", fixed="9.7-3ubuntu2.1")
                              for c in COREUTILS_CVES]
                    + [{**_osv_doc("USN-9697-1", COREUTILS_CVES[0], ECO, "coreutils", fixed="9.7-3ubuntu2.1"),
                        "aliases": list(COREUTILS_CVES)}])
    await rule(factory)
    a = await make_asset(admin)
    await post(admin, a["id"], ubuntu_report(COREUTILS, []))
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    for c in COREUTILS_CVES:
        f = fs[("deb:coreutils-from", c)]
        assert f.status == "not_affected" and f.status_by == "Ubuntu", f.status_note
        b = f.basis
        assert b["resolved"] and b["kind"] == "meta" and b["release"] == "26.04 LTS"
        copy = b["copies"][0]
        assert copy["package"] == "coreutils" and copy["target"] == "coreutils"
        assert copy["via"][0]["package"] == "gnu-coreutils" and copy["via"][0]["fixed"] == "9.7-3ubuntu2.1"
        assert copy["advisory"] == "USN-9697-1" and b["url"].endswith("/notices/USN-9697-1")
    # метапакет не дает активной находки: в задачах и счетчиках его нет
    summ = (await admin.get(f"/api/findings/summary?asset_id={a['id']}")).json()
    assert sum(summ["packages"].values()) == 0 and summ["not_affected"] == 2
    detail = (await admin.get(f"/api/findings/{fs[('deb:coreutils-from', COREUTILS_CVES[0])].id}")).json()
    assert detail["basis"]["kind"] == "meta" and detail["status_by"] == "Ubuntu"

    # подставили уязвимую сборку GNU: находка открывается у исходного coreutils, метапакет - нет
    vulnerable = [COREUTILS[0], deb("gnu-coreutils", "9.7-3ubuntu2", "coreutils")]
    await post(admin, a["id"], ubuntu_report(vulnerable, []))
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    gnu = fs[("deb:coreutils", COREUTILS_CVES[0])]
    assert gnu.status == "open" and gnu.fix_version == "9.7-3ubuntu2.1"
    assert gnu.basis["kind"] == "vulnerable" and gnu.basis["copies"][0]["package"] == "gnu-coreutils"
    meta = fs[("deb:coreutils-from", COREUTILS_CVES[0])]
    assert meta.status == "not_affected" and "kept at deb:coreutils" in meta.basis["copies"][0]["reason"]


async def test_jaraco_system_copy_fixed_vendored_copy_stays(app, admin, factory, monkeypatch):
    cve = "CVE-2099-23949"
    pkgs = [deb("python3-jaraco.context", "6.0.1-2", "jaraco.context"),
            deb("python3-setuptools", "78.1.1-0.1build1", "setuptools")]
    engines_return(monkeypatch, lambda: lang(cve, "jaraco.context", "6.0.1") + lang(cve, "jaraco.context", "5.3.0"))
    await vex(factory, [{"package": "jaraco.context", "cve": cve, "status": "not_affected", "version": "6.0.1-2",
                         "justification": "vulnerable_code_not_present"}])
    await rule(factory)
    a = await make_asset(admin)
    await post(admin, a["id"], ubuntu_report(pkgs, [comp("jaraco.context", "6.0.1", JARACO),
                                                    comp("jaraco.context", "5.3.0", VENDORED)],
                                             owners={JARACO: "python3-jaraco.context", VENDORED: "python3-setuptools"}))
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    system = fs[("python:jaraco.context@6.0.1", cve)]
    assert system.status == "not_affected" and system.basis["kind"] == "not_affected"
    assert system.basis["copies"][0]["path"] == JARACO and system.basis["copies"][0]["reason"] == \
        "vulnerable_code_not_present"
    vendored = fs[("python:jaraco.context@5.3.0", cve)]
    assert vendored.status == "open" and vendored.basis is None  # у setuptools своего решения нет
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    py = [i for i in up["items"] if i["type"] == "python"]
    assert len(py) == 1 and py[0]["locations"] == [VENDORED]

    # те же две копии одной upstream-версии с разными владельцами: находка одна, открыта по вложенной
    engines_return(monkeypatch, lambda: lang(cve, "jaraco.context", "6.0.1"))
    await post(admin, a["id"], ubuntu_report(pkgs, [comp("jaraco.context", "6.0.1", JARACO),
                                                    comp("jaraco.context", "6.0.1", VENDORED_SAME)],
                                             owners={JARACO: "python3-jaraco.context",
                                                     VENDORED_SAME: "python3-setuptools"}))
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[("python:jaraco.context@6.0.1", cve)]
    assert f.status == "open" and not f.basis["resolved"] and f.basis["open_paths"] == [VENDORED_SAME]
    verdicts = {c["path"]: c["verdict"] for c in f.basis["copies"]}
    assert verdicts == {JARACO: "not_affected", VENDORED_SAME: "unknown"}
    assert [(e[0], e[1]) for e in await events(factory, f.id)][-1] == ("status:not_affected->open", "Ubuntu")
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    py = next(i for i in up["items"] if i["type"] == "python")
    assert py["locations"] == [VENDORED_SAME]
    # в карточке активной находки - путь уязвимой копии, системная (исправленная) не показывается
    detail = (await admin.get(f"/api/findings/{f.id}")).json()
    assert detail["status"] == "open" and detail["basis"]["open_paths"] == [VENDORED_SAME]
    assert detail["paths"] == [VENDORED_SAME]


async def test_setuptools_vulnerable_stays_open(app, admin, factory, monkeypatch):
    cve = "CVE-2099-59890"
    engines_return(monkeypatch, lambda: lang(cve, "setuptools", "78.1.1"))
    await _load_osv(factory, [_osv_doc(f"UBUNTU-{cve}", cve, ECO, "setuptools")])  # Vulnerable, исправления нет
    await vex(factory, [{"package": "setuptools", "cve": cve, "status": "affected", "version": "78.1.1-0.1build1"}])
    await rule(factory)
    a = await make_asset(admin)
    await post(admin, a["id"], ubuntu_report([deb("python3-setuptools", "78.1.1-0.1build1", "setuptools")],
                                             [comp("setuptools", "78.1.1", SETUPTOOLS)],
                                             owners={SETUPTOOLS: "python3-setuptools"}))
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[("python:setuptools@78.1.1", cve)]
    assert f.status == "open" and f.basis["kind"] == "vulnerable" and not f.basis["resolved"]
    assert f.basis["copies"][0]["status"] == "affected"
    assert f.basis["url"] == f"https://ubuntu.com/security/{cve}"


JWT_CVE = "CVE-2099-101917"


def _jwt_report(version, owners=True):
    return ubuntu_report([deb("python3-jwt", version, "pyjwt")], [comp("PyJWT", "2.10.1", JWT)],
                         owners={JWT: "python3-jwt"} if owners else None)


async def test_fix_rescan_rollback_and_revoked_basis(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: lang(JWT_CVE, "PyJWT", "2.10.1"))
    await _load_osv(factory, [_osv_doc(f"UBUNTU-{JWT_CVE}", JWT_CVE, ECO, "pyjwt", fixed="2.10.1-4ubuntu1.3")])
    await rule(factory)
    a = await make_asset(admin)
    key = ("python:PyJWT@2.10.1", JWT_CVE)

    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[key]
    assert f.status == "not_affected" and f.status_by == "Ubuntu"
    assert f.status_note.startswith("Fixed by Ubuntu 26.04 LTS: python3-jwt 2.10.1-4ubuntu1.5 installed, "
                                    "fixed since 2.10.1-4ubuntu1.3")
    first = await events(factory, f.id)
    assert [e[0] for e in first] == ["opened", "status:open->not_affected"]

    # та же сборка, новый снимок и пересопоставление: событий не прибавилось
    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    async with factory() as db:
        await db.execute(HostMatch_delete(a["id"]))
        await db.commit()
    assert await service.tick(factory) == 1
    assert await events(factory, f.id) == first

    # откат пакета: находка снова активна, переход и причина в истории
    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.1"))
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[key]
    assert f.status == "open" and f.status_by == ""
    kind, user, note = (await events(factory, f.id))[-1]
    assert (kind, user) == ("status:not_affected->open", "Ubuntu") and "fixed in 2.10.1-4ubuntu1.3" in note

    # исправленную ревизию поставили снова
    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    assert await service.tick(factory) == 1
    assert (await findings(factory, a["id"]))[key].status == "not_affected"

    # Canonical отозвала бюллетень: основания нет - находка открыта, без нового снимка
    async with factory() as db:
        await store.upsert_osv(db, [], drop=[f"UBUNTU-{JWT_CVE}"])
        await db.commit()
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[key]
    assert f.status == "open" and f.basis is None
    assert (await events(factory, f.id))[-1][:2] == ("status:not_affected->open", "Ubuntu")
    kinds = [e[0] for e in await events(factory, f.id)]
    assert kinds.count("status:open->not_affected") == 2 and kinds.count("status:not_affected->open") == 2


def HostMatch_delete(asset_id):  # noqa: N802 - короткий помощник для пересопоставления того же снимка
    from sqlalchemy import delete

    from app.models import HostMatch

    return delete(HostMatch).where(HostMatch.asset_id == asset_id)


async def test_no_closing_without_proof(app, admin, factory, monkeypatch):
    """Старый снимок без владельцев, копия из pip рядом, сторонний пакет с похожей версией,
    неполный фид, другой хост: автоматического закрытия нет."""
    engines_return(monkeypatch, lambda: lang(JWT_CVE, "PyJWT", "2.10.1"))
    await _load_osv(factory, [_osv_doc(f"UBUNTU-{JWT_CVE}", JWT_CVE, ECO, "pyjwt", fixed="2.10.1-4ubuntu1.3")])
    await rule(factory)
    key = ("python:PyJWT@2.10.1", JWT_CVE)

    # старый агент: владельцев файлов в снимке нет
    old = await make_asset(admin, "host", "192.0.2.21", "old-agent")
    await post(admin, old["id"], _jwt_report("2.10.1-4ubuntu1.5", owners=False))
    # сторонний репозиторий пересобрал пакет: ревизия «новее» по dpkg, но не из Ubuntu
    ppa = await make_asset(admin, "host", "192.0.2.22", "ppa")
    await post(admin, ppa["id"], _jwt_report("2.10.1-4+ppa1"))
    # pip поставил ту же версию мимо dpkg
    pip = await make_asset(admin, "host", "192.0.2.23", "pip")
    await post(admin, pip["id"], ubuntu_report([deb("python3-jwt", "2.10.1-4ubuntu1.5", "pyjwt")],
                                               [comp("PyJWT", "2.10.1", "/usr/local/lib/python3.14/dist-packages/"
                                                                        "PyJWT-2.10.1.dist-info/METADATA")],
                                               owners={}))
    # другой исходный пакет с той же upstream-версией: у Canonical о нем записи нет
    other = await make_asset(admin, "host", "192.0.2.24", "other-source")
    await post(admin, other["id"], ubuntu_report([deb("python3-jwt-compat", "2.10.1-4ubuntu1.5", "jwt-compat")],
                                                 [comp("PyJWT", "2.10.1", JWT)], owners={JWT: "python3-jwt-compat"}))
    # исправленный хост: решение на нем не переносится на остальные
    good = await make_asset(admin, "host", "192.0.2.25", "fixed")
    await post(admin, good["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    assert await service.tick(factory) == 5
    assert (await findings(factory, good["id"]))[key].status == "not_affected"
    for a in (old, ppa, pip, other):
        f = (await findings(factory, a["id"]))[key]
        assert f.status == "open", (a["name"], f.basis)
    assert (await findings(factory, old["id"]))[key].basis is None
    assert (await findings(factory, ppa["id"]))[key].basis["copies"][0]["verdict"] == "unknown"
    assert (await findings(factory, pip["id"]))[key].basis is None

    # неполный фид: VEX есть только про другой пакет - про pyjwt запись не выдумывается
    await vex(factory, [{"package": "jaraco.context", "cve": JWT_CVE, "status": "not_affected", "version": "1"}])
    assert await service.tick(factory) == 5
    for a in (old, ppa, pip, other):
        assert (await findings(factory, a["id"]))[key].status == "open"


async def test_rule_off_by_default_and_preview(app, admin, factory, monkeypatch):
    """Правило выключено: находки по-старому. Предварительный просмотр по сохраненному снимку
    показывает, что изменится, и ничего не меняет; включение и выключение - с историей."""
    engines_return(monkeypatch, lambda: lang(JWT_CVE, "PyJWT", "2.10.1") + lang("CVE-2099-7", "PyJWT", "2.10.1"))
    await _load_osv(factory, [_osv_doc(f"UBUNTU-{JWT_CVE}", JWT_CVE, ECO, "pyjwt", fixed="2.10.1-4ubuntu1.3")])
    a = await make_asset(admin)
    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    assert all(f.status == "open" and f.basis is None for f in fs.values())

    async with factory() as db:
        res = await ubuntu.preview(db, a["id"])
        await db.rollback()
    assert res["owners_checked"] and res["would_close"] == 1 and res["would_reopen"] == 0
    rows = {r["vuln"]: r for r in res["rows"]}
    assert rows[JWT_CVE]["proposed"] == "not_affected" and rows[JWT_CVE]["paths"] == [JWT]
    assert rows[JWT_CVE]["owners"] == ["python3-jwt 2.10.1-4ubuntu1.5"]
    assert rows["CVE-2099-7"]["proposed"] == "open" and rows["CVE-2099-7"]["evidence"] == "no Canonical basis"
    assert "CLOSE" in ubuntu._text(res)
    assert all(f.status == "open" for f in (await findings(factory, a["id"])).values())

    await rule(factory, "on")
    assert await service.tick(factory) == 1
    assert (await findings(factory, a["id"]))[("python:PyJWT@2.10.1", JWT_CVE)].status == "not_affected"
    await rule(factory, "off")
    assert await service.tick(factory) == 1
    f = (await findings(factory, a["id"]))[("python:PyJWT@2.10.1", JWT_CVE)]
    assert f.status == "open" and (await events(factory, f.id))[-1][2] == "no Ubuntu basis any more"


async def test_ghsa_only_with_confirmed_alias(app, admin, factory, monkeypatch):
    """GHSA сопоставляется с CVE только по алиасу бюллетеня OSV."""
    engines_return(monkeypatch, lambda: lang("GHSA-aaaa-bbbb-cccc", "PyJWT", "2.10.1")
                   + lang("GHSA-dddd-eeee-ffff", "PyJWT", "2.10.1"))
    await _load_osv(factory, [
        _osv_doc(f"UBUNTU-{JWT_CVE}", JWT_CVE, ECO, "pyjwt", fixed="2.10.1-4ubuntu1.3"),
        _osv_doc("GHSA-aaaa-bbbb-cccc", JWT_CVE, "PyPI", "pyjwt", fixed="2.10.2"),
        {**_osv_doc("GHSA-dddd-eeee-ffff", "CVE-2099-8", "PyPI", "pyjwt", fixed="2.10.2"), "aliases": []},
    ])
    await rule(factory)
    a = await make_asset(admin)
    await post(admin, a["id"], _jwt_report("2.10.1-4ubuntu1.5"))
    assert await service.tick(factory) == 1
    fs = await findings(factory, a["id"])
    aliased = fs[("python:PyJWT@2.10.1", "GHSA-aaaa-bbbb-cccc")]
    assert aliased.status == "not_affected" and aliased.basis["alias"] == "GHSA-aaaa-bbbb-cccc"
    assert aliased.basis["cve"] == JWT_CVE
    assert fs[("python:PyJWT@2.10.1", "GHSA-dddd-eeee-ffff")].status == "open"
