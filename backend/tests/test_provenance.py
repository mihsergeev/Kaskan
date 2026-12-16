"""Целостность и происхождение установленных копий (app/provenance.py, collector/provenance.go).

Синтетические снимки Ubuntu 26.04, вымышленные пути и модули. Проверяется:
- измененный файл deb-пакета снимает подтверждение Ubuntu и не дает ручного решения без пометки;
- ручное решение на копию с измененными файлами снимается, если файлы поменялись снова;
- ручное решение на бинарник без deb-владельца привязано к SHA-256 и снимается при смене SHA;
- dirty-сборка, псевдоверсия или неизвестный SHA не наследуют вывод чистого тега: находка видима;
- старый снимок без новых полей работает как раньше, ручные accepted/false_positive пересчет не трогает.
"""

from sqlalchemy import select

from app import provenance, vendor_fix
from app.collector import report as collector_report
from app.match import service, ubuntu
from app.models import HostPackage, HostSnapshot
from tests.conftest import make_asset
from tests.test_ubuntu_decisions import (
    JWT,
    HostMatch_delete,
    comp,
    deb,
    engines_return,
    events,
    findings,
    lang,
    m,
    post,
    rule,
    ubuntu_report,
    vex,
)

CVE = "CVE-2099-301001"
KEY = ("python:PyJWT@2.10.1", CVE)
CODE = "/usr/lib/python3/dist-packages/jwt/api_jws.py"
MD5_A, MD5_B = "a" * 32, "b" * 32
PATCH = "CVE-2099-301001.patch"

APP = "opt/example/bin/app"
MODULE = "github.com/example/app"
PSEUDO = "v0.0.0-20260101000000-0123456789ab+dirty"
REV = "0123456789abcdef0123456789abcdef01234567"
SHA1, SHA2 = "1" * 64, "2" * 64
GO_CVE = "CVE-2099-302001"
GO_KEY = (f"go-module:{MODULE}@{PSEUDO}", GO_CVE)


def integrity(status="ok", changed=(), path_status="ok"):
    pkg = {"status": status, "files": 12}
    if changed:
        pkg["changed"] = [{"path": p, "md5": h} for p, h in changed]
        pkg["changed_count"] = len(changed)
    return {"checked": True, "packages": {"python3-jwt": pkg}, "paths": {JWT: path_status}}


def jwt_report(fi=None, version="2.10.1-4ubuntu1.5"):
    rep = ubuntu_report([deb("python3-jwt", version, "pyjwt")], [comp("PyJWT", "2.10.1", JWT)],
                        owners={JWT: "python3-jwt"})
    if fi is not None:
        rep["file_integrity"] = fi
    return rep


async def rematch(admin, factory, asset_id, rep):
    await post(admin, asset_id, rep)
    async with factory() as db:
        await db.execute(HostMatch_delete(asset_id))
        await db.commit()
    assert await service.tick(factory) == 1
    return await findings(factory, asset_id)


# ---------------------------------------------------------------- чистые функции
def test_copy_and_package_integrity():
    fi = collector_report.FileIntegrityIn.model_validate({
        "checked": False,
        "packages": {"python3-jwt": {"status": "changed", "changed": [{"path": CODE, "md5": MD5_A}]},
                     "libssl3t64:amd64": {"status": "ok"}, "libssl3t64:i386": {"status": "unchecked"},
                     "python3-ok": {"status": "ok"}, "python3-nosums": {"status": "no_md5sums"}},
        "paths": {JWT: "ok", "/a": "ok", "/b": "unlisted"}})
    # METADATA совпал, но код пакета изменен: копия изменена
    assert provenance.copy_integrity(fi, JWT, "python3-jwt") == "changed"
    assert provenance.copy_integrity(fi, "/a", "python3-ok") == "ok"
    assert provenance.copy_integrity(fi, "/b", "python3-ok") == "unknown"  # путь не в md5sums
    assert provenance.copy_integrity(fi, "/c", "python3-nosums") == "unknown"
    assert provenance.copy_integrity(fi, "/d", "python3-absent") == "unknown"
    assert provenance.copy_integrity(None, JWT, "python3-jwt") == ""  # старый агент
    assert provenance.copy_integrity(fi, "/venv", "") == ""
    assert provenance.package_integrity(fi) == {"python3-jwt": "changed", "libssl3t64": "unknown", "python3-ok": "ok",
                                                "python3-nosums": "unknown"}
    rep = {"file_integrity": fi.model_dump()}
    sig = provenance.changed_sigs(rep)["python3-jwt"]
    rep2 = {"file_integrity": {"packages": {"python3-jwt": {"status": "changed",
                                                            "changed": [{"path": CODE, "md5": MD5_B}]}}}}
    assert provenance.changed_sigs(rep2)["python3-jwt"] != sig
    assert provenance.integrity_digest({}) == [] and provenance.integrity_digest(rep) == [("python3-jwt", sig)]
    assert provenance.sha256_of("A" * 64) == "a" * 64 and provenance.sha256_of("x" * 64) == ""


def test_go_view():
    dirty = provenance.go_view({"path": APP, "sha256": SHA1, "module": MODULE, "version": PSEUDO, "revision": REV,
                                "modified": True, "go_version": "go1.27.4", "vcs": "git"}, MODULE)
    assert dirty["dirty"] and dirty["pseudo"] and dirty["self"] and "tag" not in dirty
    assert set(dirty["notes"]) == {"dirty", "pseudo"}
    # чистая сборка с тега: справка «собран из тега», но только для основного модуля
    clean = provenance.go_view({"module": MODULE, "version": "v2.3.7", "revision": REV, "modified": False}, MODULE)
    assert clean["tag"] == "v2.3.7" and not clean["dirty"] and not clean["pseudo"]
    assert "tag" not in provenance.go_view({"module": MODULE, "version": "v2.3.7", "modified": False}, "other/mod")
    # «+dirty» в версии без vcs.modified - тоже dirty; ревизия псевдоверсии и vcs.revision расходятся
    odd = provenance.go_view({"module": MODULE, "version": "v0.0.0-20260101000000-fedcba987654+dirty",
                              "revision": REV}, MODULE)
    assert odd["dirty"] and "pseudo_revision_mismatch" in odd["notes"] and "tag" not in odd
    # мусор в ревизии и SHA не показывается
    junk = provenance.go_view({"module": MODULE, "version": "(devel)", "revision": "<script>", "sha256": "zz"}, MODULE)
    assert "revision" not in junk and "sha256" not in junk and "tag" not in junk and "no_vcs" in junk["notes"]


def test_drift_rules():
    ok = {"path": JWT, "package": "python3-jwt", "version": "1", "integrity": "ok"}
    changed = {**ok, "integrity": "changed", "changed_sig": "s1"}
    assert vendor_fix.drift({"copies": [ok]}, [{**ok, "integrity": ""}]) == ""  # не проверялась - держится
    assert vendor_fix.drift({"copies": [{k: v for k, v in ok.items() if k != "integrity"}]}, [ok]) == ""
    assert "differ from the package" in vendor_fix.drift({"copies": [ok]}, [changed])
    assert "changed again" in vendor_fix.drift({"copies": [changed]}, [{**changed, "changed_sig": "s2"}])
    assert "as in the package again" in vendor_fix.drift({"copies": [changed]}, [ok])
    assert vendor_fix.drift({"copies": [changed]}, [changed]) == ""
    binary = {"path": APP, "sha256": SHA1}
    assert vendor_fix.drift({"copies": [binary]}, [binary]) == ""
    assert vendor_fix.drift({"copies": [binary]}, [{"path": APP, "sha256": SHA2}]) == \
        f"SHA-256 {SHA1[:12]} -> {SHA2[:12]} at {APP}"
    assert "not reported" in vendor_fix.drift({"copies": [binary]}, [{"path": APP}])
    assert vendor_fix.check_copies([{"path": APP}]) == "no_owner"
    assert vendor_fix.check_copies([binary]) == ""
    assert vendor_fix.check_copies([changed]) == "file_changed"
    assert vendor_fix.check_copies([changed], accept_changed=True) == ""


# ---------------------------------------------------------------- прием отчета
async def test_report_stores_integrity_and_hashes(app, admin, factory):
    a = await make_asset(admin)
    rep = jwt_report(integrity("changed", [(CODE, MD5_A)]))
    rep["sbom"]["components"].append(comp(MODULE, PSEUDO, APP, ptype="go-module"))
    rep["binaries"] = {"checked": True, "paths": 2, "sha256": {APP: SHA1, JWT: "not-a-sha"},
                       "go": [{"path": APP, "sha256": SHA1, "module": MODULE, "version": PSEUDO, "revision": REV,
                               "modified": True, "go_version": "go1.27.4"}]}
    await post(admin, a["id"], rep)
    async with factory() as db:
        rows = {(r.origin, r.location or r.name): r for r in (await db.scalars(
            select(HostPackage).where(HostPackage.asset_id == a["id"]))).all()}
        snap = await db.scalar(select(HostSnapshot).where(HostSnapshot.asset_id == a["id"]))
    assert rows[("sbom", JWT)].integrity == "changed" and rows[("sbom", JWT)].sha256 == ""
    assert rows[("os", "python3-jwt")].integrity == "changed"
    assert rows[("sbom", APP)].sha256 == SHA1 and rows[("sbom", APP)].integrity == ""
    # в отчете снимка - пакеты с измененными файлами и сборки, без карт путей и SHA
    assert "paths" not in snap.report["file_integrity"] and "sha256" not in snap.report["binaries"]
    assert snap.report["file_integrity"]["packages"]["python3-jwt"]["changed"][0]["path"] == CODE
    assert snap.report["binaries"]["go"][0]["revision"] == REV


# ---------------------------------------------------------------- правило Ubuntu
async def test_changed_file_blocks_ubuntu_basis(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: lang(CVE, "PyJWT", "2.10.1"))
    await vex(factory, [{"package": "pyjwt", "cve": CVE, "status": "fixed", "version": "2.10.1-4ubuntu1.3"}])
    await rule(factory)
    a = await make_asset(admin)

    # старый снимок без целостности - как раньше: исправлено Ubuntu
    rows = await rematch(admin, factory, a["id"], jwt_report())
    f = rows[KEY]
    assert f.status == "not_affected" and f.status_by == "Ubuntu"
    assert "integrity" not in f.basis["copies"][0]
    card = (await admin.get(f"/api/findings/{f.id}")).json()
    assert card["copies"] == [{"path": JWT, "package": "python3-jwt", "version": "2.10.1-4ubuntu1.5"}]

    # файлы пакета совпали с md5sums - так же, плюс отметка в основании
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity()))
    assert rows[KEY].status == "not_affected" and rows[KEY].basis["copies"][0]["integrity"] == "ok"

    # файл кода пакета изменен (METADATA тот же): подтверждения нет, находка снова видна с причиной
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    f = rows[KEY]
    assert f.status == "open" and not f.basis["resolved"] and f.basis["open_paths"] == [JWT]
    c = f.basis["copies"][0]
    assert (c["verdict"], c["integrity"], c["status"]) == ("unknown", "changed", "fixed")
    assert c["reason"].startswith(ubuntu.CHANGED_REASON)
    assert (await events(factory, f.id))[-1][:2] == ("status:not_affected->open", "Ubuntu")
    card = (await admin.get(f"/api/findings/{f.id}")).json()
    assert card["copies"][0]["integrity"] == "changed" and card["copies"][0]["changed"] == [CODE]
    assert card["copies"][0]["changed_count"] == 1

    # ручное «принять риск» пересчет не трогает, даже если файл вернули как в пакете
    r = await admin.post(f"/api/findings/{f.id}/status", json={"status": "accepted", "note": "known patch"})
    assert r.status_code == 200
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity()))
    assert rows[KEY].status == "accepted" and rows[KEY].status_note == "known patch"
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_B)])))
    assert rows[KEY].status == "accepted"


async def test_false_positive_kept_and_other_copy_independent(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: lang(CVE, "PyJWT", "2.10.1"))
    await vex(factory, [{"package": "pyjwt", "cve": CVE, "status": "fixed", "version": "2.10.1-4ubuntu1.3"}])
    await rule(factory)
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    f = rows[KEY]
    assert f.status == "open"
    r = await admin.post(f"/api/findings/{f.id}/status", json={"status": "false_positive", "note": "checked"})
    assert r.status_code == 200
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity()))
    assert rows[KEY].status == "false_positive" and rows[KEY].status_by == "admin"


# ---------------------------------------------------------------- ручное решение, deb-копия
async def test_vendor_fix_on_changed_copy_needs_ack_and_is_revised(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: lang(CVE, "PyJWT", "2.10.1"))
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    fid = rows[KEY].id
    url = f"/api/findings/{fid}/vendor-fix"
    r = await admin.post(url, json={"reason": "patched", "artifact": PATCH})
    assert r.status_code == 409 and r.json()["detail"]["reason"] == "file_changed"
    r = await admin.post(url, json={"reason": "local patch reviewed", "artifact": PATCH, "accept_changed": True})
    assert r.status_code == 200, r.text
    d = r.json()["finding"]["decision"]
    assert d["accept_changed"] is True and d["copies"][0]["integrity"] == "changed" and d["copies"][0]["changed_sig"]

    # те же измененные файлы - решение держится
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    assert rows[KEY].status == "not_affected"
    # файл поменялся снова - решение снято
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_B)])))
    assert rows[KEY].status == "open" and rows[KEY].decision is None
    assert "modified files of python3-jwt changed again" in (await events(factory, fid))[-1][2]


async def test_vendor_fix_revoked_when_package_files_change(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: lang(CVE, "PyJWT", "2.10.1"))
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity()))
    fid = rows[KEY].id
    r = await admin.post(f"/api/findings/{fid}/vendor-fix", json={"reason": "patch in debian/patches",
                                                                   "artifact": PATCH})
    assert r.status_code == 200 and r.json()["finding"]["decision"]["copies"][0]["integrity"] == "ok"
    # сверка не уложилась в лимит (unknown) - решение держится
    fi = integrity("unchecked")
    rows = await rematch(admin, factory, a["id"], jwt_report(fi))
    assert rows[KEY].status == "not_affected"
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    f = rows[KEY]
    assert f.status == "open" and f.decision is None
    assert "files of python3-jwt differ from the package" in (await events(factory, fid))[-1][2]


# ---------------------------------------------------------------- Go-бинарники
def go_report(sha=SHA1, modified=True, version=PSEUDO, with_binaries=True):
    rep = ubuntu_report([], [comp(MODULE, version, APP, ptype="go-module")], owners={})
    if with_binaries:
        build = {"path": APP, "sha256": sha, "module": MODULE, "version": version, "revision": REV,
                 "time": "2026-01-01T00:00:00Z", "vcs": "git", "go_version": "go1.27.4", "package": f"{MODULE}/cmd/app"}
        if modified is not None:
            build["modified"] = modified
        rep["binaries"] = {"checked": True, "paths": 1, "sha256": {APP: sha} if sha else {}, "go": [build]}
    return rep


def go_matches(version=PSEUDO):
    key = f"go-module:{MODULE}@{version}"
    return [m(e, GO_CVE, key, MODULE, version, "go-module", "2.0.12") for e in ("grype", "trivy")]


async def test_go_binary_provenance_is_shown_not_trusted(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, go_matches)
    await rule(factory)
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], go_report())
    f = rows[GO_KEY]
    # dirty-сборка с псевдоверсией: находка видима, версия сопоставления та, что увидел сканер
    assert f.status == "open" and f.package_version == PSEUDO and f.fix_version == "2.0.12"
    card = (await admin.get(f"/api/findings/{f.id}")).json()
    c = card["copies"][0]
    assert c["path"] == APP and c["sha256"] == SHA1 and "package" not in c
    g = c["go"]
    assert (g["module"], g["revision"], g["dirty"], g["pseudo"], g["self"]) == (MODULE, REV, True, True, True)
    assert "tag" not in g

    # та же ревизия, чистая сборка, но версия - псевдоверсия: тег не выводится, находка открыта
    rows = await rematch(admin, factory, a["id"], go_report(modified=False, version=PSEUDO.removesuffix("+dirty")))
    assert all(x.status == "open" for k, x in rows.items() if k[1] == GO_CVE)


async def test_vendor_fix_on_binary_bound_to_sha(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, go_matches)
    a = await make_asset(admin)
    # старый снимок без SHA: привязать не к чему
    rows = await rematch(admin, factory, a["id"], go_report(with_binaries=False))
    fid = rows[GO_KEY].id
    url = f"/api/findings/{fid}/vendor-fix"
    r = await admin.post(url, json={"reason": "rebuilt from v2.3.7", "artifact": "build-manifest.json"})
    assert r.status_code == 409 and r.json()["detail"]["reason"] == "no_owner"

    rows = await rematch(admin, factory, a["id"], go_report())
    r = await admin.post(url, json={"reason": "rebuilt from v2.3.7", "artifact": "build-manifest.json"})
    assert r.status_code == 200, r.text
    assert r.json()["finding"]["decision"]["copies"] == [{"path": APP, "sha256": SHA1}]
    # тот же SHA - держится
    rows = await rematch(admin, factory, a["id"], go_report())
    assert rows[GO_KEY].status == "not_affected"
    # бинарник заменили - решение снято, находка снова видна
    rows = await rematch(admin, factory, a["id"], go_report(sha=SHA2))
    f = rows[GO_KEY]
    assert f.status == "open" and f.decision is None
    assert f"SHA-256 {SHA1[:12]} -> {SHA2[:12]} at {APP}" in (await events(factory, fid))[-1][2]
    # решение на новом SHA, затем SHA перестал приходить (лимит агента) - тоже снято
    assert (await admin.post(url, json={"reason": "same build", "artifact": "m.json"})).status_code == 200
    rows = await rematch(admin, factory, a["id"], go_report(sha=""))
    assert rows[GO_KEY].status == "open"


async def test_vendor_fix_on_changed_os_package(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, lambda: [m(e, CVE, "deb:pyjwt", "pyjwt", "2.10.1-4ubuntu1.5", "deb", "2.10.2")
                                         for e in ("grype", "trivy")])
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], jwt_report(integrity("changed", [(CODE, MD5_A)])))
    url = f"/api/findings/{rows[('deb:pyjwt', CVE)].id}/vendor-fix"
    r = await admin.post(url, json={"reason": "backported", "artifact": PATCH})
    assert r.status_code == 409 and r.json()["detail"]["reason"] == "file_changed"
    r = await admin.post(url, json={"reason": "backported", "artifact": PATCH, "accept_changed": True})
    assert r.status_code == 200, r.text
    (c,) = r.json()["finding"]["decision"]["copies"]
    assert (c["package"], c["integrity"]) == ("python3-jwt", "changed") and c["changed_sig"]
