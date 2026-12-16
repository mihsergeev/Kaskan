"""VEX компонентов панели (app/selfcheck/vex.py): «не затронуто» с обоснованием, а не скрытая находка.

Данные синтетические: SBOM и ответы движков собраны вручную, CVE-2099-* выдуманы.
"""

import json

from sqlalchemy import select

from app.match import engines
from app.match import service as match_service
from app.models import FindingEvent
from app.selfcheck import service as selfcheck
from app.selfcheck import vex
from app.selfcheck.sources import Got
from tests.conftest import make_asset
from tests.test_docker import docker_report, gz
from tests.test_selfcheck import enabled  # noqa: F401 - фикстура

VEXED = "CVE-2026-123158"  # есть в security/vex/kaskan.openvex.json
OTHER = "CVE-2099-7008"
CLIENT = {"type": "library", "name": "openssh-client", "version": "1:10.0p1-7+deb13u4",
          "purl": "pkg:deb/debian/openssh-client@10.0p1-7%2Bdeb13u4?arch=amd64&distro=debian-13.8&epoch=1",
          "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "openssh"}]}
SERVER = {"type": "library", "name": "openssh-server", "version": "1:10.0p1-7+deb13u4",
          "purl": "pkg:deb/debian/openssh-server@10.0p1-7%2Bdeb13u4?arch=amd64&distro=debian-13.8&epoch=1",
          "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "openssh"}]}
SCANNER_SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [CLIENT]}


def _grype(*ids: str) -> dict:
    return {"matches": [
        {"vulnerability": {"id": v, "severity": "High", "fix": {"state": "not-fixed"}},
         "artifact": {"name": "openssh-client", "version": "1:10.0p1-7+deb13u4", "type": "deb",
                      "upstreams": [{"name": "openssh"}]}} for v in ids]}


# ---------------------------------------------------------------- разбор и правило
def test_purl():
    p = vex.parse_purl("pkg:deb/debian/openssh-client@10.0p1-7%2Bdeb13u4?arch=amd64&epoch=1")
    assert p == vex.Purl("deb", "openssh-client", "1:10.0p1-7+deb13u4")
    assert vex.parse_purl("pkg:golang/github.com/andybalholm/brotli@v1.2.0") == vex.Purl(
        "go-module", "github.com/andybalholm/brotli", "v1.2.0")
    assert vex.parse_purl("pkg:npm/%40scope/left-pad") == vex.Purl("npm", "@scope/left-pad", "")
    assert vex.parse_purl("pkg:pypi/Foo_Bar@1.0") == vex.Purl("python", "foo-bar", "1.0")
    assert vex.parse_purl("openssh") is None and vex.parse_purl("pkg:deb") is None


def test_shipped_file():
    """Файл в репозитории читается, все заявления действительны и касаются сканера."""
    doc = json.loads(vex.PATH.read_text(encoding="utf-8"))
    assert doc["@context"].startswith("https://openvex.dev/ns/")
    v = vex.load()
    assert not v.error and len(v.statements) == len(doc["statements"]) == 3
    assert v.ids == {"CVE-2026-123158", "CVE-2019-6110", "CVE-2020-15778"}
    for st in v.statements:
        assert st.oci == "kaskan-scanner" and st.packages == [vex.Purl("deb", "openssh-client")]
        assert "security-tracker.debian.org" in st.note


def test_verdict():
    v = vex.load()
    client_only = vex.os_index(SCANNER_SBOM)
    assert client_only[("deb", "openssh")] == {("openssh-client", "1:10.0p1-7+deb13u4")}
    # по бинарному и по исходному имени, версия любая
    note = vex.verdict(v, "scanner", [VEXED], "deb", "openssh-client", "1:10.0p1-7+deb13u4", client_only)
    assert note.startswith("VEX: not affected (vulnerable_code_not_present).")
    assert vex.verdict(v, "scanner", [VEXED], "deb", "openssh", "1:10.0p1-7+deb13u4", client_only) == note
    # другой компонент, другая CVE, другой пакет - заявление не действует
    assert vex.verdict(v, "backend", [VEXED], "deb", "openssh-client", "1:10.0p1-7", client_only) == ""
    assert vex.verdict(v, "scanner", [OTHER], "deb", "openssh-client", "1:10.0p1-7", client_only) == ""
    assert vex.verdict(v, "scanner", [VEXED], "deb", "openssl", "3.5.4-1", client_only) == ""
    # в образе есть и сервер: заявление про клиент не закрывает находку по исходному openssh
    both = vex.os_index({"components": [CLIENT, SERVER]})
    assert vex.verdict(v, "scanner", [VEXED], "deb", "openssh", "1:10.0p1-7+deb13u4", both) == ""


def test_statement_rules():
    doc = {"statements": [
        # без обоснования - недействительно по OpenVEX
        {"vulnerability": {"name": "CVE-2099-1"}, "status": "not_affected",
         "products": [{"@id": "pkg:oci/kaskan-backend"}]},
        # affected - не повод скрывать
        {"vulnerability": {"name": "CVE-2099-2"}, "status": "affected", "justification": "component_not_present",
         "products": [{"@id": "pkg:oci/kaskan-backend"}]},
        # весь образ, синоним в aliases
        {"vulnerability": {"name": "GHSA-xxxx", "aliases": ["CVE-2099-3"]}, "status": "not_affected",
         "justification": "component_not_present", "products": [{"@id": "pkg:oci/kaskan-backend"}]},
        # продукт - пакет с версией: только эта версия, в любом компоненте панели
        {"vulnerability": {"name": "CVE-2099-4"}, "status": "not_affected", "impact_statement": "test only",
         "products": [{"@id": "pkg:golang/example.invalid/mod@v1.2.0"}]},
    ]}
    v = vex.parse(doc)
    assert v.ids == {"CVE-2099-3", "GHSA-XXXX", "CVE-2099-4"}
    assert vex.verdict(v, "backend", ["CVE-2099-1"], "deb", "x", "1") == ""
    assert vex.verdict(v, "backend", ["CVE-2099-2"], "deb", "x", "1") == ""
    assert vex.verdict(v, "backend", ["CVE-2099-3"], "python", "anything", "1").endswith("(component_not_present).")
    assert vex.verdict(v, "scanner", ["CVE-2099-3"], "python", "anything", "1") == ""
    assert vex.verdict(v, "scanner", ["CVE-2099-4"], "go-module", "example.invalid/mod", "1.2.0") == \
        "VEX: not affected. test only"
    assert vex.verdict(v, "scanner", ["CVE-2099-4"], "go-module", "example.invalid/mod", "v1.3.0") == ""
    assert vex.parse({"nope": 1}).error == "bad_vex"


# ---------------------------------------------------------------- применение после сопоставления
async def test_vex_applies_only_to_panel(app, admin, factory, enabled, monkeypatch, tmp_path):  # noqa: F811
    async def fake_external(sbom, binary_to_source):
        return {"grype": engines.parse_grype(_grype(VEXED, OTHER)), "trivy": []}, {}

    monkeypatch.setattr(match_service, "_run_external", fake_external)
    monkeypatch.setattr(match_service, "_images_external", match_service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    async with factory() as db:
        res = await selfcheck.apply(db, {"scanner": Got(json.dumps(SCANNER_SBOM).encode())})
        await db.commit()
    panel_id = res["asset_id"]
    # обычный сервер с тем же образом и той же уязвимостью
    host = await make_asset(admin)
    rep = docker_report()
    rep["docker"]["images"] = [{"image_id": "sha256:9", "image": "debian:13", "containers": ["web"],
                                "stats": {"format": "CycloneDX", "components": 1}, "sbom": SCANNER_SBOM}]
    assert (await admin.post(f"/api/assets/{host['id']}/report", content=gz(rep))).status_code == 200
    assert await match_service.tick(factory) == 2

    rows = (await admin.get(f"/api/findings?source=image&asset_id={panel_id}&status=all")).json()
    by_rule = {r["rule_id"]: r for r in rows}
    assert by_rule[VEXED]["status"] == "not_affected" and by_rule[OTHER]["status"] == "open"
    detail = (await admin.get(f"/api/findings/{by_rule[VEXED]['id']}")).json()
    assert detail["status_by"] == "VEX" and "vulnerable_code_not_present" in detail["status_note"]
    assert "security-tracker.debian.org" in detail["status_note"]
    assert [e["kind"] for e in detail["events"]] == ["status:open->not_affected", "opened"]
    # не в задачах объекта панели, но видна в списке «не затронуто» и в счетчике
    tasks = (await admin.get(f"/api/assets/{panel_id}/tasks")).json()
    in_tasks = {i for t in tasks["tasks"] for i in t["finding_ids"]}
    # у находок нет исправления (not-fixed): «Ждем исправления», а не «обновить образ»
    in_tasks |= set((tasks.get("waiting") or {}).get("finding_ids") or [])
    assert by_rule[VEXED]["id"] not in in_tasks and by_rule[OTHER]["id"] in in_tasks
    listed = (await admin.get(f"/api/findings?status=not_affected&asset_id={panel_id}")).json()
    assert [r["id"] for r in listed] == [by_rule[VEXED]["id"]]
    assert (await admin.get(f"/api/findings/summary?asset_id={panel_id}")).json()["not_affected"] == 1

    # у обычного сервера та же уязвимость открыта
    other = (await admin.get(f"/api/findings?source=image&asset_id={host['id']}")).json()
    assert {r["rule_id"] for r in other} == {VEXED, OTHER} and all(r["status"] == "open" for r in other)

    # заявление убрали из файла VEX - находка снова открыта, это видно в истории
    empty = tmp_path / "empty.openvex.json"
    empty.write_text(json.dumps({"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}), encoding="utf-8")
    monkeypatch.setattr(vex, "PATH", empty)
    async with factory() as db:
        snap = await selfcheck.latest(db, panel_id)
    assert await match_service.match_asset(factory, panel_id, snap.id, gen="", force_external=True)
    f = (await admin.get(f"/api/findings/{by_rule[VEXED]['id']}")).json()
    assert f["status"] == "open" and f["status_by"] == "" and f["events"][0]["kind"] == "status:not_affected->open"
    async with factory() as db:
        kinds = (await db.scalars(select(FindingEvent.kind).where(FindingEvent.finding_id == f["id"]))).all()
        assert sorted(kinds) == ["opened", "status:not_affected->open", "status:open->not_affected"]
