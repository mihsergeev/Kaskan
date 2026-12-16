"""Объект панели для людей: служебная цель kaskan-panel.invalid нигде не показывается, вид - «панель».

Список объектов, HTML-отчет, выгрузки, поиск и журнал. Данные синтетические.
"""

import json

from app.match import engines
from app.match import service as match_service
from app.selfcheck import TARGET
from app.selfcheck import service as selfcheck
from app.selfcheck.sources import Got
from tests.conftest import make_asset
from tests.test_selfcheck import enabled  # noqa: F401 - фикстура
from tests.test_vex import OTHER, SCANNER_SBOM, VEXED, _grype


async def _panel_with_findings(factory, monkeypatch) -> int:
    async def fake_external(sbom, binary_to_source):
        return {"grype": engines.parse_grype(_grype(VEXED, OTHER)), "trivy": []}, {}

    monkeypatch.setattr(match_service, "_run_external", fake_external)
    monkeypatch.setattr(match_service, "_images_external", match_service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    async with factory() as db:
        res = await selfcheck.apply(db, {"scanner": Got(json.dumps(SCANNER_SBOM).encode())})
        await db.commit()
    assert await match_service.tick(factory) == 1
    return res["asset_id"]


async def test_panel_never_shows_service_target(app, admin, factory, enabled, monkeypatch):  # noqa: F811
    panel_id = await _panel_with_findings(factory, monkeypatch)
    await make_asset(admin, target="192.0.2.30")

    # список объектов: уязвимости пакетов панели считаются (колонка «Находки» берет их отсюда)
    rows = {a["id"]: a for a in (await admin.get("/api/assets")).json()}
    panel = rows[panel_id]
    assert panel["system"] == "panel" and panel["findings"] == {}
    assert sum(panel["packages"].values()) == 1  # открытая OTHER; VEXED - «не затронуто», не в счетчике

    # HTML-отчет по объекту и по всем: ни служебной цели, ни «сервера», ни текста про сбор с сервера
    for lang, label, kind in (("ru", "Компоненты панели Kaskan", "панель"), ("en", "Kaskan", "Kaskan panel")):
        one = (await admin.get(f"/api/reports/html?scope=asset&id={panel_id}&lang={lang}")).text
        assert TARGET not in one and label in one and f"· {kind}<" in one
        assert "Проверок защищенности изнутри нет" not in one and "No hardening checks" not in one
        everything = (await admin.get(f"/api/reports/html?scope=all&lang={lang}&audience=audit")).text
        assert TARGET not in everything and "192.0.2.30" in everything
        # Markdown для ИИ: тоже без служебной цели, вид - панель
        brief = (await admin.get(f"/api/reports/ai-brief?scope=asset&id={panel_id}&lang={lang}")).text
        assert TARGET not in brief and label in brief and '"kind": "panel"' in brief
        brief_all = (await admin.get(f"/api/reports/ai-brief?scope=all&lang={lang}")).text
        assert TARGET not in brief_all

    # выгрузки: вид panel и цель «Kaskan <версия>»
    for fmt in ("csv", "json", "sarif"):
        body = (await admin.get(f"/api/exports/findings?format={fmt}&status=all")).text
        assert TARGET not in body, fmt
    doc = (await admin.get("/api/exports/findings?format=json&status=not_affected")).json()
    item = next(i for i in doc["findings"] if i["rule_id"] == VEXED)
    assert item["asset_kind"] == "panel" and item["asset_target"].startswith("Kaskan ")

    # поиск: по служебной цели объект не находится, по имени - без служебной цели
    found = (await admin.get("/api/search", params={"q": "Kaskan"})).json()["assets"]
    hit = next(a for a in found if a["id"] == panel_id)
    assert hit["target"].startswith("Kaskan ") and hit["system"] == "panel"
    assert all(a["id"] != panel_id for a in (await admin.get("/api/search", params={"q": "panel.invalid"})).json()
               ["assets"])

    # журнал действий: panel:Kaskan
    assert (await admin.patch(f"/api/assets/{panel_id}", json={"criticality": "critical"})).status_code == 200
    audit = (await admin.get("/api/audit")).json()
    rows = audit if isinstance(audit, list) else audit["items"]
    assert any(e["action"] == "asset_update" and e["target"] == "panel:Kaskan" for e in rows)
    assert TARGET not in json.dumps(rows)
