"""Неполное сопоставление (app/match/health.py): признак в карточке и списке объектов, оповещение.

Регрессия: Trivy на сервере падал с «multiple types of OS packages in SBOM are not supported»,
находки перестали закрываться, а видно это было только во вкладке пакетов. Ожидание загрузки
OSV и отсутствие SBOM - не сбой. Данные синтетические, адреса документационные.
"""

import gzip
import json
from datetime import timedelta

from sqlalchemy import select, update

from app.match import engines, health, service
from app.models import Alert, HostMatch
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_collector import make_report
from tests.test_match import GRYPE, TRIVY, _load_osv, _osv_doc, _osv_scope
from tests.test_match_skip import _age, _hm, _setup

TRIVY_FAIL = ("exit 1: 2099-01-01T00:00:00Z\tFATAL\tFatal error\trun error: sbom scan error: scan error: "
              "scan failed: failed analysis: SBOM decode error: "
              "multiple types of OS packages in SBOM are not supported")
SHORT = "multiple types of OS packages in SBOM are not supported"


def test_short_takes_the_last_cause():
    assert health.short(TRIVY_FAIL) == SHORT
    assert health.short("timeout") == "timeout"
    assert health.short("exit 2: first line\nsecond: real reason here") == "second: real reason here"
    assert len(health.short("x" * 500)) == health.SHORT_LEN


def test_waiting_is_not_a_failure():
    # строки до этой версии: без stats.waiting ожидание узнается по тексту
    loading = "OSV data for Debian:12 is still loading, OS packages are not checked by OSV yet"
    assert health.issue({"osv": loading, "grype": "no sbom", "trivy": "no sbom"}, None, None, None, 0, utcnow()) is None
    assert health.issue({"osv": loading}, ["osv"], None, None, 0, utcnow()) is None
    got = health.issue({"osv": loading, "trivy": TRIVY_FAIL}, ["osv"], None, None, 0, utcnow())
    assert [e.key for e in got.engines] == ["trivy"] and not got.since_known
    # ошибки образов - отдельно и не делают сбой движков сервера
    img = health.issue({"image nginx:1.25/trivy": "timeout"}, [], None, None, 0, utcnow())
    assert img.engines == [] and [e.key for e in img.images] == ["nginx:1.25/trivy"] and img.since is None


async def _break_trivy(monkeypatch, calls):
    async def broken(sbom, b2s, only=service.EXTERNAL):
        calls.append(1)
        return {"grype": engines.parse_grype(GRYPE)}, {"trivy": TRIVY_FAIL}

    monkeypatch.setattr(service, "_run_external", broken)


async def _fix_engines(monkeypatch, calls):
    async def ok(sbom, b2s, only=service.EXTERNAL):
        calls.append(1)
        return {"grype": engines.parse_grype(GRYPE), "trivy": engines.parse_trivy(TRIVY, b2s)}, {}

    monkeypatch.setattr(service, "_run_external", ok)


async def test_engine_failure_is_visible_on_asset(app, admin, factory, monkeypatch):
    a, calls = await _setup(admin, factory, monkeypatch)
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["facts"]["match_issue"] is None

    await _break_trivy(monkeypatch, calls)
    monkeypatch.setattr(engines, "db_version", lambda e: "v2")
    assert await service.tick(factory) == 1
    issue = (await admin.get(f"/api/assets/{a['id']}")).json()["facts"]["match_issue"]
    assert [(e["key"], e["short"]) for e in issue["engines"]] == [("trivy", SHORT)]
    assert issue["engines"][0]["error"] == TRIVY_FAIL[:300] and issue["images"] == [] and issue["since"]
    # то же в списке объектов
    listed = {x["id"]: x for x in (await admin.get("/api/assets")).json()}
    assert listed[a["id"]]["facts"]["match_issue"]["engines"][0]["key"] == "trivy"
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]
    assert up["failing_since"] == issue["since"] and up["waiting"] == []

    # повтор с тем же сбоем: начало эпизода прежнее
    await _age(factory, minutes=31)
    assert await service.tick(factory) == 1
    again = (await admin.get(f"/api/assets/{a['id']}")).json()["facts"]["match_issue"]
    assert again["since"] == issue["since"] and again["retries"] == 1

    # Trivy ожил: признака нет
    await _fix_engines(monkeypatch, calls)
    await _age(factory, hours=2)
    assert await service.tick(factory) == 1
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["facts"]["match_issue"] is None
    assert "failing_since" not in (await _hm(factory)).stats


async def test_osv_loading_and_no_sbom_are_not_issues(app, admin, factory, monkeypatch):
    async def fake_external(sbom, b2s):
        if sbom is None:
            return {}, {"grype": service.NO_SBOM, "trivy": service.NO_SBOM}
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda e: "v1")
    await _load_osv(factory, [_osv_doc("DEBIAN-CVE-2099-1001", "CVE-2099-1001", "Debian:11", "openssh")])
    await _osv_scope(factory, ["Debian:11"])
    a = await make_asset(admin)
    rep = make_report()
    rep["host"]["os"]["version_id"] = "12"  # выпуска нет в OSV: источник его еще грузит
    rep.pop("sbom")
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gzip.compress(json.dumps(rep).encode()))
    assert r.status_code == 200, r.text
    assert await service.tick(factory) == 1
    hm = await _hm(factory)
    assert "still loading" in hm.error and "no sbom" in hm.error and hm.stats["waiting"] == ["grype", "osv", "trivy"]
    assert "failing_since" not in hm.stats
    assert (await admin.get(f"/api/assets/{a['id']}")).json()["facts"]["match_issue"] is None
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]
    assert sorted(up["waiting"]) == ["grype", "osv", "trivy"] and up["failing_since"] is None
    async with factory() as db:
        assert await health.watch(db, utcnow() + timedelta(days=2)) == 0


async def _alerts(factory) -> list[Alert]:
    async with factory() as db:
        return list((await db.scalars(select(Alert).where(Alert.kind == "match_incomplete")
                                      .order_by(Alert.id))).all())


async def _watch(factory, **ahead) -> int:
    async with factory() as db:
        n = await health.watch(db, utcnow() + timedelta(**ahead))
        await db.commit()
    return n


async def test_alert_once_per_episode(app, admin, factory, monkeypatch):
    a, calls = await _setup(admin, factory, monkeypatch)
    await _break_trivy(monkeypatch, calls)
    monkeypatch.setattr(engines, "db_version", lambda e: "v2")
    assert await service.tick(factory) == 1
    # сбой свежий: пока молчим
    assert await _watch(factory, hours=1) == 0
    # держится дольше порога: одно событие
    assert await _watch(factory, hours=7) == 1
    got = await _alerts(factory)
    assert len(got) == 1 and got[0].asset_id == a["id"] and got[0].severity == "high"
    assert SHORT in got[0].text_ru and "не закрываются" in got[0].text_ru
    assert got[0].link == f"#/assets/{a['id']}/packages"
    # тот же эпизод: повторы matcher и проходы сторожа нового события не дают
    await _age(factory, minutes=31)
    assert await service.tick(factory) == 1
    assert await _watch(factory, hours=8) == 0 and await _watch(factory, days=3) == 0
    assert len(await _alerts(factory)) == 1

    # восстановление, потом новый сбой - новый эпизод и новое событие
    await _fix_engines(monkeypatch, calls)
    await _age(factory, hours=2)
    assert await service.tick(factory) == 1
    assert await _watch(factory, hours=7) == 0
    await _break_trivy(monkeypatch, calls)
    monkeypatch.setattr(engines, "db_version", lambda e: "v3")
    assert await service.tick(factory) == 1
    assert await _watch(factory, hours=1) == 0
    assert await _watch(factory, hours=7) == 1
    assert len(await _alerts(factory)) == 2


async def test_alert_after_retries_and_not_for_old_rows(app, admin, factory, monkeypatch):
    a, calls = await _setup(admin, factory, monkeypatch)
    await _break_trivy(monkeypatch, calls)
    monkeypatch.setattr(engines, "db_version", lambda e: "v2")
    assert await service.tick(factory) == 1
    # строка прошлой версии без начала эпизода: не оповещаем (ключ плавал бы с каждым повтором)
    async with factory() as db:
        hm = (await db.scalars(select(HostMatch))).one()
        old = {k: v for k, v in hm.stats.items() if k not in ("failing_since", "waiting")}
        await db.execute(update(HostMatch).values(stats=old))
        await db.commit()
    assert await _watch(factory, days=2) == 0
    # три повтора подряд на том же входе - раньше шести часов
    async with factory() as db:
        await db.execute(update(HostMatch).values(stats={**old, "failing_since": utcnow().isoformat(), "retries": 3}))
        await db.commit()
    assert await _watch(factory, minutes=5) == 1
    assert len(await _alerts(factory)) == 1
