"""Журнал ошибок панели: исключения API, сломанные формы, ошибки фоновых циклов и интерфейса."""

import logging
import time
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import buildinfo, system
from app import panel_errors as pe
from app.models import AuditLog, PanelError
from app.sessions import utcnow

from .conftest import PW_VIEWER, elevate, login, make_client, scanner_client


async def _rows(factory) -> list[PanelError]:
    await pe.drain()
    async with factory() as db:
        return list(await db.scalars(select(PanelError).order_by(PanelError.id)))


async def test_api_exception_recorded_with_route_user_and_masked_secrets(app, admin, factory, monkeypatch):
    async def boom(db):
        raise RuntimeError("cannot reach db password=hunter22 kat_AbCdEf123456 for asset 4711")

    monkeypatch.setattr(system, "status", boom)
    with pytest.raises(RuntimeError):
        await admin.get("/api/system/status", headers={"x-kaskan-page": "/settings/system"})
    [row] = await _rows(factory)
    assert row.source == "api" and row.status == 500 and row.username == "admin"
    assert row.action == "GET /api/system/status" and row.page == "/settings/system"
    assert "RuntimeError" in row.message and "test_panel_errors.py" in row.detail
    text = row.message + row.detail
    assert "hunter22" not in text and "kat_AbCdEf123456" not in text and "***" in text


async def test_api_5xx_recorded_with_error_code(client, factory, tmp_path, monkeypatch):
    """Регрессия (e2e 1.1.1): 503 на manifest.txt писался как «HTTP 503» без причины, хотя в ответе есть код
    (no_dist, no_pubkey, bad_signature). Теперь код и причина из тела ответа, только короткие слова."""
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "collector_dist", str(tmp_path))
    r = await client.get("/api/collector/manifest.txt")
    assert r.status_code == 503
    [row] = await _rows(factory)
    assert row.status == 503 and row.action == "GET /api/collector/manifest.txt"
    assert row.message == "HTTP 503: collector_unavailable (no_dist)", row.message


def test_error_reason_takes_only_short_words():
    ok = b'{"detail": {"code": "collector_unavailable", "reason": "bad_signature"}}'
    assert pe.error_reason(ok) == "collector_unavailable (bad_signature)"
    assert pe.error_reason(b'{"detail": "not_found"}') == "not_found"
    # чужой текст (разметка, пробелы, управляющие символы, длинная строка) не попадает в журнал
    assert pe.error_reason(b'{"detail": {"code": "x", "reason": "<script>alert(1)</script>"}}') == "x"
    assert pe.error_reason(b'{"detail": "a b\\u001b[31m"}') == ""
    assert pe.error_reason(('{"detail": "' + "a" * 65 + '"}').encode()) == ""
    for raw in (b"", b"<html>502 Bad Gateway</html>", b"[1]", b'{"detail": 5}', b'{"detail": {"code": 1}}'):
        assert pe.error_reason(raw) == "", raw


async def test_invalid_form_from_ui_recorded_without_values(admin, factory):
    body = {"name": "web", "kind": "planet", "target": "192.0.2.10"}
    for _ in range(2):
        r = await admin.post("/api/assets", json=body)
        assert r.status_code == 422
    [row] = await _rows(factory)
    assert row.source == "api" and row.status == 422 and row.action == "POST /api/assets"
    assert row.message.startswith("форма не прошла проверку: kind:")
    assert "planet" not in row.message + row.detail
    # повтор в пределах окна копится в памяти и не плодит строки
    assert row.count == 1


async def test_invalid_form_from_script_token_not_recorded(app, admin, factory):
    await elevate(admin)
    tok = (await admin.post("/api/tokens", json={"name": "ci", "scopes": ["ci"]})).json()["token"]
    async with make_client(app) as c:
        r = await c.post("/api/ci/sbom", content=b"{}", headers={"authorization": f"Bearer {tok}"})
        assert r.status_code >= 400
    assert await _rows(factory) == []


async def test_same_error_counts_and_reopens_after_resolve(admin, factory, monkeypatch):
    monkeypatch.setattr(pe, "_THROTTLE_S", 0.0)
    for n in (1, 2, 3):
        await pe.record(factory, source="matcher", action="kaskan.match", message=f"match failed for asset {n}")
    [row] = await _rows(factory)
    assert row.count == 3 and not row.resolved

    r = await admin.post("/api/panel-errors/resolve", json={"ids": [row.id]})
    assert r.json()["changed"] == 1
    listed = (await admin.get("/api/panel-errors")).json()
    assert listed["items"] == [] and listed["counts"]["open"] == 0
    assert (await admin.get("/api/panel-errors?state=resolved")).json()["items"][0]["resolved_by"] == "admin"

    await pe.record(factory, source="matcher", action="kaskan.match", message="match failed for asset 9")
    [row] = await _rows(factory)
    assert row.reopened and not row.resolved and row.count == 1
    async with factory() as db:
        assert await db.scalar(select(AuditLog.action).where(AuditLog.action == "panel_errors_resolve"))


async def test_log_handler_records_background_exceptions(factory, monkeypatch):
    monkeypatch.setattr(pe, "_THROTTLE_S", 0.0)
    pe.install(factory, "notifier")
    try:
        # свой логгер: fileConfig alembic в тестах отключает уже созданные логгеры панели
        lg = logging.getLogger("kaskan.test.notify")
        try:
            raise ValueError("smtp refused, token=abc123secret")
        except ValueError:
            lg.exception("channel %s", 7)
        lg.warning("telegram unreachable")  # предупреждение - ожидаемый сбой, не ошибка панели
        logging.getLogger("uvicorn.error").error("Exception in ASGI application")
    finally:
        pe.uninstall()
    [row] = await _rows(factory)
    assert row.source == "notifier" and row.action == "kaskan.test.notify"
    assert row.message.startswith("channel 7: ValueError: smtp refused")
    assert "abc123secret" not in row.message + row.detail and "Traceback" in row.detail


async def test_front_error_from_viewer_and_rate_limit(app, admin, factory):
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        err = {"kind": "error", "message": "TypeError: x is undefined", "stack": "at render (index.js:1:2)",
               "page": "/findings"}
        assert (await v.post("/api/panel-errors/front", json=err)).json()["recorded"] is True
        for _ in range(30):
            await v.post("/api/panel-errors/front", json={**err, "stack": "at other (index.js:9:9)"})
        assert (await v.get("/api/panel-errors")).status_code == 403
    rows = await _rows(factory)
    assert {r.source for r in rows} == {"interface"} and rows[0].username == "view" and rows[0].page == "/findings"
    listed = (await admin.get("/api/panel-errors?source=interface&q=undefined")).json()
    assert len(listed["items"]) == len(rows) <= 2


async def test_front_error_from_stale_tab_marked_and_kept_apart(admin, factory):
    err = {"kind": "render", "message": "TypeError: undefined is not iterable", "page": "/assets/14",
           "stack": "TypeError: undefined is not iterable\n    at https://p.example.invalid/assets/index-a.js:18:5\n"
                    "    at Array.map (<anonymous>)"}
    # вкладка той же сборки, что раздает панель: обычная ошибка
    assert (await admin.post("/api/panel-errors/front",
                             json={**err, "build": "0a1b2c3d4e5f", "latest": "0a1b2c3d4e5f"})).json()["recorded"]
    # вкладка открыта до выката: пометка stale и своя строка, а не счетчик у обычной
    assert (await admin.post("/api/panel-errors/front",
                             json={**err, "build": "0a1b2c3d4e5f", "latest": "ffff00001111"})).json()["recorded"]
    # старый интерфейс без номера сборки и мусор вместо номера: без пометки
    await admin.post("/api/panel-errors/front", json={**err, "message": "TypeError: other"})
    await admin.post("/api/panel-errors/front", json={**err, "message": "TypeError: third", "build": "<b>x</b>",
                                                      "latest": "ffff00001111"})
    rows = sorted(await _rows(factory), key=lambda r: r.id)
    assert [(r.build, r.stale, r.count) for r in rows] == [
        ("0a1b2c3d4e5f", False, 1), ("0a1b2c3d4e5f", True, 1), ("", False, 1), ("", False, 1)]
    items = {i["id"]: i for i in (await admin.get("/api/panel-errors?source=interface")).json()["items"]}
    assert items[rows[1].id]["stale"] is True and items[rows[1].id]["build"] == "0a1b2c3d4e5f"
    assert items[rows[0].id]["stale"] is False


async def test_backend_error_carries_backend_build(factory):
    await pe.record(factory, source="backend", action="x", message="boom")
    [row] = await _rows(factory)
    assert row.build == buildinfo.build_id() and row.build and not row.stale


async def test_scanner_error_recorded_with_job_and_masked(app, admin, factory):
    err = {"runner": "scan-1", "action": "job external/standard", "job_id": 42,
           "message": "job 42 failed: KeyError: 'hosts' token=abc123secret",
           "detail": "Traceback:\n  File main.py\nhttps://user:hunter22@192.0.2.10/ Bearer abcdefghijkl"}
    async with scanner_client(app) as sc:
        r = await sc.post("/internal/panel-error", json=err)
    assert r.status_code == 200 and r.json() == {"recorded": True}
    [row] = await _rows(factory)
    assert row.source == "scanner" and row.action == "job external/standard #42" and row.status is None
    assert row.message.startswith("job 42 failed: KeyError") and row.detail.startswith("Сканер: scan-1, задача #42")
    text = row.message + row.detail
    assert "abc123secret" not in text and "hunter22" not in text and "abcdefghijkl" not in text
    listed = (await admin.get("/api/panel-errors?source=scanner")).json()
    assert [i["id"] for i in listed["items"]] == [row.id] and listed["counts"]["by_source"] == {"scanner": 1}


async def test_scanner_error_needs_scanner_token_and_limits_fields(app, admin, factory):
    err = {"runner": "scan-1", "message": "boom"}
    async with make_client(app) as c:
        assert (await c.post("/internal/panel-error", json=err)).status_code == 401
        bad = {"authorization": "Bearer " + "y" * 40}
        assert (await c.post("/internal/panel-error", json=err, headers=bad)).status_code == 401
    # сессия админа панели - не токен сканера
    assert (await admin.post("/internal/panel-error", json=err)).status_code == 401
    async with scanner_client(app) as sc:
        assert (await sc.post("/internal/panel-error", json=err,
                              headers={"x-forwarded-for": "192.0.2.1"})).status_code == 403
        assert (await sc.post("/internal/panel-error", json={**err, "message": "x" * 2001})).status_code == 422
        assert (await sc.post("/internal/panel-error", json={**err, "detail": "x" * 8001})).status_code == 422
        assert (await sc.post("/internal/panel-error", json={**err, "runner": "a b"})).status_code == 422
    assert await _rows(factory) == []


async def test_scanner_resolves_its_egress_error_when_check_passes(app, admin, factory):
    """Самопроверка фаервола выхода снова прошла: открытая ошибка этого сканера закрывается. Ошибка другого
    сканера и другие ошибки остаются, закрыть можно только действия из списка."""
    egress = "egress firewall is not active for the scanner: metadata 169.254.169.254:80 open, gateway - unknown"
    async with scanner_client(app) as sc:
        # тексты разные: одинаковые ошибки складываются в одну строку
        for runner, gw in (("scan-1", "unknown"), ("scan-2", "open")):
            await sc.post("/internal/panel-error", json={"runner": runner, "action": "scanner egress self-check",
                                                          "message": egress.replace("unknown", gw)})
        await sc.post("/internal/panel-error", json={"runner": "scan-1", "action": "tool nuclei", "message": "boom"})
        r = await sc.post("/internal/panel-error/resolve", json={"runner": "scan-1",
                                                                  "action": "scanner egress self-check"})
        assert r.status_code == 200 and r.json() == {"resolved": 1}
        assert (await sc.post("/internal/panel-error/resolve",
                              json={"runner": "scan-1", "action": "tool nuclei"})).status_code == 400
    async with make_client(app) as c:
        assert (await c.post("/internal/panel-error/resolve",
                             json={"runner": "scan-1", "action": "scanner egress self-check"})).status_code == 401
    rows = {(r.action, r.detail.split("\n", 1)[0]): r for r in await _rows(factory)}
    done = rows[("scanner egress self-check", "Сканер: scan-1")]
    assert done.resolved and done.resolved_by == "scanner" and done.resolved_at is not None
    assert not rows[("scanner egress self-check", "Сканер: scan-2")].resolved
    assert not rows[("tool nuclei", "Сканер: scan-1")].resolved


async def test_scanner_error_rate_limit(app, factory, monkeypatch):
    from app.api import internal

    monkeypatch.setattr(internal, "SCANNER_ERRORS_PER_MIN", 3)
    async with scanner_client(app) as sc:
        got = [(await sc.post("/internal/panel-error",
                              json={"runner": "scan-1", "message": f"tool nuclei crashed variant {c}"})).json()
               for c in "abcde"]
    assert [g["recorded"] for g in got] == [True, True, True, False, False]
    assert len(await _rows(factory)) == 3
    assert internal._scanner_hit(now=time.monotonic() + 61)


async def test_system_status_counts_open_errors(admin, factory):
    await pe.record(factory, source="feeds", action="kaskan.feeds", message="feed loop nvd: KeyError")
    st = (await admin.get("/api/system/status")).json()
    assert st["errors"]["open"] == 1 and st["errors"]["by_source"] == {"feeds": 1} and st["errors"]["day"] == 1


async def test_prune_keeps_recent(factory):
    await pe.record(factory, source="backend", action="a", message="old")
    pe.reset()
    await pe.record(factory, source="backend", action="b", message="new")
    async with factory() as db:
        old = await db.scalar(select(PanelError).where(PanelError.message == "old"))
        old.last_at = utcnow() - pe.KEEP - timedelta(days=1)
        await db.commit()
        await pe.prune(db)
        await db.commit()
    assert [r.message for r in await _rows(factory)] == ["new"]
