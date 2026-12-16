"""Недопустимые значения в адресе, фильтрах и теле: ответ 4xx, а не 500 и запись в журнал ошибок."""

import pytest
from sqlalchemy.exc import DBAPIError

from app import errors

from .conftest import login

NUL = chr(0)


async def test_out_of_range_ids_are_not_server_errors(admin):
    huge = 2**63
    for path in (f"/api/assets/{huge}", f"/api/findings/{huge}", f"/api/jobs/{huge}",
                 f"/api/alerts?before_id={huge}", f"/api/ci/checks/{huge}"):
        r = await admin.get(path)
        assert r.status_code == 404 and r.json()["detail"] == "not_found", (path, r.status_code)


async def test_nul_byte_in_text_is_bad_request_not_server_error(client, admin):
    # PostgreSQL не принимает нулевой байт в тексте: без обработки - 500 даже без входа
    r = await login(client, username=f"adm{NUL}in", password="wrong-password-1")
    assert r.status_code in (400, 401), r.status_code
    for path in ("/api/findings?q=ab%00cd", "/api/assets?q=ab%00cd", "/api/vulns?q=ab%00cd",
                 "/api/audit?username=ab%00cd", "/api/alerts?kind=ab%00cd", "/api/panel-errors?q=ab%00cd",
                 "/api/ci/checks?project=ab%00cd"):
        r = await admin.get(path)
        assert r.status_code < 500, (path, r.status_code)
    r = await admin.post("/api/assets", json={"name": f"a{NUL}b", "kind": "host", "target": "192.0.2.10"})
    assert r.status_code < 500, r.status_code


async def test_other_database_errors_stay_server_errors():
    # обработчик узкий: прочие ошибки базы - по-прежнему 500 и запись в журнал ошибок панели
    exc = DBAPIError("SELECT 1", {}, Exception("deadlock detected"))
    with pytest.raises(DBAPIError):
        await errors.db_value_error(None, exc)


async def test_naive_dates_are_taken_as_utc(app, admin):
    # дата без часового пояса (скрипт, curl) сравнивалась с текущим временем в UTC: TypeError и 500
    from tests.test_findings import REDIS, _scan, _setup

    a = await _setup(admin)
    await _scan(app, admin, a["id"], [REDIS], ["service"])
    fid = (await admin.get("/api/findings")).json()[0]["id"]
    r = await admin.post(f"/api/findings/{fid}/status",
                         json={"status": "accepted", "note": "x", "accepted_until": "2099-01-01T00:00:00"})
    assert r.status_code == 200, r.text
    assert r.json()["accepted_until"].startswith("2099-01-01T00:00:00") and r.json()["accepted_until"].endswith(
        ("Z", "+00:00"))
    r = await admin.post(f"/api/findings/{fid}/status",
                         json={"status": "accepted", "note": "x", "accepted_until": "2001-01-01T00:00:00"})
    assert r.status_code == 400 and r.json()["detail"] == "bad_date"
    r = await admin.put(f"/api/assets/{a['id']}/show", json={"level": "high", "until": "2099-01-01T00:00:00"})
    assert r.status_code == 200, r.text
    r = await admin.post(f"/api/assets/{a['id']}/tasks/status", json={
        "key": "x", "finding_ids": [fid], "status": "accepted", "accepted_until": "2001-01-01T00:00:00"})
    assert r.status_code == 400 and r.json()["detail"] == "bad_date"
    r = await admin.post("/api/alerts/seen", json={"until": "2001-01-01T00:00:00"})
    assert r.status_code == 200, r.text
