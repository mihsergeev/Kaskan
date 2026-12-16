"""Ошибки сканера в журнал ошибок панели: что уходит, что нет, и что сканер не падает без бэкенда.

Сеть не нужна: транспорт подменяется функцией, которая складывает записи в список."""

import asyncio
import json
import logging

import httpx
import pytest

from kaskan_scanner import external, panel_errors, tools
from kaskan_scanner import main as scanner_main
from kaskan_scanner.main import Runner
from kaskan_scanner.panel_errors import TargetError

SPEC = {"id": 9, "kind": "discovery", "profile": "standard", "targets": {"ips": ["192.0.2.10"]},
        "asset": {"target": "192.0.2.10"}}


@pytest.fixture
def sent():
    items: list[dict] = []

    async def post(item: dict) -> int:
        items.append(item)
        return 200

    sender = panel_errors.install(post)
    yield items, sender
    panel_errors.uninstall()


def _api(calls: list | None = None) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append((request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"cancel": False, "accepted": True})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t")


async def test_handler_sends_error_not_warning_or_info(sent):
    items, sender = sent
    lg = logging.getLogger("kaskan.scanner.test")
    lg.info("job 1 started")
    lg.warning("claim failed: backend unreachable")
    try:
        raise ValueError("bad answer, token=abc123secret from https://u:hunter22@192.0.2.10/")
    except ValueError:
        lg.exception("parse %s", "ssh", extra={"panel_action": "tool ssh-audit", "job_id": 5})
    await sender.flush()
    [item] = items
    assert item["action"] == "tool ssh-audit" and item["job_id"] == 5
    assert item["message"].startswith("parse ssh: ValueError: bad answer")
    assert "Traceback" in item["detail"] and "test_panel_errors.py" in item["detail"]
    text = item["message"] + item["detail"]
    assert "abc123secret" not in text and "hunter22" not in text and "***" in text


async def test_same_error_throttled_and_queue_bounded():
    items: list[dict] = []

    async def post(item):
        items.append(item)
        return 200

    sender = panel_errors.Sender(post, queue_max=3)
    assert sender.submit(action="tool nuclei", message="nuclei http exit 2 on 192.0.2.10")
    # тот же сбой на другом адресе - та же ошибка
    assert not sender.submit(action="tool nuclei", message="nuclei http exit 2 on 192.0.2.11")
    assert sender.submit(action="tool testssl", message="testssl output: bad json")
    assert sender.submit(action="job collect/standard", message="KeyError: 'collect'")
    assert not sender.submit(action="job k8s/standard", message="KeyError: 'k8s'")  # очередь полна
    assert sender.dropped == 1
    await sender.flush()
    assert [i["action"] for i in items] == ["tool nuclei", "tool testssl", "job collect/standard"]
    long = "x" * 5000
    assert sender.submit(action="a" * 500, message=long, detail=long * 3)
    await sender.flush()
    assert len(items[-1]["message"]) <= panel_errors.MSG_MAX and len(items[-1]["detail"]) <= panel_errors.DETAIL_MAX
    assert len(items[-1]["action"]) <= panel_errors.ACTION_MAX


async def test_backend_unreachable_does_not_break_scanner(caplog):
    state = {"down": True, "seen": 0}
    items: list[dict] = []

    async def post(item):
        state["seen"] += 1
        if state["down"]:
            raise httpx.ConnectError("connection refused")
        items.append(item)
        return 200

    sender = panel_errors.install(post)
    try:
        logging.getLogger("kaskan.scanner.test").error("tool nuclei crashed")
        assert await sender.send_one() is None  # не отправилось, запись ждет
        assert await sender.send_one() is None
        assert len(sender.queue) == 1 and items == []
        # недоступный журнал - предупреждение в лог один раз и не новая запись в очередь
        warns = [r for r in caplog.records if r.name == panel_errors.log.name]
        assert len(warns) == 1 and warns[0].levelno == logging.WARNING
        state["down"] = False
        await sender.flush()
        assert [i["message"] for i in items] == ["tool nuclei crashed"] and not sender.queue
    finally:
        panel_errors.uninstall()


async def test_background_sender_retries_and_rejected_is_dropped(monkeypatch):
    codes = [503, 422, 200]
    items: list[dict] = []

    async def post(item):
        items.append(item)
        return codes.pop(0)

    monkeypatch.setattr(asyncio, "sleep", _fast_sleep)
    sender = panel_errors.Sender(post)
    task = asyncio.create_task(sender.run())
    try:
        await _fast_sleep(0)
        sender.submit(action="a", message="first")
        sender.submit(action="b", message="second")
        for _ in range(500):
            if not sender.queue:
                break
            await _fast_sleep(0)
        # 503 - повтор той же записи, 422 - отвергнута насовсем, дальше следующая
        assert [i["message"] for i in items] == ["first", "first", "second"] and not sender.queue
    finally:
        task.cancel()


_real_sleep = asyncio.sleep


async def _fast_sleep(_delay, *a, **kw):
    await _real_sleep(0)


async def test_runner_sends_unexpected_exception_once_with_job_and_stage(sent, monkeypatch):
    items, sender = sent
    calls: list = []

    async def broken(spec, guard, report):
        await report(30, "testssl 192.0.2.10:443")
        return {}["hosts"]

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", broken)
    async with _api(calls) as api:
        await Runner(api, "s1").execute(SPEC)
    await sender.flush()
    [item] = items
    assert item["job_id"] == 9 and item["action"] == "job discovery/standard"
    assert item["message"] == "job 9 failed: KeyError: 'hosts'"
    assert item["detail"].startswith("Этап: testssl 192.0.2.10:443")
    finish = [b for p, b in calls if p.endswith("/finish")][0]
    assert finish["status"] == "failed" and finish["error"].startswith("KeyError")


@pytest.mark.parametrize("exc", [TargetError("192.0.2.10: timeout"), TimeoutError(),
                                 scanner_main.Refused("127.0.0.1 is a forbidden address")])
async def test_runner_expected_outcomes_not_sent(sent, monkeypatch, exc):
    items, sender = sent
    calls: list = []

    async def fails(spec, guard, report):
        raise exc

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", fails)
    async with _api(calls) as api:
        await Runner(api, "s1").execute(SPEC)
    await sender.flush()
    assert items == []
    assert [b for p, b in calls if p.endswith("/finish")][0]["status"] == "failed"


async def test_runner_cancel_not_sent(sent, monkeypatch):
    items, sender = sent

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"cancel": True, "accepted": True})

    async def slow(spec, guard, report):
        await report(10, "start")
        await asyncio.sleep(10)

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", slow)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as api:
        await Runner(api, "s1").execute(SPEC)
    await sender.flush()
    assert items == []


async def test_result_not_delivered_is_sent(sent, monkeypatch):
    items, sender = sent

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/finish"):
            raise httpx.ConnectError("backend down")
        return httpx.Response(200, json={"cancel": False})

    async def ok(spec, guard, report):
        return {"hosts": []}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", ok)
    monkeypatch.setattr(scanner_main, "FINISH_RETRY", (0,))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as api:
        await Runner(api, "s1").run_one(SPEC)
    await sender.flush()
    [item] = items
    assert item["job_id"] == 9 and "result not delivered: ConnectError" in item["message"]


async def test_bad_job_spec_does_not_stop_loop(sent, monkeypatch):
    items, sender = sent
    specs = [{"id": 3, "kind": "discovery"}]  # без profile и asset

    async def claim(self):
        if specs:
            return specs.pop()
        # задача идет отдельно от цикла: остановить цикл, когда выданная закончилась
        while self.active:
            await _real_sleep(0)
        raise asyncio.CancelledError

    monkeypatch.setattr(Runner, "claim", claim)
    monkeypatch.setattr(asyncio, "sleep", _fast_sleep)
    async with _api() as api:
        with pytest.raises(asyncio.CancelledError):
            await Runner(api, "s1").loop(0)
    await sender.flush()
    [item] = items
    assert "scanner loop failed: KeyError" in item["message"]


def test_tool_failure_sent_timeout_not(sent):
    items, sender = sent
    result: dict = {"errors": []}
    external._tool_failed(result, SPEC, "testssl", "testssl 192.0.2.10:443", TimeoutError())
    external._tool_failed(result, SPEC, "testssl", "testssl 192.0.2.10:443",
                          tools.ToolError("testssl output: Expecting value"))
    assert result["errors"] == ["testssl 192.0.2.10:443: timeout",
                                "testssl 192.0.2.10:443: testssl output: Expecting value"]
    [item] = list(sender.queue)
    assert item["action"] == "tool testssl" and item["job_id"] == 9
    assert item["message"] == "testssl 192.0.2.10:443: testssl output: Expecting value"


def test_report_exception_without_install_is_noop():
    panel_errors.uninstall()
    assert panel_errors.report_exception(ValueError("x"), action="job", message="m") is False
