"""Общий срок задачи и остановка зависших инструментов.

Фейковый «зависший инструмент» - sh, который не реагирует на SIGTERM и держит
дочерний sleep в той же группе процессов.
"""

import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
import pytest

from kaskan_scanner import main as scanner_main
from kaskan_scanner import tools
from kaskan_scanner.main import Runner

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="process groups and /proc")

# лидер группы и его дочерний sleep игнорируют SIGTERM (игнор наследуется через exec)
HUNG = 'trap "" TERM; echo $$ > leader.pid; sleep 300 & echo $! > child.pid; wait'
# инструмент, который на SIGTERM завершается сам
POLITE = 'trap "echo term > got_term; exit 0" TERM; sleep 300 & echo $! > child.pid; wait'


def _alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"  # зомби уже не работает


async def _dead(*pids: int) -> bool:
    """SIGKILL доставляется асинхронно: даем процессам долю секунды исчезнуть."""
    for _ in range(100):
        if not any(_alive(p) for p in pids):
            return True
        await asyncio.sleep(0.02)
    return False


def _pids(workdir: Path, *names: str) -> list[int]:
    return [int((workdir / n).read_text()) for n in names]


async def _wait_files(workdir: Path, *names: str) -> None:
    for _ in range(100):
        if all((workdir / n).exists() and (workdir / n).read_text().strip() for n in names):
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"tool did not start: {names}")


@pytest.fixture
def fast_kill(monkeypatch):
    monkeypatch.setattr(tools, "KILL_GRACE", 0.5)
    monkeypatch.setattr(scanner_main, "STOP_WAIT", 5)


async def test_tool_timeout_kills_group_that_ignores_sigterm(tmp_path, fast_kill):
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        await tools.run(["sh", "-c", HUNG], 0.5, tmp_path)
    leader, child = _pids(tmp_path, "leader.pid", "child.pid")
    # SIGTERM не помог, через KILL_GRACE группа добита SIGKILL целиком
    assert time.monotonic() - started >= 0.9
    assert await _dead(leader, child)


async def test_tool_gets_sigterm_before_sigkill(tmp_path, fast_kill):
    task = asyncio.create_task(tools.run(["sh", "-c", POLITE], 60, tmp_path))
    await _wait_files(tmp_path, "child.pid")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (tmp_path / "got_term").read_text().strip() == "term"
    assert await _dead(*_pids(tmp_path, "child.pid"))


async def test_repeated_cancel_does_not_interrupt_kill(tmp_path, fast_kill):
    task = asyncio.create_task(tools.run(["sh", "-c", HUNG], 60, tmp_path))
    await _wait_files(tmp_path, "leader.pid", "child.pid")
    task.cancel()
    await asyncio.sleep(0.1)
    task.cancel()  # вторая отмена посреди ожидания после SIGTERM
    with pytest.raises(asyncio.CancelledError):
        await task
    leader, child = _pids(tmp_path, "leader.pid", "child.pid")
    assert await _dead(leader, child)  # SIGKILL доводится в фоне


def _backend(calls: list, cancel: bool = False, accepted: bool = True):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((time.monotonic(), request.url.path, json.loads(request.content or b"{}")))
        if request.url.path.endswith("/progress"):
            return httpx.Response(200, json={"cancel": cancel})
        return httpx.Response(200, json={"accepted": accepted})
    return handler


def _hung_handler(workdir: Path):
    async def hung(spec, guard, report):
        await report(10, "hung tool")
        # свой лимит инструмента больше срока задачи: остановить его должен общий срок
        await tools.run(["sh", "-c", HUNG], 3600, workdir)
        return {"findings": [{"late": True}]}
    return hung


async def test_job_deadline_stops_hung_tool(tmp_path, fast_kill, monkeypatch):
    """Регрессия: у зависшей задачи не срабатывал общий срок в сканере."""
    calls: list = []
    monkeypatch.setattr(scanner_main, "JOB_MARGIN", 0)
    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", _hung_handler(tmp_path))
    started = time.monotonic()
    async with httpx.AsyncClient(transport=httpx.MockTransport(_backend(calls)), base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 9, "kind": "discovery", "profile": "standard", "max_seconds": 1.5,
                                         "targets": {"ips": []}, "asset": {}})
        leader, child = _pids(tmp_path, "leader.pid", "child.pid")
        assert await _dead(leader, child)
        finished_at = time.monotonic()
        assert finished_at - started < 1.5 + 5
        await asyncio.sleep(0.5)
    finish = [b for _, path, b in calls if path.endswith("/finish")]
    assert len(finish) == 1
    assert finish[0]["status"] == "failed" and finish[0]["error"].startswith("timeout")
    assert finish[0]["result"] is None  # поздний результат инструмента не сдается
    assert not [p for t, p, _ in calls if t > finished_at]  # ни пульса, ни итогов после закрытия


async def test_cancel_from_backend_stops_hung_tool(tmp_path, fast_kill, monkeypatch):
    calls: list = []
    monkeypatch.setattr(scanner_main, "HEARTBEAT_EVERY", 0.2)
    started = asyncio.Event()

    async def hung(spec, guard, report):
        started.set()
        await tools.run(["sh", "-c", HUNG], 3600, tmp_path)  # пока инструмент висит, report не вызывается
        return {}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", hung)
    async with httpx.AsyncClient(transport=httpx.MockTransport(_backend(calls, cancel=True)),
                                 base_url="http://t") as api:
        await asyncio.wait_for(Runner(api, "s1").execute({"id": 10, "kind": "discovery", "profile": "standard",
                                                          "max_seconds": 3600, "targets": {"ips": []},
                                                          "asset": {}}), 10)
    assert started.is_set()
    leader, child = _pids(tmp_path, "leader.pid", "child.pid")
    assert await _dead(leader, child)
    finish = [b for _, path, b in calls if path.endswith("/finish")]
    assert finish[0]["status"] == "cancelled"


async def test_outer_cancel_does_not_leave_handler_running(tmp_path, fast_kill, monkeypatch):
    """Регрессия: запасной срок run_one закрывал задачу, а обработчик с инструментом работал дальше."""
    calls: list = []
    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", _hung_handler(tmp_path))
    async with httpx.AsyncClient(transport=httpx.MockTransport(_backend(calls)), base_url="http://t") as api:
        runner = Runner(api, "s1")
        spec = {"id": 11, "kind": "discovery", "profile": "standard", "max_seconds": 3600,
                "targets": {"ips": []}, "asset": {"target": "x"}}
        task = asyncio.create_task(runner.execute(spec))
        await _wait_files(tmp_path, "leader.pid", "child.pid")
        task.cancel()
        await asyncio.wait_for(task, 10)
        leader, child = _pids(tmp_path, "leader.pid", "child.pid")
        assert await _dead(leader, child)
    finish = [b for _, path, b in calls if path.endswith("/finish")]
    assert len(finish) == 1 and finish[0]["status"] == "cancelled"


async def test_late_result_rejected_by_backend_is_logged(tmp_path, monkeypatch, caplog):
    calls: list = []

    async def quick(spec, guard, report):
        return {}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", quick)
    async with httpx.AsyncClient(transport=httpx.MockTransport(_backend(calls, accepted=False)),
                                 base_url="http://t") as api:
        await Runner(api, "s1").execute({"id": 12, "kind": "discovery", "profile": "standard",
                                         "targets": {"ips": []}, "asset": {}})
    assert "result not accepted" in caplog.text
