"""Несколько задач сразу: у каждой свои пульс, отмена, Guard и итог; лимит сканера и страховка по памяти."""

import asyncio
import ipaddress
import json

import httpx

from kaskan_scanner import main as scanner_main
from kaskan_scanner.main import Runner, memory_share


def _spec(job_id: int) -> dict:
    ip = f"192.0.2.{10 + job_id}"
    return {"id": job_id, "kind": "discovery", "profile": "standard", "max_seconds": 60,
            "targets": {"ips": [ip]}, "asset": {"target": ip}}


class Backend:
    """Внутренний API бэкенда: выдает задачи из списка, записывает запросы, по просьбе теста просит отмену."""

    def __init__(self, specs: list[dict], cancel: set[int] | None = None):
        self.specs = list(specs)
        self.cancel = cancel or set()
        self.claims: list[list[int]] = []
        self.finished: dict[int, dict] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        path = request.url.path
        if path.endswith("/claim"):
            self.claims.append(body["running"])
            return httpx.Response(200, json=self.specs.pop(0)) if self.specs else httpx.Response(204)
        job_id = int(path.split("/")[3])
        if path.endswith("/progress"):
            return httpx.Response(200, json={"cancel": job_id in self.cancel})
        if path.endswith("/finish"):
            self.finished[job_id] = body
        return httpx.Response(200, json={"accepted": True})


async def _until(cond, steps: int = 2000) -> None:
    for _ in range(steps):
        if cond():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("condition not reached")


async def _stop(loop: asyncio.Task) -> None:
    loop.cancel()
    await asyncio.gather(loop, return_exceptions=True)


async def test_jobs_run_in_parallel_with_own_guard_and_result(monkeypatch):
    started: dict[int, set] = {}
    release = asyncio.Event()

    async def handler(spec, guard, report):
        started[spec["id"]] = guard.allowed
        await report(10, "start")
        await release.wait()
        return {"job": spec["id"]}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", handler)
    backend = Backend([_spec(1), _spec(2)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(backend.handler), base_url="http://t") as api:
        runner = Runner(api, "s1")
        loop = asyncio.create_task(runner.loop(0.01))
        try:
            await _until(lambda: len(started) == 2)
            # обе задачи идут одновременно, каждая со своим Guard; бэкенд знает, какие задачи в работе
            assert started == {1: {ipaddress.ip_address("192.0.2.11")}, 2: {ipaddress.ip_address("192.0.2.12")}}
            assert sorted(runner.running()) == [1, 2]
            assert backend.claims[:2] == [[], [1]]
            await _until(lambda: any(sorted(c) == [1, 2] for c in backend.claims))
            assert not backend.finished
            release.set()
            await _until(lambda: len(backend.finished) == 2 and not runner.active)
        finally:
            await _stop(loop)
    for job_id in (1, 2):
        assert backend.finished[job_id]["status"] == "succeeded"
        assert backend.finished[job_id]["result"] == {"job": job_id}


async def test_cancel_stops_only_its_job(monkeypatch):
    release = asyncio.Event()

    async def handler(spec, guard, report):
        await report(10, "start")
        await release.wait()
        return {"job": spec["id"]}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", handler)
    backend = Backend([_spec(1), _spec(2)], cancel={1})
    async with httpx.AsyncClient(transport=httpx.MockTransport(backend.handler), base_url="http://t") as api:
        runner = Runner(api, "s1")
        loop = asyncio.create_task(runner.loop(0.01))
        try:
            await _until(lambda: 1 in backend.finished and 2 in runner.running())
            assert backend.finished[1]["status"] == "cancelled" and 2 not in backend.finished
            release.set()
            await _until(lambda: 2 in backend.finished)
        finally:
            await _stop(loop)
    assert backend.finished[2]["status"] == "succeeded"


async def test_scanner_never_holds_more_than_max(monkeypatch):
    release = asyncio.Event()
    peak = 0

    async def handler(spec, guard, report):
        nonlocal peak
        peak = max(peak, len(runner.active))
        await release.wait()
        return {}

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", handler)
    backend = Backend([_spec(i) for i in range(1, 10)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(backend.handler), base_url="http://t") as api:
        runner = Runner(api, "s1")
        loop = asyncio.create_task(runner.loop(0.01))
        try:
            await _until(lambda: len(runner.active) == scanner_main.MAX_PARALLEL)
            await asyncio.sleep(0.1)
            # полный сканер больше не просит задач, пока одна не закончится
            assert len(runner.active) == scanner_main.MAX_PARALLEL
            assert max(len(c) for c in backend.claims) == scanner_main.MAX_PARALLEL - 1
        finally:
            release.set()
            await _stop(loop)
    assert peak == scanner_main.MAX_PARALLEL


async def test_stopping_scanner_stops_every_job(monkeypatch):
    stopped: list[int] = []

    async def handler(spec, guard, report):
        try:
            await asyncio.sleep(30)
        finally:
            stopped.append(spec["id"])

    monkeypatch.setitem(scanner_main.HANDLERS, "discovery", handler)
    backend = Backend([_spec(1), _spec(2)])
    async with httpx.AsyncClient(transport=httpx.MockTransport(backend.handler), base_url="http://t") as api:
        runner = Runner(api, "s1")
        loop = asyncio.create_task(runner.loop(0.01))
        await _until(lambda: len(runner.active) == 2)
        await asyncio.sleep(0.05)
        await _stop(loop)
    assert sorted(stopped) == [1, 2] and not runner.active
    assert {b["status"] for b in backend.finished.values()} == {"cancelled"}


def test_memory_share(tmp_path):
    (tmp_path / "memory.max").write_text("1000\n")
    (tmp_path / "memory.stat").write_text("anon 500\nfile 400\nshmem 100\n")
    # кэш файлов (шаблоны Nuclei) не считается: ядро отдаст его само
    assert memory_share(str(tmp_path)) == 0.6
    (tmp_path / "memory.max").write_text("max\n")
    assert memory_share(str(tmp_path)) is None
    assert memory_share(str(tmp_path / "missing")) is None


async def test_no_new_job_while_memory_is_tight(monkeypatch):
    share = {"v": 0.9}
    monkeypatch.setattr(scanner_main, "memory_share", lambda: share["v"])
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(204)),
                                 base_url="http://t") as api:
        runner = Runner(api, "s1")
        # пустой сканер берет задачу всегда: иначе чужая память в контейнере остановила бы очередь
        assert runner.can_take()
        busy = asyncio.create_task(asyncio.sleep(1))
        runner.active[busy] = 1
        assert not runner.can_take() and runner.memory_tight
        share["v"] = 0.3
        assert runner.can_take() and not runner.memory_tight
        busy.cancel()
        await asyncio.gather(busy, return_exceptions=True)
