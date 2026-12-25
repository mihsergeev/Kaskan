"""Цикл сканера: забрать задачу, выполнить с пульсом, сдать результат.

Сканер не знает пароля базы и не видит ее сеть. Все, что ему известно о
мире, - задача, полученная от бэкенда по внутреннему API.

Задачи идут параллельно: у каждой свои пульс, срок, отмена, Guard и рабочий
каталог. Сколько сразу - решает бэкенд (настройка панели, jobs.claim): сканер
шлет список своих задач и получает новую, только пока их меньше настройки.
"""

import asyncio
import contextlib
import gzip
import json
import logging
import os
import socket
import sys

import httpx

from kaskan_scanner import collect, discovery, egress, external, findings, k8s, panel_errors, tools, tplverify, wayback
from kaskan_scanner.guard import Guard, Refused
from kaskan_scanner.panel_errors import TargetError
from kaskan_scanner.text import clean

log = logging.getLogger("kaskan.scanner")

HANDLERS = {"discovery": discovery.run, "external": external.run, "collect": collect.run, "k8s": k8s.run}
HEARTBEAT_EVERY = 20
# Собственный срок задачи: max_seconds из задачи минус запас. Бэкенд по max_seconds
# просит отмену, а еще через 2 минуты закрывает задачу как timeout. Сканер не ждет
# ни того, ни другого: к сроку сам останавливает инструменты и сдает итог, пока
# задача еще его, даже если пульс до бэкенда не доходит.
JOB_MARGIN = 30
# сколько ждать, пока отмененный обработчик остановит свои процессы (SIGTERM, затем SIGKILL)
STOP_WAIT = 2 * tools.KILL_GRACE + 5
# паузы между попытками сдать итог задачи (последняя попытка - после последней паузы)
FINISH_RETRY = (3, 10)
# Итог до PLAIN_MAX байт идет JSON в /finish (его принимает и бэкенд до сжатой выгрузки). Больше - gzip
# в /finish-gz: бэкенд принимает до 16 МБ после распаковки и 4 МБ сжатого (api/internal.py), сканер
# укладывается в RAW_BUDGET и GZ_BUDGET с запасом (findings.fit).
PLAIN_MAX = 500_000
RAW_BUDGET = 12 * 1024 * 1024
GZ_BUDGET = 3 * 1024 * 1024
# Больше задач сразу сканер не держит, даже если бэкенд разрешил бы (настройка панели - от 1 до 5).
MAX_PARALLEL = 5
# Новая задача не берется, пока занятая задачами память контейнера (anon + tmpfs) выше этой доли его
# лимита: идущие сканы еще растут (Nuclei), и лишняя задача довела бы до OOM всех. Страховка на случай,
# если настройку подняли выше, чем позволяет KASKAN_MEM_SCANNER.
MEMORY_HIGH = 0.6
CGROUP = "/sys/fs/cgroup"


# SBOM образа сканера (запечен при сборке, scanner/Dockerfile) для самопроверки панели
SBOM_PATH = "/usr/share/kaskan/sbom/scanner.cdx.json"
SBOM_MAX = 32 * 1024 * 1024
SBOM_RETRY = 30


class Cancelled(Exception):
    pass


def _read_sbom(path: str) -> bytes:
    try:
        with open(path, "rb") as f:
            body = f.read(SBOM_MAX + 1)
    except OSError:
        return b""
    return b"" if len(body) > SBOM_MAX else body


async def send_sbom(api: httpx.AsyncClient, path: str = SBOM_PATH, attempts: int = 20,
                    retry: float = SBOM_RETRY) -> bool:
    """Один раз при старте: бэкенд включает SBOM в самопроверку панели (объект «эта панель»).

    Пустое тело - в образе SBOM нет, панель покажет «нет данных». Бэкенд может подняться
    позже сканера, поэтому несколько попыток; неудача на работу сканера не влияет."""
    body = await asyncio.to_thread(_read_sbom, path)
    for _ in range(attempts):
        try:
            r = await api.post("/internal/selfcheck/sbom", content=body,
                               headers={"content-type": "application/json"}, timeout=60)
            if r.status_code < 500:
                return r.status_code == 200
        except httpx.HTTPError as exc:
            log.debug("sbom push failed: %s", exc)
        await asyncio.sleep(retry)
    return False


async def stop_work(work: asyncio.Task) -> None:
    """Отменяет обработчик задачи и ждет, пока он остановит свои процессы."""
    work.cancel()
    await asyncio.wait({work}, timeout=STOP_WAIT)
    if not work.done():
        log.error("job handler did not stop in %s s", STOP_WAIT)
    elif not work.cancelled():
        work.exception()  # итог остановленного обработчика не нужен, но и в журнал asyncio не идет


def memory_share(root: str = CGROUP) -> float | None:
    """Доля лимита памяти контейнера, занятая процессами и tmpfs (без кэша файлов, его ядро отдаст само).
    None - лимита нет или cgroup v2 не видна."""
    try:
        with open(os.path.join(root, "memory.max")) as f:
            limit = f.read().strip()
        with open(os.path.join(root, "memory.stat")) as f:
            stat = dict(line.split()[:2] for line in f if line.strip())
        used = int(stat.get("anon", 0)) + int(stat.get("shmem", 0))
    except (OSError, ValueError):
        return None
    if not limit.isdigit() or int(limit) <= 0:
        return None
    return used / int(limit)


class Runner:
    def __init__(self, api: httpx.AsyncClient, name: str):
        self.api = api
        self.name = name
        # выполняемые задачи: asyncio-задача -> id задачи панели
        self.active: dict[asyncio.Task, int | None] = {}
        self.memory_tight = False

    def running(self) -> list[int]:
        return [job_id for job_id in self.active.values() if job_id is not None]

    async def claim(self) -> dict | None:
        r = await self.api.post("/internal/jobs/claim", json={"runner": self.name, "running": self.running()})
        if r.status_code == 204:
            return None
        r.raise_for_status()
        return r.json()

    async def upload_report(self, job_id: int, body: bytes, kind: str = "report") -> dict:
        r = await self.api.post(f"/internal/jobs/{job_id}/{kind}", content=body, timeout=300,
                                headers={"content-type": "application/gzip", "x-kaskan-runner": self.name})
        if r.status_code >= 500:
            raise RuntimeError(f"report upload failed: {r.status_code} {clean(r.text, 200)}")
        if r.status_code != 200:
            # отчет с цели не прошел проверку или задача уже не наша: итог задачи, не сбой сканера
            raise TargetError(f"report rejected: {r.status_code} {clean(r.text, 200)}")
        data = r.json()
        return {k: data.get(k) for k in ("snapshot_id", "packages", "counts") if k in data}

    async def deliver(self, job_id: int, payload: dict, packed: bytes | None = None) -> httpx.Response:
        """Итог задачи. Бэкенд перезапускается или отвечает 5xx - несколько попыток: иначе итог
        многочасового скана пропадает, а задачу через 2 минуты без пульса снимут как runner_lost.
        Повтор безопасен: уже закрытую задачу бэкенд не примет второй раз (accepted: false).
        packed - тот же итог в gzip для /finish-gz (большой результат)."""
        async def post() -> httpx.Response:
            if packed is None:
                return await self.api.post(f"/internal/jobs/{job_id}/finish", json=payload)
            return await self.api.post(f"/internal/jobs/{job_id}/finish-gz", content=packed, timeout=120,
                                       headers={"content-type": "application/gzip"})

        for delay in FINISH_RETRY:
            try:
                r = await post()
            except httpx.TransportError as exc:
                log.warning("job %s: finish failed, retry in %s s: %s", job_id, delay, exc)
            else:
                if r.status_code < 500:
                    return r
                log.warning("job %s: finish answered %s, retry in %s s", job_id, r.status_code, delay)
            await asyncio.sleep(delay)
        return await post()

    async def finish(self, job_id: int, payload: dict) -> httpx.Response:
        """Сдать итог: маленький - JSON, большой - урезанный до бюджета (findings.fit) и сжатый.
        Не влез и так или бэкенд без /finish-gz (старая версия во время выката) - задача failed
        с result_too_large, как раньше: без результата бэкенд ничего не закрывает."""
        if len(json.dumps(payload)) <= PLAIN_MAX:
            return await self.deliver(job_id, payload)
        result = payload.get("result")
        packed = None
        if isinstance(result, dict) and await asyncio.to_thread(findings.fit, result, RAW_BUDGET):
            packed = await asyncio.to_thread(lambda: gzip.compress(json.dumps(payload).encode(), 6))
            if len(packed) > GZ_BUDGET:
                packed = None
        if packed is not None:
            r = await self.deliver(job_id, payload, packed)
            if r.status_code not in (404, 405):
                return r
            log.warning("job %s: the backend has no /finish-gz, the large result is dropped", job_id)
        failed = {**payload, "result": None, "error": "result_too_large"}
        if payload.get("status") == "succeeded":
            failed["status"] = "failed"
        return await self.deliver(job_id, failed)

    async def execute(self, spec: dict) -> None:
        job_id = spec["id"]
        state = {"progress": 0, "message": "start", "cancel": False}
        loop = asyncio.get_running_loop()
        limit = max(1.0, float(spec.get("max_seconds", 900)) - JOB_MARGIN)
        deadline = loop.time() + limit

        async def push() -> None:
            r = await self.api.post(f"/internal/jobs/{job_id}/progress",
                                    json={"runner": self.name, "progress": state["progress"],
                                          "message": state["message"]})
            if r.status_code == 200 and r.json().get("cancel"):
                state["cancel"] = True

        async def report(progress: int, message: str) -> None:
            state["progress"], state["message"] = progress, clean(message, 200)
            # бэкенд на секунды недоступен (перезапуск): прогресс уйдет со следующим пульсом,
            # а не обрывает многочасовой скан
            with contextlib.suppress(httpx.HTTPError, ValueError):
                await push()
            if state["cancel"]:
                raise Cancelled()

        async def heartbeat() -> None:
            while True:
                await asyncio.sleep(HEARTBEAT_EVERY)
                # непонятный ответ не должен молча остановить пульс: с ним пропал бы и запрос отмены
                with contextlib.suppress(httpx.HTTPError, ValueError):
                    await push()

        handler = HANDLERS.get(spec["kind"])
        status, result, error = "failed", None, ""
        beat = asyncio.create_task(heartbeat())
        work: asyncio.Task | None = None
        try:
            if handler is None:
                raise ValueError(f"unknown job kind {spec['kind']}")
            guard = Guard(spec["targets"]["ips"])
            # внешнему скану - срок задачи: ближе к нему он сдает частичный итог, а не теряет все (external.run)
            work = asyncio.create_task(handler(spec, guard, report, deadline=deadline) if handler is external.run
                                       else handler(spec, guard, report))
            while not work.done():
                await asyncio.wait({work}, timeout=max(0.0, min(2.0, deadline - loop.time())))
                if work.done():
                    break
                if state["cancel"]:
                    await stop_work(work)
                    raise Cancelled()
                if loop.time() >= deadline:
                    # общий срок задачи: инструменты останавливаются, их поздний результат не сдается
                    await stop_work(work)
                    raise TimeoutError(f"timeout: job limit {int(limit)} s")
            result = work.result()
            if isinstance(result, dict) and "report_gz" in result:
                # отчет коллектора идет отдельным запросом: он больше предела результата
                result.update(await self.upload_report(job_id, result.pop("report_gz")))
            if isinstance(result, dict) and "k8s_gz" in result:
                result.update(await self.upload_report(job_id, result.pop("k8s_gz"), "k8s"))
            status = "succeeded"
        except (Cancelled, asyncio.CancelledError):
            status, error = "cancelled", "cancelled"
        except Refused as exc:
            status, error = "failed", f"refused: {clean(str(exc), 200)}"
        except (TargetError, TimeoutError) as exc:
            # цель недоступна или не уложилась в срок: видно в задаче, в журнал ошибок не идет
            status, error = "failed", clean(str(exc) or type(exc).__name__, 400)
        except Exception as exc:  # noqa: BLE001
            # сбой самого сканера: в журнал ошибок панели с задачей и этапом
            log.exception("job %s failed", job_id, extra={"panel_error": False})
            panel_errors.report_exception(exc, action=f"job {spec.get('kind')}/{spec.get('profile')}",
                                          message=f"job {job_id} failed", job_id=job_id, stage=state["message"])
            status, error = "failed", clean(f"{type(exc).__name__}: {exc}", 400)
        finally:
            beat.cancel()
            if work is not None and not work.done():
                # выход по внешней отмене (запасной срок run_one, остановка сканера): обработчик
                # и его процессы не остаются работать по задаче, которую сканер уже закрыл
                await stop_work(work)
        payload = {"runner": self.name, "status": status, "result": result, "error": error}
        r = await self.finish(job_id, payload)
        log.info("job %s %s %s", job_id, status, error)
        with contextlib.suppress(ValueError):
            if r.status_code == 200 and r.json().get("accepted") is False:
                # бэкенд уже закрыл задачу (таймаут, потеря пульса, другой раннер): итог отброшен
                log.warning("job %s: result not accepted, the job is already closed", job_id)

    def can_take(self) -> bool:
        if len(self.active) >= MAX_PARALLEL:
            return False
        share = memory_share() if self.active else None
        tight = share is not None and share > MEMORY_HIGH
        if tight and not self.memory_tight:
            log.warning("memory %.0f%% of the limit, %d jobs running: no new job until it drops",
                        share * 100, len(self.active))
        self.memory_tight = tight
        return not tight

    async def idle(self, poll: float) -> None:
        """Пауза до следующего запроса задачи; закончилась одна из задач - сразу."""
        if self.active:
            await asyncio.wait(set(self.active), timeout=poll, return_when=asyncio.FIRST_COMPLETED)
        else:
            await asyncio.sleep(poll)

    def start(self, spec: dict) -> asyncio.Task:
        job_id = spec.get("id") if isinstance(spec, dict) else None
        task = asyncio.create_task(self.run_safe(spec))
        self.active[task] = job_id if isinstance(job_id, int) else None
        task.add_done_callback(lambda t: self.active.pop(t, None))
        return task

    async def run_safe(self, spec: dict) -> None:
        try:
            await self.run_one(spec)
        except Exception:  # noqa: BLE001 - задача с неожиданным форматом не должна останавливать сканер
            log.exception("job %s: scanner loop failed", spec.get("id") if isinstance(spec, dict) else "?")

    async def loop(self, poll: float) -> None:
        try:
            while True:
                if not self.can_take():
                    await self.idle(poll)
                    continue
                try:
                    spec = await self.claim()
                except httpx.HTTPError as exc:
                    log.warning("claim failed: %s", exc)
                    await asyncio.sleep(5)
                    continue
                if spec is None:
                    await self.idle(poll)
                    continue
                self.start(spec)
        finally:
            # остановка сканера: обработчики останавливают свои процессы и сдают cancelled
            for task in self.active:
                task.cancel()
            if self.active:
                await asyncio.wait(set(self.active), timeout=STOP_WAIT + 5)

    async def run_one(self, spec: dict) -> None:
        job_id = spec["id"]
        action = f"job {spec.get('kind')}/{spec.get('profile')}"
        log.info("job %s %s/%s %s", job_id, spec["kind"], spec["profile"], spec["asset"]["target"])
        try:
            await asyncio.wait_for(self.execute(spec), spec.get("max_seconds", 900) + 60)
        except TimeoutError as exc:
            # запасной срок: execute сам останавливается к сроку задачи, а при отмене
            # здесь сдает cancelled; сюда попадает только зависшая отправка итога,
            # такую задачу бэкенд снимет как зависшую
            log.warning("job %s aborted: %s", job_id, exc or "timeout")
        except httpx.HTTPError as exc:
            # итог задачи не дошел до бэкенда - это сбой связи сканера с панелью
            log.error("job %s: result not delivered: %s: %s", job_id, type(exc).__name__, exc,
                      extra={"panel_action": action, "job_id": job_id})


def panel_error_post(api: httpx.AsyncClient, name: str) -> panel_errors.Post:
    """Отправка записей журнала ошибок панели: ошибка - /internal/panel-error, закрытие своей ошибки (проверка
    снова проходит, panel_errors.resolve) - /internal/panel-error/resolve."""
    async def post(item: dict) -> int:
        if item.get("resolve"):
            r = await api.post("/internal/panel-error/resolve", json={"runner": name, "action": item["action"]},
                               timeout=10)
        else:
            r = await api.post("/internal/panel-error", json={**item, "runner": name}, timeout=10)
        return r.status_code
    return post


def wayback_store(api: httpx.AsyncClient, name: str) -> wayback.Store:
    """Кэш списка адресов из веб-архива в бэкенде: хост бэкенд берет из задачи, сканер передает только ее номер."""
    headers = {"x-kaskan-runner": name}

    async def load(job_id: int) -> dict | None:
        r = await api.get(f"/internal/jobs/{job_id}/wayback", headers=headers, timeout=wayback.CACHE_TIMEOUT)
        return r.json() if r.status_code == 200 else None

    async def save(job_id: int, data: dict) -> bool:
        r = await api.put(f"/internal/jobs/{job_id}/wayback", json=data, headers=headers,
                          timeout=wayback.CACHE_TIMEOUT)
        return r.status_code == 200

    return wayback.Store(load, save)


async def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # опрос очереди раз в несколько секунд - не повод писать строку в лог
    logging.getLogger("httpx").setLevel(logging.WARNING)
    token = os.environ.get("KASKAN_SCANNER_TOKEN", "")
    if len(token) < 32:
        log.error("KASKAN_SCANNER_TOKEN is missing or shorter than 32 characters")
        return 1
    url = os.environ.get("KASKAN_API_URL", "http://backend:8000")
    name = os.environ.get("KASKAN_RUNNER") or clean(socket.gethostname(), 64) or "scanner"
    poll = float(os.environ.get("KASKAN_POLL_SECONDS", "3"))
    async with httpx.AsyncClient(base_url=url, headers={"authorization": f"Bearer {token}"},
                                 timeout=20) as api:
        sender = panel_errors.install(panel_error_post(api, name))
        wayback.install_store(wayback_store(api, name))
        sending = asyncio.create_task(sender.run())
        sbom = asyncio.create_task(send_sbom(api))
        # фаервол выхода ставится на хосте вручную (ops/egress-firewall.sh): сканер сам проверяет, что он есть
        egress_watch = asyncio.create_task(egress.watch())
        # режим latest: шаблоны nuclei из общего тома - только сверенные с релизом (tplverify)
        templates_watch = asyncio.create_task(tplverify.watch(tools.SHARED_TEMPLATES))
        try:
            await Runner(api, name).loop(poll)
        finally:
            egress_watch.cancel()
            templates_watch.cancel()
            sbom.cancel()
            sending.cancel()
            panel_errors.uninstall()
            wayback.install_store(None)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
