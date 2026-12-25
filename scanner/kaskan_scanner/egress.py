"""Самопроверка фаервола выхода сканера (ops/egress-firewall.sh).

Граница области держится в процессе сканера (Guard), а взломанный контейнер ее обходит. Поэтому
на хосте стоит фаервол выхода, но ставит его администратор вручную. Сканер при старте и затем раз
в INTERVAL проверяет, что фаервол на месте: пробует открыть TCP к метаданным облака
(169.254.169.254:80) и к шлюзу своей сети (адрес хоста, порт 9). Данных не шлет: соединение
закрывается сразу, на хосте ничего не настраивается.

Фаервол отвечает REJECT с icmp-admin-prohibited: connect() сразу падает с EHOSTUNREACH - это
blocked. Соединение установилось или пришел отказ RST (ECONNREFUSED: адрес достижим, порт закрыт) -
open: фаервола нет или он без правил для моста сканера. Тайм-аут и остальное - unknown (у хоста не в
облаке метаданных нет, пакет просто теряется).

open пишется в журнал ошибок панели (ERROR -> panel_errors), не чаще раза в INTERVAL. Успешная проверка
закрывает эту ошибку в журнале (POST /internal/panel-error/resolve): фаервол поставили - ошибка уходит сама.
"""

import asyncio
import contextlib
import errno
import ipaddress
import logging

from kaskan_scanner import panel_errors

log = logging.getLogger("kaskan.scanner.egress")

METADATA = ("169.254.169.254", 80)
GATEWAY_PORT = 9  # discard: на хосте его обычно никто не слушает, sshd и журналы входа не задеваются
TIMEOUT = 3.0
INTERVAL = 6 * 3600
ACTION = "scanner egress self-check"  # действие ошибки в журнале панели (его же закрывает успешная проверка)
ROUTE = "/proc/net/route"


def default_gateway(path: str = ROUTE) -> str | None:
    """Шлюз маршрута по умолчанию контейнера (адрес хоста на мосту сканера)."""
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        cols = line.split()
        if len(cols) < 8 or cols[1] != "00000000" or int(cols[7], 16) != 0:
            continue
        try:
            gw = ipaddress.IPv4Address(int(cols[2], 16).to_bytes(4, "little"))
        except ValueError:
            continue
        if int(gw):
            return str(gw)
    return None


async def probe(ip: str, port: int) -> str:
    """blocked | open | unknown (см. описание модуля). Ничего не отправляет."""
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), TIMEOUT)
    except ConnectionRefusedError:
        return "open"
    except TimeoutError:
        return "unknown"
    except OSError as exc:
        return "blocked" if exc.errno == errno.EHOSTUNREACH else "unknown"
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return "open"


async def check(gateway: str | None = None) -> dict:
    """Итог самопроверки: {"metadata": ..., "gateway": ..., "gateway_ip": ..., "ok": bool}."""
    gw = gateway if gateway is not None else default_gateway()
    meta = await probe(*METADATA)
    gws = await probe(gw, GATEWAY_PORT) if gw else "unknown"
    return {"metadata": meta, "gateway": gws, "gateway_ip": gw or "", "ok": "open" not in (meta, gws)}


async def watch(interval: float = INTERVAL) -> None:
    """Фоновая самопроверка; сбой самой проверки сканер не останавливает."""
    while True:
        try:
            got = await check()
        except Exception as exc:  # noqa: BLE001
            log.warning("egress self-check failed: %s", exc)
        else:
            if not got["ok"]:
                log.error("egress firewall is not active for the scanner: metadata %s:%s %s, gateway %s:%s %s. "
                          "Install it on the host: ops/egress-firewall.sh --install",
                          *METADATA, got["metadata"], got["gateway_ip"] or "-", GATEWAY_PORT, got["gateway"],
                          extra={"panel_action": ACTION})
            else:
                log.info("egress self-check: metadata %s, gateway %s", got["metadata"], got["gateway"])
                # фаервол на месте: прежняя ошибка в журнале панели закрывается (иначе висела бы до разбора вручную)
                panel_errors.resolve(ACTION)
        await asyncio.sleep(interval)
