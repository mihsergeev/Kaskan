"""Место находки у сайта за CDN: имя сайта и порт вместо адреса CDN.

Сайт за Cloudflare и другими CDN от скана к скану резолвится в разные anycast-адреса одного набора
(188.114.96.1 -> 188.114.96.3). Находки TLS (testssl) и служб (svc) с местом «адрес:порт» при этом
закрывались как исправленные на старых адресах и открывались как новые на новых: ложное «исправлено»,
сброс срока и первого обнаружения (рабочая панель, 13.12: 48 находок у двух сайтов за один скан).

У порта, за которым сканер увидел CDN (open_ports[].cdn, fingerprint.cdn_of), место находки - имя сайта
и порт: admin.example.invalid:443. Адрес CDN остается в доказательстве и в result.tls задачи.
Находки, которые раньше легли на адрес CDN, переезжают на новое место при первом скане, который нашел их
снова (findings.ingest moved): та же строка, та же история и срок, событие moved. Вторая копия той же
находки на другом адресе того же набора закрывается с пояснением, а не как «не найдена сканом».

Только сайты (у сервера нет имени, на которое можно сослаться) и только порты, где CDN виден в этом скане.
"""

import ipaddress
import re
from collections.abc import Callable

from app import targets

# «192.0.2.1:443» и «[2001:db8::1]:443» - место, которое пишут сканер (testssl, порты) и matcher (svc)
_IP_PORT = re.compile(r"^(?:\[(?P<v6>[0-9a-fA-F:.]{2,45})\]|(?P<v4>[0-9.]{7,15})):(?P<port>\d{1,5})$")


def site_host(asset) -> str:
    """Имя сайта из цели объекта; у сервера, кластера и сайта по IP - пусто."""
    if asset is None or asset.kind != "site":
        return ""
    try:
        parsed = targets.parse_asset(asset)
    except targets.TargetError:
        return ""
    return parsed.host if parsed.host and parsed.ip is None else ""


def _split(location: str) -> tuple[str, int] | None:
    m = _IP_PORT.match(location)
    if m is None:
        return None
    raw = m.group("v6") or m.group("v4")
    try:
        ip = str(ipaddress.ip_address(raw))
    except ValueError:
        return None
    return ip, int(m.group("port"))


def cdn_ports(result: dict | None) -> set[tuple[str, int]]:
    """(адрес, порт), за которыми скан увидел CDN."""
    out: set[tuple[str, int]] = set()
    for h in (result or {}).get("hosts") or []:
        if not isinstance(h, dict):
            continue
        try:
            ip = str(ipaddress.ip_address(str(h.get("ip") or "")))
        except ValueError:
            continue
        for item in (h.get("open_ports") or [])[:1000]:
            if isinstance(item, dict) and isinstance(item.get("port"), int) and isinstance(item.get("cdn"), str) \
                    and item["cdn"]:
                out.add((ip, item["port"]))
    return out


def place(host: str, port: int) -> str:
    return f"{host}:{port}"


def relocate(items: list, ports: set[tuple[str, int]], host: str) -> int:
    """Находки сканера на адресе CDN -> место по имени сайта (на месте, в словарях items). Сколько переписано."""
    if not host or not ports:
        return 0
    n = 0
    for it in items:
        if not isinstance(it, dict) or not isinstance(it.get("location"), str):
            continue
        hit = _split(it["location"])
        if hit is not None and hit in ports:
            it["location"] = place(host, hit[1])
            n += 1
    return n


def mover(ports: set[tuple[str, int]], host: str) -> Callable[[str], str | None] | None:
    """Для findings.ingest(moved=...): старое место «адрес:порт» на порту, где теперь CDN, -> место по имени.
    Старый адрес мог быть другим адресом того же набора CDN: в этом скане его уже нет, поэтому смотрим на порт.
    Переезжает только находка, которую этот скан нашел снова (на новом месте), - это решает ingest."""
    if not host or not ports:
        return None
    cdn = {p for _, p in ports}

    def moved(location: str) -> str | None:
        hit = _split(location)
        return place(host, hit[1]) if hit is not None and hit[1] in cdn else None

    return moved
