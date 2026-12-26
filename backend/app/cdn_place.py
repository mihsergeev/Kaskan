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

Так же - адреса находок nuclei (http, panels, expose, dast): https://188.114.96.1:443/.env ->
https://admin.example.invalid:443/.env. Их место - адрес цели nuclei (IP), и каждая смена anycast-адреса закрывала их
как исправленные и открывала заново. Непроверенные места скана (unchecked, unchecked_by) на адресе CDN держат и место
по имени: иначе находка, переехавшая на имя, закрылась бы, хотя ее шаблон на этом скане упал (unchecked_places).

Только сайты (у сервера нет имени, на которое можно сослаться) и только порты, где CDN виден в этом скане.
"""

import ipaddress
import re
from collections.abc import Callable

from app import targets

# «192.0.2.1:443» и «[2001:db8::1]:443» - место, которое пишут сканер (testssl, порты) и matcher (svc)
_IP_PORT = re.compile(r"^(?:\[(?P<v6>[0-9a-fA-F:.]{2,45})\]|(?P<v4>[0-9.]{7,15})):(?P<port>\d{1,5})$")
# «https://192.0.2.1:443/.env», «http://[2001:db8::1]:8080/x?q» - место находок nuclei (адрес цели и путь)
_URL = re.compile(r"^(?P<scheme>https?)://(?:\[(?P<v6>[0-9a-fA-F:.]{2,45})\]|(?P<v4>[0-9.]{7,15}))"
                  r"(?::(?P<port>\d{1,5}))?(?P<rest>[/?#].*)?$", re.S)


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


def _split_url(location: str) -> tuple[str, int, str, str] | None:
    """(адрес, порт, схема, путь) места-URL с адресом вместо имени; порт без явного - по схеме."""
    m = _URL.match(location)
    if m is None:
        return None
    try:
        ip = str(ipaddress.ip_address(m.group("v6") or m.group("v4")))
    except ValueError:
        return None
    scheme = m.group("scheme")
    port = int(m.group("port")) if m.group("port") else (443 if scheme == "https" else 80)
    return ip, port, scheme, m.group("rest") or ""


def _renamed(location: str, host: str, hit_port: Callable[[str, int], bool]) -> str | None:
    """Место на имени сайта для места на адресе (ip:порт или URL), если hit_port(адрес, порт); иначе None."""
    if (hit := _split(location)) is not None:
        return place(host, hit[1]) if hit_port(*hit) else None
    if (url := _split_url(location)) is not None:
        ip, port, scheme, rest = url
        return f"{scheme}://{host}:{port}{rest}"[:300] if hit_port(ip, port) else None
    return None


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
        if (new := _renamed(it["location"], host, lambda ip, port: (ip, port) in ports)) is not None:
            it["location"] = new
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
        return _renamed(location, host, lambda _ip, port: port in cdn)

    return moved


def unchecked_places(unchecked: tuple[str, ...], unchecked_by: tuple, ports: set[tuple[str, int]],
                     host: str) -> tuple[tuple[str, ...], tuple]:
    """Непроверенные места скана (findings.parse_unchecked) плюс те же места на имени сайта для адресов CDN: находки
    там уже лежат на имени (relocate), и упавший на адресе шаблон должен держать их и на имени. Начало места - «ip:порт»
    или URL без пути (https://ip:443)."""
    if not host or not ports:
        return unchecked, unchecked_by

    def renamed(p: str) -> str | None:
        return _renamed(p, host, lambda ip, port: (ip, port) in ports)

    every = tuple(dict.fromkeys([*unchecked, *(n for p in unchecked if (n := renamed(p)))]))
    by = tuple(dict.fromkeys([*unchecked_by, *((s, n, r) for s, p, r in unchecked_by if (n := renamed(p)))]))
    return every, by
