"""Страна по IP-адресу - офлайн, по таблице app/geoip.csv.gz (собирает ops/build-geoip.py).

Внешних запросов нет: адреса объектов не уходят третьей стороне ради флага, и все
работает без интернета. Данные: DB-IP IP-to-Country Lite (CC BY 4.0, https://db-ip.com).

Формат: строки «<4|6> start CC», IPv4 числом, IPv6 в hex, отсортированы по началу.
Таблица сплошная: конец диапазона равен началу следующего минус один, поэтому поиск -
один bisect по началам. ZZ - страна неизвестна.

Память: начала диапазонов в array('Q') (8 байт на число), а не в списках int -
700 тысяч объектов Python заняли бы под сотню мегабайт. IPv6 разложен на две
64-битные половины: по старшей ищем, младшая уточняет границу.

Загрузка ленивая и одна на процесс (около секунды): вызывающий код в async должен
сначала сделать await asyncio.to_thread(geoip.load), чтобы не держать цикл событий.
"""

import bisect
import gzip
import ipaddress
import threading
from array import array
from pathlib import Path

DATA = Path(__file__).resolve().parent / "geoip.csv.gz"
_MASK64 = (1 << 64) - 1
_CACHE_MAX = 4096

_lock = threading.Lock()
_path = DATA
_loaded = False
_v4 = array("Q")
_v4_cc = bytearray()
_v6_hi = array("Q")
_v6_lo = array("Q")
_v6_cc = bytearray()
_cache: dict[str, str] = {}


def use_table(path: Path = DATA) -> None:
    """Сменить таблицу (для тестов): следующий запрос загрузит ее заново."""
    global _path, _loaded
    with _lock:
        _path, _loaded = path, False
        for arr in (_v4, _v6_hi, _v6_lo):
            del arr[:]
        _v4_cc.clear()
        _v6_cc.clear()
        _cache.clear()


def loaded() -> bool:
    return _loaded


def load() -> None:
    global _loaded
    with _lock:
        if _loaded:
            return
        try:
            with gzip.open(_path, "rt", encoding="utf-8") as f:
                for line in f:
                    if not line.strip() or line[0] == "#":
                        continue
                    kind, start, cc = line.split()
                    if len(cc) != 2:
                        raise ValueError(cc)
                    if kind == "4":
                        _v4.append(int(start))
                        _v4_cc.extend(cc.encode("ascii"))
                    else:
                        n = int(start, 16)
                        _v6_hi.append(n >> 64)
                        _v6_lo.append(n & _MASK64)
                        _v6_cc.extend(cc.encode("ascii"))
        except (OSError, ValueError, UnicodeError, EOFError):
            # битая таблица не должна давать флаги по половине данных
            for arr in (_v4, _v6_hi, _v6_lo):
                del arr[:]
            _v4_cc.clear()
            _v6_cc.clear()
        # отметка ставится и при ошибке (без файла флаги просто не показываются) и только
        # в конце: пока таблица грузится, loaded() ложно и другие запросы ждут в потоке
        _loaded = True


def _skip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Адреса без страны: частные, CGNAT, служебные, документационные. У объекта за NAT
    иначе вышел бы флаг случайной страны."""
    return not addr.is_global or addr.is_multicast


def _code(codes: bytearray, i: int) -> str:
    cc = codes[i * 2: i * 2 + 2].decode("ascii")
    return "" if cc == "ZZ" else cc


def _lookup(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if addr.version == 4:
        i = bisect.bisect_right(_v4, int(addr)) - 1
        return _code(_v4_cc, i) if i >= 0 else ""
    n = int(addr)
    hi, lo = n >> 64, n & _MASK64
    # по старшей половине, затем назад, пока младшая больше нужной:
    # в одной старшей половине бывает несколько записей
    i = bisect.bisect_right(_v6_hi, hi) - 1
    while i >= 0 and _v6_hi[i] == hi and _v6_lo[i] > lo:
        i -= 1
    return _code(_v6_cc, i) if i >= 0 else ""


def country_of(ip: str) -> str:
    """ISO-код страны в верхнем регистре или '' (адрес не публичный, битый,
    неизвестен таблице или таблицы нет)."""
    ip = (ip or "").strip().strip("[]")
    if not ip:
        return ""
    hit = _cache.get(ip)
    if hit is not None:
        return hit
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    out = ""
    if not _skip(addr):
        load()
        out = _lookup(addr)
    if len(_cache) >= _CACHE_MAX:
        _cache.clear()
    _cache[ip] = out
    return out


def first_country(*ips: str) -> str:
    """Страна первого адреса, для которого она известна."""
    for ip in ips:
        cc = country_of(ip)
        if cc:
            return cc
    return ""
