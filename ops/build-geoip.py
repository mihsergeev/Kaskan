#!/usr/bin/env python3
"""Собирает офлайн-таблицу IP -> страна для backend/app/geoip.csv.gz.

Источник - DB-IP IP-to-Country Lite (CC BY 4.0, https://db-ip.com): геолокация
диапазона, а не страна его владельца, поэтому адрес арендованного сервера дает
страну площадки, а не страну хостинговой компании.

Каждое издание закреплено: месяц и SHA-256 исходного файла передаются явно, без
совпадения хэша таблица не собирается. Файл можно скачать заранее и передать через
--file, тогда скрипт в сеть не ходит.

Обновление (раз в несколько месяцев):
    1. скачать https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.csv.gz
    2. sha256sum dbip-country-lite-YYYY-MM.csv.gz
    3. python ops/build-geoip.py --edition YYYY-MM --sha256 <hex> --file dbip-country-lite-YYYY-MM.csv.gz
    4. backend: тесты geoip, запись в CHANGELOG

Результат: строки «<4|6> start CC», IPv4 числом, IPv6 в hex. Таблица сплошная
и отсортированная: дыры закрыты записями ZZ (страна неизвестна), поэтому конец
диапазона не хранится - он равен началу следующего минус один. Файл пишется
воспроизводимо (gzip без времени и имени), одинаковый вход дает одинаковый файл.
"""

import argparse
import gzip
import hashlib
import ipaddress
import re
import sys
import urllib.request
from pathlib import Path

URL = "https://download.db-ip.com/free/dbip-country-lite-{edition}.csv.gz"
OUT = Path(__file__).resolve().parent.parent / "backend" / "app" / "geoip.csv.gz"
MAX_SOURCE = 64 * 1024 * 1024


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "geoip-table-build"})
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise SystemExit("source is too large")
    return data


def parse(raw: bytes) -> tuple[list, list]:
    v4: list = []
    v6: list = []
    for line in gzip.decompress(raw).decode("utf-8").splitlines():
        parts = line.split(",")
        if len(parts) != 3:
            continue
        a, b, cc = (p.strip().strip('"') for p in parts)
        # ZZ не выбрасывается: он держит таблицу сплошной
        if not re.fullmatch(r"[A-Za-z]{2}", cc):
            continue
        lo, hi = ipaddress.ip_address(a), ipaddress.ip_address(b)
        if lo.version != hi.version or int(hi) < int(lo):
            raise SystemExit(f"bad range: {line}")
        (v4 if lo.version == 4 else v6).append((int(lo), int(hi), cc.upper()))
    return v4, v6


def merge(rows: list) -> list:
    """Склеивает соседние диапазоны одной страны."""
    rows.sort()
    out: list = []
    for start, end, cc in rows:
        if out and out[-1][2] == cc and start <= out[-1][1] + 1:
            if end > out[-1][1]:
                out[-1] = (out[-1][0], end, cc)
            continue
        out.append((start, end, cc))
    return out


def solidify(rows: list, space: int) -> list:
    """Закрывает дыры записями ZZ и оставляет только начала диапазонов."""
    out: list = []
    pos = 0
    for start, end, cc in rows:
        if start > pos:
            out.append((pos, "ZZ"))
        if start >= pos:
            out.append((start, cc))
        pos = max(pos, end + 1)
    if pos < space:
        out.append((pos, "ZZ"))
    dedup: list = []
    for start, cc in out:
        if dedup and dedup[-1][1] == cc:
            continue
        dedup.append((start, cc))
    return dedup


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--edition", required=True, help="издание DB-IP, YYYY-MM")
    ap.add_argument("--sha256", required=True, help="SHA-256 исходного .csv.gz")
    ap.add_argument("--file", type=Path, help="заранее скачанный исходный файл")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()
    if not re.fullmatch(r"\d{4}-\d{2}", args.edition):
        ap.error("--edition: YYYY-MM")
    want = args.sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", want):
        ap.error("--sha256: 64 hex digits")

    raw = args.file.read_bytes() if args.file else fetch(URL.format(edition=args.edition))
    got = hashlib.sha256(raw).hexdigest()
    if got != want:
        print(f"sha256 mismatch: expected {want}, got {got}", file=sys.stderr)
        return 1
    v4, v6 = parse(raw)
    if len(v4) < 100_000:
        print(f"too few IPv4 ranges ({len(v4)}), table left unchanged", file=sys.stderr)
        return 1
    v4, v6 = solidify(merge(v4), 2**32), solidify(merge(v6), 2**128)

    lines = [
        "# IP -> country, built by ops/build-geoip.py\n",
        f"# source: DB-IP IP-to-Country Lite {args.edition} (CC BY 4.0, https://db-ip.com), sha256 {got}\n",
    ]
    lines += [f"4 {start} {cc}\n" for start, cc in v4]
    lines += [f"6 {start:x} {cc}\n" for start, cc in v6]
    data = gzip.compress("".join(lines).encode("utf-8"), compresslevel=9, mtime=0)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.out.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(args.out)
    print(f"IPv4 {len(v4)} + IPv6 {len(v6)} -> {args.out} ({len(data) // 1024} KiB)")
    print(f"table sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
