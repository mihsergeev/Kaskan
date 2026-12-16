#!/usr/bin/env python3
"""Замер главной страницы панели («Обзор»): время каждого запроса, все вместе параллельно, размер
главного чанка интерфейса. Только чтение (GET), без зависимостей кроме Python 3.10+.

Токен API с правом «Чтение» - в переменной KASKAN_TOKEN (в выводе и аргументах его нет). Создается
администратором в «Настройки -> Токены API», после замера его можно отозвать.

Внутри контейнера бэкенда (без сети и прокси, как раньше мерили вручную):
    docker exec -i -e KASKAN_TOKEN <контейнер-backend> python - --api http://127.0.0.1:8000 < ops/measure-overview.py

С хоста, через фронтенд (nginx: сжатие и кэш статики видны в выводе):
    KASKAN_TOKEN=... python3 ops/measure-overview.py --api http://127.0.0.1:8080 --web http://127.0.0.1:8080

Первый запрос к первой странице отчета считает ее заново, следующие в пределах 30 секунд без изменений
данных отдаются из кэша (app/datacache.py): в таблице это «первый» и «медиана». Чтобы снова увидеть
холодный расчет, подождите минуту или запустите с --pause 31.
"""

import argparse
import concurrent.futures
import gzip
import json
import os
import re
import statistics
import sys
import time
import urllib.error
import urllib.request

URLS = [
    "/api/reports/preview?scope=all&lang=ru",
    "/api/assets",
    "/api/findings?kind=packages&status=open&sort=priority&limit=6",
    "/api/vulns/stats",
    "/api/findings/summary",
    "/api/overview/trends?days=14",
    "/api/hardening/summary",
    "/api/system/status",
    "/api/jobs/state",
    "/api/alerts/unseen-count",
]


def get(url: str, token: str | None = None, gzip_ok: bool = False) -> tuple[int, bytes, dict, float]:
    headers = {"Accept-Encoding": "gzip"} if gzip_ok else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - адрес задает тот, кто запускает
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
            body = r.read()
            status, hdrs = r.status, dict(r.headers)
    except urllib.error.HTTPError as exc:
        body, status, hdrs = exc.read(), exc.code, dict(exc.headers)
    return status, body, hdrs, (time.perf_counter() - t) * 1000


def api_table(base: str, token: str, runs: int) -> None:
    print(f"{'запрос':64} {'первый':>8} {'медиана':>8} {'макс':>8}  код")
    for path in URLS:
        times, codes = [], set()
        for _ in range(runs):
            status, _, _, ms = get(base + path, token)
            times.append(ms)
            codes.add(status)
        rest = times[1:] or times
        print(f"{path:64} {times[0]:8.1f} {statistics.median(rest):8.1f} {max(rest):8.1f}  "
              f"{','.join(map(str, sorted(codes)))}")


def parallel(base: str, token: str, rounds: int) -> None:
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(URLS)) as pool:
        for _ in range(rounds):
            t = time.perf_counter()
            res = list(pool.map(lambda p: get(base + p, token), URLS))
            bad = [URLS[i] for i, r in enumerate(res) if r[0] != 200]
            print(f"все {len(URLS)} параллельно: {(time.perf_counter() - t) * 1000:.1f} мс"
                  + (f"  (не 200: {', '.join(bad)})" if bad else ""))


def web(base: str) -> None:
    status, html, hdrs, _ = get(base + "/", gzip_ok=True)
    if hdrs.get("Content-Encoding") == "gzip":
        html = gzip.decompress(html)
    print(f"index.html: {status}, Cache-Control: {hdrs.get('Cache-Control', '-')}")
    for src in re.findall(rb'<script[^>]+src="(/assets/[^"]+\.js)"', html):
        path = src.decode()
        status, body, hdrs, _ = get(base + path, gzip_ok=True)
        raw = gzip.decompress(body) if hdrs.get("Content-Encoding") == "gzip" else body
        print(f"{path}: {len(raw) / 1024:.0f} КБ, по сети {len(body) / 1024:.0f} КБ "
              f"({hdrs.get('Content-Encoding', 'без сжатия')}), Cache-Control: {hdrs.get('Cache-Control', '-')}")
    status, body, hdrs, _ = get(base + "/version.json")
    print(f"version.json: {status} {body.decode(errors='replace').strip()[:80]}, "
          f"Cache-Control: {hdrs.get('Cache-Control', '-')}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", default="http://127.0.0.1:8000", help="адрес API (бэкенд или фронтенд)")
    ap.add_argument("--web", help="адрес фронтенда: размер главного чанка, сжатие и кэш")
    ap.add_argument("--runs", type=int, default=5, help="запросов на каждый адрес")
    ap.add_argument("--rounds", type=int, default=3, help="параллельных прогонов")
    ap.add_argument("--pause", type=float, default=0, help="подождать перед замером, с (кэш сводок 30 с)")
    args = ap.parse_args()
    token = os.environ.get("KASKAN_TOKEN", "").strip()
    if not token:
        print("задайте KASKAN_TOKEN: токен API с правом «Чтение»", file=sys.stderr)
        return 2
    if args.pause:
        time.sleep(args.pause)
    base = args.api.rstrip("/")
    status, body, _, _ = get(base + "/api/health")
    print(f"health: {status} {json.loads(body or b'{}').get('version', '?') if status == 200 else ''}")
    api_table(base, token, max(args.runs, 1))
    parallel(base, token, max(args.rounds, 1))
    if args.web:
        web(args.web.rstrip("/"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
