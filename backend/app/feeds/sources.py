"""Источники базы уязвимостей.

Каждый источник - функция run(ctx) -> (сколько записей обработано, новый курсор).
Курсор хранится в feed_state и позволяет тянуть только изменения: CVE List по
часовым дельтам, NVD по lastModified, OSV по modified_id.csv.
"""

import asyncio
import contextlib
import csv
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import tarfile
import zipfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app import go_tags
from app.feeds import osv_scope, parse, store
from app.match import msrc as msrc_match
from app.match import names
from app.models import AppSetting, EolProduct, GoRevision, MsrcFix, OsvAdvisory, UbuntuVex, Vuln

log = logging.getLogger("kaskan.feeds")

UA = {"User-Agent": "Kaskan vulnerability feeds"}
MAX_DOWNLOAD = 3 * 1024 * 1024 * 1024
MAX_MEMBER = 20 * 1024 * 1024


@dataclass
class Ctx:
    factory: async_sessionmaker[AsyncSession]
    http: httpx.AsyncClient
    workdir: Path
    cursor: str
    settings: object
    progress: Callable[[str], Awaitable[None]] = field(default=lambda m: asyncio.sleep(0))


class FeedError(Exception):
    pass


PARALLEL_MIN = 32 * 1024 * 1024  # файлы крупнее качаем кусками
PARALLEL_PARTS = 8


async def _probe_ranges(ctx: Ctx, url: str) -> int | None:
    """Размер файла, если сервер отдает куски (Range); иначе None."""
    try:
        async with ctx.http.stream("GET", url, headers={**UA, "Range": "bytes=0-0"}, follow_redirects=True,
                                   timeout=60) as r:
            if r.status_code != 206:
                return None
            total = r.headers.get("content-range", "").rpartition("/")[2]
            return int(total) if total.isdigit() else None
    except httpx.HTTPError:
        return None


async def _download_parts(ctx: Ctx, url: str, path: Path, total: int) -> None:
    """Параллельная загрузка кусками. CDN GitHub ограничивает скорость на одно
    соединение, и восемь кусков идут примерно вчетверо быстрее одного."""
    step = -(-total // PARALLEL_PARTS)
    with path.open("wb") as fh:
        fh.truncate(total)
    done = [0]

    async def part(start: int, end: int) -> None:
        for attempt in range(5):
            pos = start
            try:
                async with ctx.http.stream("GET", url, headers={**UA, "Range": f"bytes={start}-{end}"},
                                           follow_redirects=True, timeout=600) as r:
                    if r.status_code != 206:
                        raise FeedError(f"GET {url} range: HTTP {r.status_code}")
                    with path.open("r+b") as fh:
                        fh.seek(start)
                        async for chunk in r.aiter_bytes(1 << 20):
                            if pos + len(chunk) > end + 1:
                                raise FeedError(f"{url}: range returned more data than asked")
                            fh.write(chunk)
                            pos += len(chunk)
                            done[0] += len(chunk)
                if pos == end + 1:
                    return
                raise FeedError(f"{url}: short range {start}-{end}")
            except (httpx.HTTPError, FeedError):
                done[0] -= pos - start
                if attempt == 4:
                    raise
                await asyncio.sleep(5 * (attempt + 1))

    tasks = [asyncio.create_task(part(i, min(i + step, total) - 1)) for i in range(0, total, step)]

    async def report() -> None:
        while True:
            await asyncio.sleep(60)
            await ctx.progress(f"download {path.name}: {done[0] >> 20}/{total >> 20} MiB")

    reporter = asyncio.create_task(report())
    try:
        await asyncio.gather(*tasks)
    finally:
        reporter.cancel()
        for t in tasks:
            t.cancel()


async def download(ctx: Ctx, url: str, name: str, read_timeout: float = 600) -> Path:
    """Файл в рабочий каталог с потолком размера; большие - параллельными кусками.
    read_timeout - сколько ждать очередных данных, а не всю загрузку."""
    path = ctx.workdir / name
    total = await _probe_ranges(ctx, url)
    if total is not None and total > MAX_DOWNLOAD:
        raise FeedError(f"{url}: larger than {MAX_DOWNLOAD} bytes")
    if total is not None and total >= PARALLEL_MIN:
        await _download_parts(ctx, url, path, total)
        return path
    size = 0
    r = None
    try:
        async with ctx.http.stream("GET", url, headers=UA, follow_redirects=True, timeout=read_timeout) as r:
            if r.status_code != 200:
                raise FeedError(f"GET {url}: HTTP {r.status_code}")
            with path.open("wb") as fh:
                async for chunk in r.aiter_bytes(1 << 20):
                    size += len(chunk)
                    if size > MAX_DOWNLOAD:
                        raise FeedError(f"{url}: larger than {MAX_DOWNLOAD} bytes")
                    fh.write(chunk)
    except httpx.TimeoutException as exc:
        # у таймаутов httpx пустой текст: в feed_state была только «ReadTimeout» без адреса
        got = r.num_bytes_downloaded if r is not None else 0
        raise FeedError(f"GET {url}: {type(exc).__name__} after {got} bytes") from exc
    return path


async def get_json(ctx: Ctx, url: str, **kw):
    r = await ctx.http.get(url, headers={**UA, **kw.pop("headers", {})}, follow_redirects=True, timeout=120, **kw)
    if r.status_code != 200:
        raise FeedError(f"GET {url}: HTTP {r.status_code}")
    return r.json()


def _json_members(zf: zipfile.ZipFile):
    for info in zf.infolist():
        if info.is_dir() or not info.filename.endswith(".json") or info.file_size > MAX_MEMBER:
            continue
        try:
            yield json.loads(zf.read(info))
        except (ValueError, RecursionError):
            continue


async def _ingest_cve_zip(ctx: Ctx, path: Path) -> int:
    """Архив CVE List: либо сразу JSON-файлы, либо вложенный cves.zip."""
    total = 0
    with zipfile.ZipFile(path) as outer:
        inner_names = [n for n in outer.namelist() if n.endswith(".zip")]
        if inner_names:
            inner_path = ctx.workdir / "cves-inner.zip"
            with outer.open(inner_names[0]) as src, inner_path.open("wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            zf = zipfile.ZipFile(inner_path)
        else:
            zf = outer
        batch: list[dict] = []
        with zf:
            for doc in _json_members(zf):
                row = parse.parse_cve_record(doc)
                if row:
                    batch.append(row)
                if len(batch) >= 2000:
                    total += await _flush_cna(ctx, batch)
                    batch = []
                    if total % 20000 == 0:
                        await ctx.progress(f"cvelist: {total}")
            if batch:
                total += await _flush_cna(ctx, batch)
    return total


async def _flush_cna(ctx: Ctx, rows: list[dict]) -> int:
    async with ctx.factory() as db:
        n = await store.upsert_cna(db, rows)
        await db.commit()
    return n


# ---------------------------------------------------------------- CVE List
CVELIST_RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
# архивы - только из релизов этого репозитория, с SHA-256 из ответа API (поле digest ассета)
CVELIST_ASSETS = "https://github.com/CVEProject/cvelistV5/releases/download/"
# Формат записей vulns из CVE List (feeds.parse._affected). Поменялся - базовый архив загружается заново один раз,
# иначе старые записи остаются в прежнем виде: дельты приносят только измененные CVE.
# 2: platforms в affected (программы Windows против CVE других ОС, app/match/winapps.py)
# 3: до 64 строк versions с флагом truncated, defaultStatus (default), changes как «X (fixed)», до 40 продуктов
CVELIST_FORMAT = "3"
CVELIST_FORMAT_KEY = store.CVELIST_FORMAT_KEY


async def _cve_asset(ctx: Ctx, asset: dict, name: str) -> Path:
    """Ассет релиза CVE List с проверкой адреса и SHA-256 (digest из API GitHub). Без digest ассет не берется:
    раньше он был необязательным, и архив без хэша записывался как есть."""
    url = str(asset.get("browser_download_url") or "")
    if not url.startswith(CVELIST_ASSETS):
        raise FeedError(f"cvelist: unexpected asset url {url[:200]}")
    digest = str(asset.get("digest") or "")
    algo, _, want = digest.partition(":")
    if algo != "sha256" or not re.fullmatch(r"[0-9a-f]{64}", want):
        raise FeedError(f"cvelist: {str(asset.get('name'))[:120]}: no sha256 digest ({digest[:80] or 'none'})")
    path = await download(ctx, url, name)
    got = await asyncio.to_thread(_sha256, path)
    if got != want:
        path.unlink(missing_ok=True)
        raise FeedError(f"cvelist: {asset.get('name')}: sha256 mismatch")
    return path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


async def cvelist(ctx: Ctx) -> tuple[int, str]:
    releases = await get_json(ctx, CVELIST_RELEASES, params={"per_page": 50})
    releases = sorted((r for r in releases if r.get("published_at")), key=lambda r: r["published_at"])
    if not releases:
        raise FeedError("no cvelistV5 releases")
    cursor = parse.parse_dt(ctx.cursor) if ctx.cursor else None
    async with ctx.factory() as db:
        fmt = await db.scalar(select(AppSetting.value).where(AppSetting.key == CVELIST_FORMAT_KEY))
    total = 0
    baseline = cursor is None or cursor < parse.parse_dt(releases[0]["published_at"]) or fmt != CVELIST_FORMAT
    if baseline:
        # Первый запуск, пропущено больше, чем видно в списке релизов, или записи старого формата:
        # базовый архив за сегодня и все дельты после него.
        latest = releases[-1]
        base = next((a for a in latest["assets"] if "all_CVEs" in a["name"]), None)
        if base is None:
            raise FeedError("baseline asset not found")
        await ctx.progress("cvelist: baseline download")
        path = await _cve_asset(ctx, base, "cvelist-baseline.zip")
        total += await _ingest_cve_zip(ctx, path)
        day = latest["published_at"][:10]
        todo = [r for r in releases if r["published_at"][:10] == day]
    else:
        todo = [r for r in releases if parse.parse_dt(r["published_at"]) > cursor]
    # курсор - по последнему релизу, чья дельта записана: релиз без дельты (ассет еще загружается) курсор не
    # проходит, иначе его изменения терялись до следующего базового архива. Релиз так и остался без дельты - курсор
    # стоит, пока релиз не уйдет из списка, и тогда грузится базовый архив. После базового архива курсор -
    # релиз перед первым из todo: его изменения уже в архиве, а старый курсор вернул бы дельты прошлых дней
    # поверх более новых записей архива
    if baseline:
        first = releases.index(todo[0]) if todo else len(releases)
        done = releases[first - 1]["published_at"] if first else ""
    else:
        done = ctx.cursor
    for rel in todo:
        delta = next((a for a in rel["assets"] if "delta" in a["name"] and a["name"].endswith(".zip")), None)
        if delta is None:
            log.warning("cvelist: release %s has no delta asset yet, the cursor stops before it",
                        str(rel.get("name") or rel.get("published_at"))[:80])
            break
        path = await _cve_asset(ctx, delta, "cvelist-delta.zip")
        total += await _ingest_cve_zip(ctx, path)
        done = rel["published_at"]
    if fmt != CVELIST_FORMAT:
        await _set_setting(ctx, CVELIST_FORMAT_KEY, CVELIST_FORMAT)
    return total, done


# ---------------------------------------------------------------- NVD
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_ATTEMPTS = 6


async def nvd(ctx: Ctx) -> tuple[int, str]:
    key = getattr(ctx.settings, "nvd_api_key", "")
    delay = 0.8 if key else 6.5  # 50 / 5 запросов за 30 с
    headers = {"apiKey": key} if key else {}
    started = datetime.now(UTC)
    params: dict = {"resultsPerPage": 2000}
    cursor = parse.parse_dt(ctx.cursor) if ctx.cursor else None
    if cursor and started - cursor < timedelta(days=110):
        fmt = "%Y-%m-%dT%H:%M:%S.000Z"
        params["lastModStartDate"] = (cursor - timedelta(minutes=10)).strftime(fmt)
        params["lastModEndDate"] = started.strftime(fmt)
    total, index, pages = 0, 0, 0
    while True:
        # Полная загрузка - 200+ страниц по 2000 CVE. Обрыв соединения или таймаут одной страницы
        # (ReadTimeout, «Server disconnected» на медленном канале) раньше ронял весь проход, и он
        # начинался заново с нуля. Теперь страница повторяется так же, как при ответе с ошибкой.
        problem = ""
        data = None
        for attempt in range(NVD_PAGE_ATTEMPTS):
            try:
                r = await ctx.http.get(NVD_URL, params={**params, "startIndex": index},
                                       headers={**UA, **headers}, timeout=120)
                if r.status_code == 200:
                    data = r.json()
                    break
                problem = f"HTTP {r.status_code}"
            except (httpx.TransportError, ValueError) as exc:
                problem = f"{type(exc).__name__}: {str(exc)[:120]}"
            log.info("nvd: page startIndex=%s attempt %s failed: %s", index, attempt + 1, problem)
            await asyncio.sleep(delay * (attempt + 2))
        if data is None:
            raise FeedError(f"NVD {problem} at startIndex={index} after {NVD_PAGE_ATTEMPTS} attempts")
        rows = [row for item in data.get("vulnerabilities") or [] if (row := parse.parse_nvd_item(item))]
        if rows:
            async with ctx.factory() as db:
                total += await store.upsert_nvd(db, rows)
                await db.commit()
        index += int(data.get("resultsPerPage") or 0)
        pages += 1
        if pages % 10 == 0:
            await ctx.progress(f"nvd: {index}/{data.get('totalResults')}")
        if index >= int(data.get("totalResults") or 0) or not data.get("resultsPerPage"):
            break
        await asyncio.sleep(delay)
    return total, started.isoformat()


# ---------------------------------------------------------------- KEV и EPSS
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# официальный репозиторий CISA с тем же каталогом: cisa.gov отвечает 403 части адресов датацентров
KEV_MIRROR_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
# Файл EPSS ~3 МБ обычно приходит за секунды. С части адресов (10.12.2026 - сервер в России)
# CloudFront отдает первые ~16 КБ и замолкает: ждать данных 600 с, как у больших архивов, значит
# держать прогон 10 минут каждый час и не обновиться никогда.
EPSS_READ_TIMEOUT = 60
# Те же оценки в официальном API FIRST (за другим CDN): запасной путь, если файл не скачался
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_API_PAGE = 10000  # больше API за раз не отдает
EPSS_API_MAX = 2_000_000  # потолок total от API: ~425 тыс. CVE в 2026
EPSS_API_ATTEMPTS = 3
EPSS_API_RETRY_DELAY = 5


async def kev(ctx: Ctx) -> tuple[int, str]:
    try:
        doc = await get_json(ctx, KEV_URL)
    except (FeedError, httpx.HTTPError, ValueError) as exc:
        log.warning("kev: %s, trying the CISA repository on GitHub", exc)
        try:
            doc = await get_json(ctx, KEV_MIRROR_URL)
        except (FeedError, httpx.HTTPError, ValueError) as mirror_exc:
            raise FeedError(f"{exc}; mirror: {mirror_exc}") from mirror_exc
    rows = parse.parse_kev(doc)
    if len(rows) < 100:
        # пустой или обрезанный ответ не должен снять отметку KEV со всей базы
        raise FeedError(f"KEV catalog looks truncated: {len(rows)} entries")
    async with ctx.factory() as db:
        n = await store.set_kev(db, rows)
        await db.commit()
    return n, str(doc.get("catalogVersion", ""))


async def require_base(ctx: Ctx) -> None:
    """EPSS и эксплойты дополняют уже известные CVE. Пока база CVE не загружена,
    источник ждет (ошибка с повтором), а не тратит прогон впустую."""
    minimum = int(getattr(ctx.settings, "feeds_min_base", 100_000))
    async with ctx.factory() as db:
        count = await db.scalar(select(func.count()).select_from(Vuln))
    if (count or 0) < minimum:
        raise FeedError(f"waiting for the CVE base: {count} of at least {minimum} records")


async def _epss_file(ctx: Ctx) -> tuple[list[tuple[str, float, float]], str]:
    path = await download(ctx, EPSS_URL, "epss.csv.gz", read_timeout=EPSS_READ_TIMEOUT)
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        first = fh.readline()
        items = list(parse.parse_epss([first, *fh]))
    if len(items) < 1000:
        raise FeedError(f"EPSS file looks truncated: {len(items)} rows")
    return items, first.strip()[:200]


async def _epss_page(ctx: Ctx, offset: int) -> dict:
    problem = ""
    for attempt in range(EPSS_API_ATTEMPTS):
        try:
            doc = await get_json(ctx, EPSS_API_URL, params={"limit": EPSS_API_PAGE, "offset": offset})
            if isinstance(doc, dict):
                return doc
            problem = "not a JSON object"
        except (FeedError, httpx.TransportError, ValueError) as exc:
            problem = str(exc) or type(exc).__name__
        log.info("epss api: offset=%s attempt %s failed: %s", offset, attempt + 1, problem)
        if attempt + 1 < EPSS_API_ATTEMPTS:
            await asyncio.sleep(EPSS_API_RETRY_DELAY * (attempt + 1))
    raise FeedError(f"{problem} at offset={offset} after {EPSS_API_ATTEMPTS} attempts")


async def _epss_api(ctx: Ctx) -> tuple[list[tuple[str, float, float]], str]:
    """Все оценки из API FIRST постранично. Курсор - день оценок «YYYY-MM-DD»: версию модели
    API не сообщает. Если оценки пересчитали посреди листания (сменился день или total), проход
    не годится - ошибка и повтор позже, а не смесь двух дней."""
    scores: dict[str, tuple[float, float]] = {}
    day = ""
    total: int | None = None
    offset = 0
    while total is None or offset < total:
        doc = await _epss_page(ctx, offset)
        page_total, rows = doc.get("total"), doc.get("data")
        if not isinstance(page_total, int) or not 0 < page_total <= EPSS_API_MAX:
            raise FeedError(f"EPSS API: unexpected total {page_total!r}")
        if total is not None and page_total != total:
            raise FeedError(f"EPSS API: total changed from {total} to {page_total} while paging")
        total = page_total
        if not isinstance(rows, list) or not rows:
            raise FeedError(f"EPSS API: empty page at offset={offset} of {total}")
        for cve, e, p, d in parse.parse_epss_api(rows):
            if day and d != day:
                raise FeedError(f"EPSS API: scores of {day} and {d} in one pass")
            day = d
            scores[cve] = (e, p)
        offset += len(rows)
        if offset // EPSS_API_PAGE % 10 == 0:
            await ctx.progress(f"epss api: {offset}/{total}")
    if len(scores) < max(1000, total - total // 100):
        raise FeedError(f"EPSS API: {len(scores)} scores of {total}")
    return [(cve, e, p) for cve, (e, p) in scores.items()], day


async def epss(ctx: Ctx) -> tuple[int, str]:
    await require_base(ctx)
    try:
        items, version = await _epss_file(ctx)
    except (FeedError, httpx.HTTPError, OSError, EOFError, ValueError) as exc:
        problem = str(exc) or type(exc).__name__
        log.warning("epss: %s, trying the FIRST API", problem)
        try:
            items, version = await _epss_api(ctx)
        except FeedError as api_exc:
            raise FeedError(f"{problem}; API: {api_exc}") from api_exc
    async with ctx.factory() as db:
        n = await store.set_epss(db, items)
        await db.commit()
    return n, version


# ---------------------------------------------------------------- эксплойты
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
METASPLOIT_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"


async def exploits(ctx: Ctx) -> tuple[int, str]:
    await require_base(ctx)
    edb_path = await download(ctx, EXPLOITDB_URL, "exploitdb.csv")
    msf_path = await download(ctx, METASPLOIT_URL, "metasploit.json")
    edb = parse.parse_exploitdb(edb_path.read_text(encoding="utf-8", errors="replace"))
    msf = parse.parse_metasploit(json.loads(msf_path.read_text(encoding="utf-8", errors="replace")))
    if len(edb) < 1000 or len(msf) < 500:
        raise FeedError(f"exploit data looks truncated: edb={len(edb)} msf={len(msf)}")
    mapping = parse.merge_exploits(edb, msf)
    async with ctx.factory() as db:
        n = await store.set_exploits(db, mapping)
        await db.commit()
    return n, datetime.now(UTC).isoformat()


# ---------------------------------------------------------------- OSV
OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
# Курсор экосистемы - время изменения из самой выгрузки (modified_id.csv), а не время старта прохода: выгрузка
# отстает от времени изменения, и бюллетень, который попал в нее после старта, но с более ранним временем, терялся
# до следующей полной загрузки. После полной загрузки (all.zip собран раньше старта) - старт минус OSV_SLACK.
OSV_SLACK = timedelta(hours=1)


def _osv_row(doc: dict, eco: str, scope: osv_scope.Scope, only: set[str] | None) -> tuple[dict | None, str | None]:
    """(строка для записи, id бюллетеня для удаления) по фильтру выпусков ОС."""
    if only is not None:
        row = parse.parse_osv(doc, eco, keep=only.__contains__)
        return (row if row and any(e in only for e in row["doc_ecosystems"]) else None), None
    row = parse.parse_osv(doc, eco, keep=scope.keep)
    if row and not scope.keep_advisory(row["doc_ecosystems"]):
        return None, row["id"]
    return row, None


async def _osv_all(ctx: Ctx, eco: str, scope: osv_scope.Scope, only: set[str] | None = None) -> int:
    path = await download(ctx, f"{OSV_BASE}/{eco}/all.zip", f"osv-{eco}.zip")
    total, batch, drop = 0, [], []
    with zipfile.ZipFile(path) as zf:
        for doc in _json_members(zf):
            row, gone = _osv_row(doc, eco, scope, only)
            if row:
                batch.append(row)
            if gone:
                drop.append(gone)
            if len(batch) + len(drop) >= 2000:
                total += await _flush_osv(ctx, batch, drop, only, bump=False)
                batch, drop = [], []
        if batch or drop:
            total += await _flush_osv(ctx, batch, drop, only, bump=False)
    path.unlink(missing_ok=True)
    if total:
        # одна метка на весь архив (store.upsert_osv bump)
        async with ctx.factory() as db:
            await store.bump_generation(db, store.OSV_GENERATION)
            await db.commit()
    return total


async def _flush_osv(ctx: Ctx, rows: list[dict], drop: list[str] = (), only: set[str] | None = None,
                     bump: bool = True) -> int:
    async with ctx.factory() as db:
        n = await store.upsert_osv(db, rows, drop=drop, only=only, bump=bump)
        await db.commit()
    return n


async def _osv_loaded(ctx: Ctx, scope: osv_scope.Scope, ecos: list[str]) -> None:
    """Выпуски загружены целиком: matcher снимает статус «загружается» и пересопоставляет серверы."""
    if not ecos:
        return
    stamp = datetime.now(UTC).isoformat()
    for e in ecos:
        scope.loaded[e] = stamp
    async with ctx.factory() as db:
        await scope.save(db)
        await store.bump_generation(db, store.OSV_GENERATION)
        await db.commit()


async def _osv_cleanup(ctx: Ctx, scope: osv_scope.Scope) -> None:
    """Удалить выпуски ОС, не нужные дольше osv_scope.GRACE. Пачками в коротких транзакциях:
    matcher и API читают таблицы без ожидания. Место на диске вернет только VACUUM FULL."""
    expired = scope.expired()
    if not expired:
        return
    for e in expired:
        scope.loaded.pop(e, None)
    async with ctx.factory() as db:  # сначала снимаем «загружено», потом удаляем
        await scope.save(db)
        await db.commit()
    for e in expired:
        removed = 0
        while True:
            async with ctx.factory() as db:
                n = await store.delete_osv_ecosystem(db, e)
                await db.commit()
            removed += n
            if n == 0:
                break
        await ctx.progress(f"osv {e}: not needed for {osv_scope.GRACE.days}+ days, removed {removed} rows")
    # бюллетени дистрибутивов, не касающиеся ни одного хранимого выпуска и без диапазонов
    last, dropped = "", 0
    while True:
        async with ctx.factory() as db:
            rows = (await db.execute(
                select(OsvAdvisory.id, OsvAdvisory.affected)
                .where(OsvAdvisory.ecosystem.in_(names.OS_BASES), OsvAdvisory.id > last)
                .order_by(OsvAdvisory.id).limit(2000)
            )).all()
            if not rows:
                break
            last = rows[-1][0]
            ids = [i for i, aff in rows
                   if not scope.keep_advisory([str((a or {}).get("ecosystem") or "") for a in aff or []])]
            dropped += await store.drop_bare_osv_advisories(db, ids)
            await db.commit()
    for e in expired:
        scope.needed.pop(e, None)
    scope.refresh_write()
    async with ctx.factory() as db:
        await scope.save(db)
        await db.commit()
    await ctx.progress(f"osv: removed {dropped} advisories of unused OS releases")


async def osv(ctx: Ctx) -> tuple[int, str]:
    ecosystems = [e.strip() for e in str(getattr(ctx.settings, "feeds_osv_ecosystems", "")).split(",") if e.strip()]
    cursors: dict = json.loads(ctx.cursor) if ctx.cursor else {}
    async with ctx.factory() as db:
        scope = await osv_scope.refresh(db, ecosystems, cursors)
        await db.commit()
    total = 0
    for eco in ecosystems:
        started = datetime.now(UTC)
        since = parse.parse_dt(cursors.get(eco)) if cursors.get(eco) else None
        full = since is None
        newest = since  # самое позднее время изменения в выгрузке
        if not full:
            r = await ctx.http.get(f"{OSV_BASE}/{eco}/modified_id.csv", headers=UA, timeout=300)
            if r.status_code != 200:
                raise FeedError(f"OSV {eco} modified_id.csv: HTTP {r.status_code}")
            changed = []
            # файл отсортирован от новых к старым
            for row in csv.reader(io.StringIO(r.text)):
                if len(row) < 2:
                    continue
                ts = parse.parse_dt(row[0])
                if ts is None or ts <= since:
                    break
                changed.append(row[1])
                newest = max(newest, ts)
            if len(changed) > 3000:
                full = True
            else:
                rows, drop = [], []
                for adv in changed:
                    rr = await ctx.http.get(f"{OSV_BASE}/{eco}/{adv}.json", headers=UA, timeout=60)
                    if rr.status_code not in (200, 404):
                        # курсор ниже не сдвинется: иначе сбой (429, 5xx) терял бы изменение до полной загрузки
                        raise FeedError(f"OSV {eco}/{adv}.json: HTTP {rr.status_code}")
                    if rr.status_code == 404:
                        # бюллетень убран из выгрузки (в all.zip его тоже нет): удаляем и у нас, иначе его
                        # диапазоны жили бы до следующей полной загрузки, а она при малом потоке изменений не наступает
                        drop.append(adv)
                        continue
                    row, gone = _osv_row(rr.json(), eco, scope, None)
                    if row:
                        rows.append(row)
                    if gone:
                        drop.append(gone)
                if rows or drop:
                    total += await _flush_osv(ctx, rows, drop)
        if full:
            await ctx.progress(f"osv {eco}: all.zip")
            total += await _osv_all(ctx, eco, scope)
            await _osv_loaded(ctx, scope, scope.written(eco))
        elif missing := scope.missing(eco):
            # новый выпуск ОС на сервере: догружаем его целиком из архива дистрибутива
            await ctx.progress(f"osv {eco}: all.zip for {', '.join(missing)}")
            total += await _osv_all(ctx, eco, scope, only=set(missing))
            await _osv_loaded(ctx, scope, missing)
        cursors[eco] = (started - OSV_SLACK if full else newest).isoformat()
    await _osv_cleanup(ctx, scope)
    return total, json.dumps(cursors)


# ---------------------------------------------------------------- Canonical OpenVEX
# Решения Canonical по исходным пакетам Ubuntu, включая «не затронуто» (с обоснованием) и «еще
# оценивается»: в OSV Ubuntu их нет, там только «исправлено в ревизии» и «затронуто». Формат -
# OpenVEX 0.2.0, документ на CVE (feeds/parse.py parse_ubuntu_vex), архив целиком ~80 МБ xz.
# Храним только выпуски серверов (osv_scope.needed_now) и без ядер (их решения не принимаются,
# app/match/ubuntu.py). Архив не изменился (ETag) и выпуски те же - прохода нет.
UBUNTU_VEX_URL = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"
# Документов в архиве десятки тысяч: меньше - архив обрезан или подменен, данные не трогаем
UBUNTU_VEX_MIN_DOCS = 10_000
# Выпуск потерял больше половины заявлений - так же: недогруженный архив не должен
# молча убрать основания «исправлено» и «не затронуто»
UBUNTU_VEX_MIN_SHARE = 0.5


def _ubuntu_vex_read(path: Path, releases: dict[str, str]) -> tuple[int, dict[str, list[dict]]]:
    """Архив потоком: (сколько документов, строки по выпускам). Без базы, в отдельном потоке."""
    from app.match.ubuntu import is_kernel_source

    needles = [f"distro={c}&".encode() for c in releases] + [f"distro={c}\"".encode() for c in releases]
    docs = 0
    out: dict[str, list[dict]] = {r: [] for r in releases.values()}
    with tarfile.open(path, "r|xz") as tf:
        for member in tf:
            if not member.isfile() or not member.name.endswith(".json") or member.size > MAX_MEMBER:
                continue
            fh = tf.extractfile(member)
            if fh is None:
                continue
            data = fh.read(MAX_MEMBER + 1)
            docs += 1
            if not any(n in data for n in needles):
                continue
            try:
                doc = json.loads(data)
            except ValueError:
                continue
            for row in parse.parse_ubuntu_vex(doc, releases, skip=is_kernel_source):
                out[row["release"]].append(row)
    return docs, out


async def ubuntu_vex(ctx: Ctx) -> tuple[int, str]:
    from app.match.ubuntu import CODENAMES

    cursor: dict = json.loads(ctx.cursor) if ctx.cursor.startswith("{") else {}
    async with ctx.factory() as db:
        needed = await osv_scope.needed_now(db)
    versions = sorted({e.split(":")[1] for e in needed if e.startswith("Ubuntu:")})
    releases = {CODENAMES[v]: v for v in versions if v in CODENAMES}
    if not releases:
        async with ctx.factory() as db:
            n = await store.drop_ubuntu_vex_releases(db, [])
            if n:
                await store.bump_generation(db, store.UBUNTU_GENERATION)
            await db.commit()
        return 0, json.dumps({"releases": []})
    head = await ctx.http.head(UBUNTU_VEX_URL, headers=UA, follow_redirects=True, timeout=60)
    if head.status_code != 200:
        raise FeedError(f"HEAD {UBUNTU_VEX_URL}: HTTP {head.status_code}")
    stamp = (head.headers.get("etag") or head.headers.get("last-modified") or "")[:200]
    wanted = sorted(releases.values())
    if stamp and cursor.get("stamp") == stamp and cursor.get("releases") == wanted:
        return 0, ctx.cursor
    await ctx.progress(f"ubuntu_vex: vex-all.tar.xz for {', '.join(wanted)}")
    path = await download(ctx, UBUNTU_VEX_URL, "vex-all.tar.xz")
    docs, rows = await asyncio.to_thread(_ubuntu_vex_read, path, releases)
    path.unlink(missing_ok=True)
    if docs < UBUNTU_VEX_MIN_DOCS:
        raise FeedError(f"Canonical VEX archive looks truncated: {docs} documents")
    async with ctx.factory() as db:
        before = await store.ubuntu_vex_counts(db)
    for release, items in rows.items():
        if before.get(release, 0) and len(items) < before[release] * UBUNTU_VEX_MIN_SHARE:
            raise FeedError(f"Canonical VEX for {release}: {len(items)} statements, was {before[release]}")
    changed = 0
    for release, items in rows.items():
        async with ctx.factory() as db:
            changed += await store.upsert_ubuntu_vex(db, items)
            changed += await store.prune_ubuntu_vex(db, release, {(r["package"], r["cve"], r["status"])
                                                                  for r in items})
            await db.commit()
    async with ctx.factory() as db:
        changed += await store.drop_ubuntu_vex_releases(db, wanted)
        if changed:
            # matcher пересчитает решения Ubuntu (app/match/service.py)
            await store.bump_generation(db, store.UBUNTU_GENERATION)
        await db.commit()
    await ctx.progress(f"ubuntu_vex: {docs} documents, {sum(len(v) for v in rows.values())} statements, "
                       f"{changed} changed")
    return changed, json.dumps({"stamp": stamp, "releases": wanted})


# ---------------------------------------------------------------- MSRC: исправления Windows
# CVRF API Microsoft, без ключа: список месячных документов (/updates) и документ месяца (/cvrf/<ID>) в JSON.
# Документ месяца - ~20-25 МБ JSON без сжатия (сервер не отдает gzip), в памяти при разборе ~150 МБ.
#
# Окно - MSRC_MONTHS последних месячных документов (24 месяца). Накопительные обновления Windows содержат
# все прошлые исправления, поэтому для сервера, который обновлялся хоть раз за два года, документов старше
# окна не нужно: все их CVE закрыты тем же обновлением, что и CVE из окна. Сервер, не обновлявшийся дольше,
# все равно получит сотни находок из окна, а проверка win.last_update (app/hardening/host.py) скажет, что
# обновлений не было больше двух месяцев. 36 месяцев - это +50% трафика (документы перевыпускаются почти
# ежедневно) без новых действий для владельца сервера.
#
# Microsoft перевыпускает документы почти каждый день (меняется CurrentReleaseDate, в основном из-за
# записей Azure Linux, не Windows). Последние MSRC_RECENT документа перекачиваются при каждом изменении,
# более старые - не чаще MSRC_OLD_EVERY: исправления Windows в них меняются редко. Это ~150 МБ в сутки
# против ~1 ГБ при перекачке всего окна на каждое изменение.
MSRC_BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
MSRC_MONTHS = 24
MSRC_RECENT = 3
MSRC_OLD_EVERY = timedelta(days=7)
MSRC_MAX_DOC = 200 * 1024 * 1024
MSRC_ATTEMPTS = 3
MSRC_RETRY_DELAY = 10
MSRC_TIMEOUT = httpx.Timeout(30, read=120)
# версия разбора (parse.parse_msrc, msrc._KEEP): с новой версией все документы окна перекачиваются и
# разбираются заново, даже если Microsoft их не переиздавала (иначе новые продукты появились бы не раньше
# переиздания документа)
# 3 - Windows Server 2008 R2 SP1 - 2012 R2 и вид исправления (kind)
MSRC_PARSER = msrc_match.PARSER
# документ дал меньше этой доли строк, чем уже есть по нему в базе (или 0), - сбой выгрузки, а не правка
# Microsoft: строки не удаляются, документ повторяется в следующий раз
MSRC_MIN_SHARE = 0.5


async def _msrc_get(ctx: Ctx, url: str, path: Path | None = None):
    """GET с JSON и повтором (MSRC_ATTEMPTS раз, пауза растет). path - тело в файл с потолком размера, иначе JSON."""
    headers = {**UA, "Accept": "application/json"}
    last: Exception | None = None
    for attempt in range(MSRC_ATTEMPTS):
        if attempt:
            await asyncio.sleep(MSRC_RETRY_DELAY * attempt)
        try:
            async with ctx.http.stream("GET", url, headers=headers, follow_redirects=True,
                                       timeout=MSRC_TIMEOUT) as r:
                if r.status_code != 200:
                    raise FeedError(f"GET {url}: HTTP {r.status_code}")
                size = 0
                buf = bytearray()
                with (path.open("wb") if path is not None else contextlib.nullcontext()) as fh:
                    async for chunk in r.aiter_bytes(1 << 20):
                        size += len(chunk)
                        if size > MSRC_MAX_DOC:
                            raise FeedError(f"{url}: larger than {MSRC_MAX_DOC} bytes")
                        if fh is not None:
                            fh.write(chunk)
                        else:
                            buf += chunk
            return path if path is not None else json.loads(buf)
        except (httpx.HTTPError, ValueError, FeedError) as exc:
            # у таймаутов httpx пустой текст
            last = exc if str(exc) else FeedError(f"GET {url}: {type(exc).__name__}")
            if isinstance(exc, FeedError) and "larger than" in str(exc):
                break
    raise FeedError(str(last)[:500])


def _msrc_read(path: Path) -> tuple[str, list[dict]]:
    with path.open("rb") as fh:
        doc = json.load(fh)
    return parse.parse_msrc(doc if isinstance(doc, dict) else {})


async def msrc(ctx: Ctx) -> tuple[int, str]:
    """Исправления Windows из MSRC CVRF (app/match/msrc.py). Курсор - {ID документа: [CurrentReleaseDate, когда
    скачан]} по документам окна. Сбой одного документа не останавливает остальные: он скачается в следующий раз."""
    docs = parse.parse_msrc_updates(await _msrc_get(ctx, f"{MSRC_BASE}/updates"))
    docs.sort(key=lambda d: d[1], reverse=True)
    window = docs[:MSRC_MONTHS]
    if len(window) < min(MSRC_MONTHS, 6):
        raise FeedError(f"MSRC update list looks truncated: {len(window)} monthly documents")
    # замороженные окна снятых с поддержки продуктов (msrc_match.frozen_ranges): документы старше общего окна
    # скачиваются один раз на версию разбора, из них берутся только строки этих продуктов своих месяцев
    frozen = msrc_match.frozen_ranges()
    extra = [d for d in docs[MSRC_MONTHS:]
             if (m := msrc_match.doc_month(d[0])) is not None and any(a <= m <= b for a, b in frozen.values())]
    try:
        cursor = json.loads(ctx.cursor) if ctx.cursor.startswith("{") else {}
    except ValueError:
        cursor = {}
    # курсор {"parser": версия разбора, "docs": {ID: [CurrentReleaseDate, когда скачан]}}; другая версия
    # (или старый формат без нее) - все документы окна заново
    state = cursor.get("docs") if isinstance(cursor, dict) and cursor.get("parser") == MSRC_PARSER else None
    state = state if isinstance(state, dict) else {}
    now = datetime.now(UTC)
    changed = rows_total = attempted = 0
    failed: list[str] = []
    fetched: dict[str, list[str]] = {}
    for i, (doc_id, _initial, current) in enumerate(window + extra):
        old = i >= len(window)
        prev = state.get(doc_id)
        prev = prev if isinstance(prev, list) and len(prev) == 2 else None
        if prev is not None:
            fetched[doc_id] = prev
            if prev[0] == current or old:
                continue
            got_at = parse.parse_dt(prev[1])
            if i >= MSRC_RECENT and got_at is not None and now - got_at < MSRC_OLD_EVERY:
                continue
        path = ctx.workdir / f"msrc-{doc_id}.json"
        attempted += 1
        try:
            await _msrc_get(ctx, f"{MSRC_BASE}/cvrf/{doc_id}", path)
            got_id, rows = await asyncio.to_thread(_msrc_read, path)
        except (FeedError, ValueError, OSError, RecursionError) as exc:
            log.warning("msrc %s: %s", doc_id, exc)
            failed.append(doc_id)
            continue
        finally:
            path.unlink(missing_ok=True)
        if got_id != doc_id:
            log.warning("msrc %s: document has id %r", doc_id, got_id)
            failed.append(doc_id)
            continue
        if old:
            rows = [r for r in rows if msrc_match.frozen_keep(r["product"], r.get("month"))]
        async with ctx.factory() as db:
            had = await store.count_msrc_doc(db, doc_id, frozen if old else None)
            if had and len(rows) < had * MSRC_MIN_SHARE:
                log.warning("msrc %s: %s Windows fixes instead of %s, the document is kept", doc_id, len(rows), had)
                failed.append(doc_id)
                continue
            changed += await store.upsert_msrc(db, doc_id, rows)
            await db.commit()
        rows_total += len(rows)
        fetched[doc_id] = [current, now.isoformat()]
        await ctx.progress(f"msrc {doc_id}: {len(rows)} Windows fixes")
    if attempted and len(failed) == attempted:
        raise FeedError("MSRC documents failed: " + ", ".join(failed[:6]))
    async with ctx.factory() as db:
        # документы, вышедшие из окна, - только когда окно загружено целиком: иначе сервер на время сбоя загрузки
        # потерял бы старые исправления, а его прошлые находки - закрылись бы
        if not failed:
            changed += await store.prune_msrc(db, [d for d, _, _ in window])
        if changed:
            await store.bump_generation(db, store.MSRC_GENERATION)
        await db.commit()
    if failed:
        log.warning("msrc: %s documents will be retried next run: %s", len(failed), ", ".join(failed))
    return rows_total, json.dumps({"parser": MSRC_PARSER,
                                   "docs": {d: v for d, v in fetched.items()
                                            if any(d == w[0] for w in window + extra)}})


# ---------------------------------------------------------------- endoflife.date
EOL_URL = "https://endoflife.date/api/v1/products/full"


async def eol(ctx: Ctx) -> tuple[int, str]:
    rows = parse.parse_eol(await get_json(ctx, EOL_URL))
    if len(rows) < 50:
        raise FeedError(f"endoflife.date list looks truncated: {len(rows)}")
    async with ctx.factory() as db:
        n = await store.upsert_eol(db, rows)
        await db.commit()
    return n, datetime.now(UTC).isoformat()


# ---------------------------------------------------------------- шаблоны Nuclei
TEMPLATES_RELEASES = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"
# Закрепленная версия шаблонов и SHA-256 архива, сверенный при выпуске Kaskan.
# Шаблоны исполняет сканер против всех целей, поэтому по умолчанию берем только
# эту версию; режим latest (KASKAN_NUCLEI_TEMPLATES=latest) доверяет релизу GitHub.
TEMPLATES_PINNED = ("10.5.4", "403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2")


def _safe_extract(archive: Path, dest: Path) -> None:
    with tarfile.open(archive, "r:gz") as tar:
        # filter="data": без абсолютных путей, ../, ссылок наружу и спецфайлов
        tar.extractall(dest, filter="data")


async def nuclei_templates(ctx: Ctx) -> tuple[int, str]:
    """Шаблоны Nuclei в общий том: сканер берет каталог из файла current.

    По умолчанию - закрепленная версия TEMPLATES_PINNED, архив сверяется с
    хэшем из кода. В режиме latest - последний релиз, хэш из checksums-файла
    того же релиза (доверие к GitHub и TLS).
    """
    root = Path(getattr(ctx.settings, "nuclei_dir", "/nuclei"))
    mode = getattr(ctx.settings, "nuclei_templates", "pinned")
    if mode == "latest":
        rel = await get_json(ctx, TEMPLATES_RELEASES)
        tag = parse.clip(rel.get("tag_name"), 32)
    else:
        tag, rel = "v" + TEMPLATES_PINNED[0], {}
    version = tag.lstrip("v")
    if not version or not all(c.isdigit() or c == "." for c in version):
        raise FeedError(f"unexpected templates tag {tag!r}")
    current = (root / "current").read_text().strip() if (root / "current").exists() else ""
    if current == version and (root / f"templates-{version}" / "http").is_dir():
        return 0, version
    if mode == "latest":
        sums_asset = next((a for a in rel.get("assets", []) if a["name"].endswith("_checksums.txt")), None)
        if not sums_asset:
            raise FeedError("templates checksums asset not found")
        sums = (await ctx.http.get(sums_asset["browser_download_url"], headers=UA, follow_redirects=True,
                                   timeout=60)).text
        wanted = f"nuclei-templates-{version}.tar.gz"
        expected = next((ln.split()[0] for ln in sums.splitlines() if ln.strip().endswith(wanted)), None)
        if not expected:
            raise FeedError("tar.gz checksum not listed")
    else:
        expected = TEMPLATES_PINNED[1]
    archive = await download(ctx, f"https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/{tag}.tar.gz",
                             "templates.tar.gz")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if digest != expected:
        raise FeedError(f"templates checksum mismatch: {digest} != {expected}")
    tmp = root / f".templates-{version}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    _safe_extract(archive, tmp)
    inner = next((p for p in tmp.iterdir() if p.is_dir()), None)
    if inner is None or not (inner / "http").is_dir():
        raise FeedError("templates archive has unexpected layout")
    final = root / f"templates-{version}"
    shutil.rmtree(final, ignore_errors=True)
    inner.rename(final)
    shutil.rmtree(tmp, ignore_errors=True)
    (root / "current.tmp").write_text(version)
    (root / "current.tmp").replace(root / "current")
    # оставляем текущую и предыдущую версию: идущий скан мог взять старую
    keep = {final.name, f"templates-{current}"}
    for old in root.glob("templates-*"):
        if old.name not in keep:
            shutil.rmtree(old, ignore_errors=True)
    count = sum(1 for _ in final.rglob("*.yaml"))
    return count, version


# ---------------------------------------------------------------- базы Trivy и Grype
def _vulndb_root(ctx: Ctx, engine: str) -> Path:
    root = Path(getattr(ctx.settings, "vulndb_dir", "/vulndb")) / engine
    root.mkdir(parents=True, exist_ok=True)
    return root


def _vulndb_tmp(root: Path) -> dict:
    """Архивы баз - сотни мегабайт: временные файлы в томе, а не в tmpfs контейнера."""
    tmp = root.parent / f".tmp-{root.name}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    return {"TMPDIR": str(tmp)}


def _switch_current(root: Path, target: Path) -> None:
    """Атомарно переводит ссылку current на новую базу, хранит текущую и предыдущую."""
    previous = os.path.basename(os.readlink(root / "current")) if (root / "current").is_symlink() else ""
    tmp = root / "current.tmp"
    tmp.unlink(missing_ok=True)
    tmp.symlink_to(target.name)
    tmp.replace(root / "current")
    keep = {target.name, previous}
    for old in root.iterdir():
        if old.is_dir() and not old.is_symlink() and old.name not in keep:
            shutil.rmtree(old, ignore_errors=True)


async def _set_setting(ctx: Ctx, key: str, value: str) -> None:
    async with ctx.factory() as db:
        stmt = insert(AppSetting).values(key=key, value=value)
        await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key],
                                                    set_={"value": stmt.excluded.value}))
        await db.commit()


async def _publish_version(ctx: Ctx, engine: str, version: str) -> None:
    """Версия базы для API: том vulndb видят только feeds и matcher."""
    await _set_setting(ctx, f"vulndb_{engine}", version)


async def trivy_db(ctx: Ctx) -> tuple[int, str]:
    from app.match.engines import EngineError, _run

    root = _vulndb_root(ctx, "trivy")
    target = root / datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    try:
        await _run(["trivy", "image", "--download-db-only", "--no-progress", "--cache-dir", str(target),
                    "--disable-telemetry"], _vulndb_tmp(root), limit_s=1800)
    except EngineError as exc:
        shutil.rmtree(target, ignore_errors=True)
        raise FeedError(f"trivy db: {exc}") from None
    meta_path = target / "db" / "metadata.json"
    if not (target / "db" / "trivy.db").is_file() or not meta_path.is_file():
        shutil.rmtree(target, ignore_errors=True)
        raise FeedError("trivy db: download incomplete")
    meta = json.loads(meta_path.read_text())
    _switch_current(root, target)
    await _publish_version(ctx, "trivy", target.name)
    return 1, str(meta.get("UpdatedAt") or meta.get("Version") or "")[:64]


async def grype_db(ctx: Ctx) -> tuple[int, str]:
    from app.match.engines import EngineError, _run

    root = _vulndb_root(ctx, "grype")
    target = root / datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    env = {"GRYPE_DB_CACHE_DIR": str(target), "GRYPE_CHECK_FOR_APP_UPDATE": "false", **_vulndb_tmp(root)}
    try:
        await _run(["grype", "db", "update"], env, limit_s=1800)
        status = json.loads(await _run(["grype", "db", "status", "-o", "json"], env, limit_s=120))
    except (EngineError, ValueError) as exc:
        shutil.rmtree(target, ignore_errors=True)
        raise FeedError(f"grype db: {exc}") from None
    if str(status.get("valid", "true")).lower() == "false":
        shutil.rmtree(target, ignore_errors=True)
        raise FeedError(f"grype db invalid: {str(status)[:200]}")
    _switch_current(root, target)
    await _publish_version(ctx, "grype", target.name)
    return 1, str(status.get("built") or status.get("schemaVersion") or "")[:64]


# ---------------------------------------------------------------- сколько всего в базе
# Счет идет после каждого прохода (runner.run_feed), а не в API: страница источников
# опрашивает /api/feeds каждые 10 секунд, а count по vulns - проход по всей таблице.
def _count(model, *where) -> Callable[[Ctx], Awaitable[int]]:
    async def total(ctx: Ctx) -> int:
        async with ctx.factory() as db:
            return int(await db.scalar(select(func.count()).select_from(model).where(*where)) or 0)
    return total


def _templates_count(root: Path) -> int | None:
    current = (root / "current").read_text().strip() if (root / "current").is_file() else ""
    folder = root / f"templates-{current}"
    return sum(1 for _ in folder.rglob("*.yaml")) if current and folder.is_dir() else None


async def _templates_total(ctx: Ctx) -> int | None:
    return await asyncio.to_thread(_templates_count, Path(getattr(ctx.settings, "nuclei_dir", "/nuclei")))


def _dir_size(path: Path) -> int | None:
    if not path.is_dir():
        return None
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def _vulndb_size(engine: str) -> Callable[[Ctx], Awaitable[int | None]]:
    """Размер текущей базы Trivy или Grype на диске: записей у них нет, база - один файл."""
    async def total(ctx: Ctx) -> int | None:
        current = Path(getattr(ctx.settings, "vulndb_dir", "/vulndb")) / engine / "current"
        return await asyncio.to_thread(_dir_size, current.resolve()) if current.is_symlink() else None
    return total


# ---------------------------------------------------------------- теги Go по ревизии
async def go_tags_feed(ctx: Ctx) -> tuple[int, str]:
    """Тег выпуска по ревизии основного модуля Go-бинарника (app/go_tags.py): очередь ставит карточка находки."""
    base = go_tags.proxy_base(str(getattr(ctx.settings, "goproxy", "") or ""))
    if not base:
        return 0, ctx.cursor
    if not base.startswith("https://"):
        raise FeedError("KASKAN_GOPROXY must be an https:// URL or off")
    n = await go_tags.resolve(ctx.factory, ctx.http, base, UA)
    return n, datetime.now(UTC).isoformat()


# ---------------------------------------------------------------- реестр
@dataclass(frozen=True)
class Feed:
    name: str
    run: Callable[[Ctx], Awaitable[tuple[int, str]]]
    interval_minutes: int
    timeout_minutes: int
    # внеочередной запуск раньше срока (runner спрашивает каждые TICK секунд)
    wake: Callable[[AsyncSession], Awaitable[bool]] | None = None
    # сколько всего в базе (feed_state.total); None - не знаем
    total: Callable[[Ctx], Awaitable[int | None]] | None = None
    # total в байтах (размер файла базы), а не в записях
    total_bytes: bool = False
    # источник тянет только изменения: last_items - записи за проход, а не весь каталог
    delta: bool = False


# Порядок важен при первом запуске: EPSS и эксплойты обновляют уже известные CVE.
FEEDS: list[Feed] = [
    Feed("cvelist", cvelist, 30, 120, total=_count(Vuln, Vuln.sources.contains(["cvelist"])), delta=True),
    Feed("nvd", nvd, 120, 240, total=_count(Vuln, Vuln.sources.contains(["nvd"])), delta=True),
    Feed("kev", kev, 60, 10, total=_count(Vuln, Vuln.kev.is_(True))),
    Feed("epss", epss, 720, 30, total=_count(Vuln, Vuln.epss.is_not(None))),
    Feed("exploits", exploits, 720, 30, total=_count(Vuln, func.jsonb_array_length(Vuln.exploits) > 0)),
    Feed("osv", osv, 360, 180, wake=osv_scope.wake, total=_count(OsvAdvisory), delta=True),
    Feed("ubuntu_vex", ubuntu_vex, 720, 120, total=_count(UbuntuVex), delta=True),
    Feed("eol", eol, 1440, 10, total=_count(EolProduct)),
    # исправления Windows (MSRC): документ месяца ~20 МБ, окно 24 месяца - до часа на первую загрузку
    Feed("msrc", msrc, 720, 90, total=_count(MsrcFix)),
    Feed("nuclei_templates", nuclei_templates, 360, 30, total=_templates_total),
    Feed("trivy_db", trivy_db, 360, 60, total=_vulndb_size("trivy"), total_bytes=True),
    Feed("grype_db", grype_db, 720, 60, total=_vulndb_size("grype"), total_bytes=True),
    Feed("go_tags", go_tags_feed, 360, 15, wake=go_tags.wake, total=_count(GoRevision, GoRevision.status == "tag"),
         delta=True),
]
FEEDS_BY_NAME = {f.name: f for f in FEEDS}
