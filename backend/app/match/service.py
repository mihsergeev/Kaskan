"""Сервис matcher: сопоставляет снимки серверов с уязвимостями.

Серверу нужно новое сопоставление, когда изменился вход:
- пришел новый снимок, и в нем другие пакеты, SBOM, образы или значимая часть отчета;
- изменилась своя база OSV (метка osv_generation от feeds) - ретро-сопоставление:
  новая CVE через десятки секунд видна на всех серверах, где стоит пакет;
- обновились базы Trivy или Grype;
- сменилась версия правил сопоставления (RULES или версия панели);
- CVE вошла в KEV или вышла из него, EPSS пересек порог (метка vulns_generation от feeds): прогон
  всех объектов без Grype и Trivy, приоритеты находок (KEV - P1) обновляются за один проход;
- изменились заявления Canonical OpenVEX (метка ubuntu_generation от feeds) или переключатель
  решений Ubuntu (app/match/ubuntu.py): решения по копиям компонентов считаются заново.
Отпечаток входа лежит в host_match.inputs (миграция 0051). Новый снимок с тем же входом
(агент присылает снимок по расписанию, а на сервере ничего не поменялось) не запускает ни
движки, ни прием находок: matcher только переносит host_match на новый снимок.
Раз в сутки (REFRESH) объект все равно пересопоставляется без перезапуска Grype и Trivy:
CVSS, описание и эксплойты в vulns меняются без метки версии.

Grype и Trivy перезапускаются, только если изменился их вход (SBOM сервера или его пакеты)
или их базы; иначе их прошлые результаты берутся из host_match.cache. Ошибка движка
повторяется через 30 минут, дальше реже (до RETRY_MAX); отсутствие SBOM («no sbom») и
незагруженный выпуск ОС в OSV - не сбой: повторять их по таймеру бесполезно, сопоставление
придет само с новым снимком или новым поколением OSV. Сбой движка виден в карточке и списке
объектов и оповещается, если держится долго (app/match/health.py).

Сопоставление сервера идет в три шага, и транзакция БД не открыта, пока работают
Grype и Trivy (минуты на большом SBOM): долгая транзакция держит горизонт VACUUM,
и мертвые строки не убираются ни в одной таблице базы.
1. Короткая транзакция на чтение: снимок, пакеты, SBOM, кэш, свое сопоставление по OSV.
2. Без соединения с БД: Grype и Trivy (по одному процессу за раз), слияние результатов. Образы
   идут в Grype пачками (_images_batched), Trivy - по образу. Движок перезапускается, только если
   изменилась его база или вход: новая база Trivy не перезапускает Grype, и наоборот.
3. Короткая транзакция на запись: результат пишется, только если снимок сервера все еще
   последний и host_match не менялся с шага 1, иначе отбрасывается до следующего прохода.
   Пишутся только находки, в которых что-то изменилось (findings.ingest).
Сервер на все три шага занимает сессионный advisory lock на отдельном соединении без
транзакции: два экземпляра matcher не возьмут один сервер, упавший процесс замок не оставит.
"""

import asyncio
import contextlib
import gzip
import hashlib
import json
import logging
import os
import re
import tempfile
import time
import zlib
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app import findings, provenance, selfcheck
from app.collector import checks
from app.config import VERSION
from app.feeds import osv_scope
from app.feeds.store import MSRC_GENERATION, OSV_GENERATION, UBUNTU_GENERATION, VULNS_GENERATION
from app.match import engines, health, kernels, merge, msproducts, msrc, osv_engine, thirdparty, ubuntu, vendor, winapps
from app.models import AppSetting, Asset, HostMatch, HostPackage, HostSnapshot, ImageSbom, Job, Vuln
from app.selfcheck import vex as selfcheck_vex
from app.sessions import utcnow

log = logging.getLogger("kaskan.match")

LOCK_ID = 7302  # пространство ключей advisory lock: (7302, asset_id)
# Пределы находок одного объекта за прогон: пакеты сервера и образы контейнеров - отдельно. Сверх
# предела остаются самые срочные, отброшенные видны в карточке (stats dropped/limit, api/match.py)
MAX_PKG_FINDINGS = 20_000
MAX_IMAGE_FINDINGS = 20_000
# Версия правил сопоставления. Поменялось, как из того же входа получаются находки (merge,
# kernels, сравнение версий, текст находок), - подними: все объекты пересопоставятся один раз
# (Grype и Trivy - из кэша). Новая версия панели делает то же самое.
# 2: решения Ubuntu по копиям компонентов, владелец файла в отпечатке пакетов
# 3: локальные пересборки deb (+local1 и т.п.) - не исправление Ubuntu
# 4: целостность копии (файлы пакета против md5sums dpkg) в правиле Ubuntu, integrity и sha256 в отпечатке
# 5: одно место находки Go stdlib на все движки (go1.23.1, а не еще 1.23.1 и v1.23.1), миграция 0057
# 6: «на разборе» без шума - OSV не второй движок для Ubuntu вне стандартной поддержки, Trivy - для ядра,
#    P4 без исправления не на разборе (merge.covering, merge.finding)
# 7: без совпадений по файлу ядра (linux-kernel) при ядре из пакетов дистрибутива, миграция 0058
# 8: файл ядра отбрасывается, только если работающее ядро из пакета дистрибутива и версия совпадения -
#    сборка из пакета (kernels.distro_builds): свое ядро рядом с оставшимся linux-image снова видно
# 9: библиотека языка с именем службы (python redis) не «открыта наружу» (merge.is_exposed); при пределе
#    находок сначала самые срочные, и прогон с отброшенными находками ничего не закрывает (_cap)
# 10: программы Windows - CVE других платформ (Android, iOS) отбрасываются (winapps.drop_other_platforms);
#     кэш Grype программ Windows сверяется и с правилами (_compute_windows)
# 11: программы Windows - VMware Tools, PowerShell 7, Visual C++ 2015-2022 (winapps.PRODUCTS)
# 12: программы Windows - диапазоны версий из записей CNA там, где у NVD нет CPE-конфигурации (winapps.cna_match)
# 13: продукты Microsoft поверх Windows - Exchange, SQL Server, .NET по MSRC (msproducts)
# 14: пакет ОС сторонней сборки (nginx 1.30.9-1~noble из nginx.org) без исправления от дистрибутива сверяется
#     с записью CNA апстрима (thirdparty.py): «нет исправления» дистрибутива - о его собственном пакете
# 15: запись CNA апстрима - трехзначно (services.cna_verdict: «не знаем» не равно «не затронута»), одна
#     классификация ревизий (versions.build_origin: MySQL APT, Remi, PGDG, MariaDB.org - сторонние), сбой и обрезка
#     записей CNA программ Windows не закрывают их находки, Exchange - по самому новому исправлению ветки
RULES = "15"
REFRESH = timedelta(hours=24)  # KEV, EPSS, CVSS в vulns: без метки версии, раз в сутки
SEEN_EVERY = timedelta(hours=24)  # шаг last_seen_at находок пакетов (findings.ingest)
RETRY_FIRST = timedelta(minutes=30)  # повтор после сбоя движка, дальше вдвое реже
RETRY_MAX = timedelta(hours=12)
NO_SBOM = health.NO_SBOM


def engine_error(exc: BaseException) -> str:
    """Текст сбоя движка для карточки: без запроса SQL, параметров и ссылки SQLAlchemy - их видел клиент
    (рабочая панель, 15.12: «(sqlalchemy...ProgrammingError) permission denied ... [SQL: SELECT ...]»)."""
    text = str(exc).split("\n[SQL:", 1)[0]
    text = re.sub(r"\s*\(Background on this error at: [^)]*\)", "", text)
    text = re.sub(r"^\((?:sqlalchemy|asyncpg)[\w.]*\)\s*", "", text)
    return (text.strip() or type(exc).__name__)[:300]


def rules_version() -> str:
    return f"{RULES}/{VERSION}"


async def generation(db: AsyncSession, key: str = OSV_GENERATION) -> str:
    row = await db.get(AppSetting, key)
    return row.value[:40] if row else ""


def _matches(raw: list, engine: str) -> list[osv_engine.Match]:
    return [osv_engine.Match(**{**m, "engine": engine}) for m in raw or [] if isinstance(m, dict)]


# Кэш Grype и Trivy в host_match.cache: {"host": {движок: [...]}, "images": {id образа: {движок: [...]}}},
# только поля, нужные merge.merge, пустые не пишутся. Колонка пишется, только когда движки
# перезапускались: при ретро-сопоставлении по OSV обновляется маленький stats, а большой кэш
# (десятки тысяч записей на сервере с ядром Ubuntu) остается в TOAST как был.
# До миграции 0024 кэш лежал в stats["cache"] и stats["images"]: такой тоже читается.
# engine восстанавливается из ключа кэша (_matches).
# fmt - вид мест в кэше: 2 - пакеты rpm у Grype и Trivy под одним местом rpm:<SRPM> (engines.OS_PKG_TYPES); раньше
# Grype писал rpm:<пакет>@<версия>, Trivy - deb:<SRPM>. Кэш другого вида не переиспользуется: движки один раз
# перезапускаются, как при новой базе, иначе до обновления базы одна CVE снова была бы двумя находками.
CACHE_FMT = 2
_CACHE_REQUIRED = ("vuln_id", "pkg_key", "name", "version", "type")
_CACHE_OPTIONAL = ("fix", "fix_state", "severity", "cvss")


def _cache(matches: list[osv_engine.Match]) -> list[dict]:
    out = []
    for m in matches:
        row = {k: getattr(m, k) for k in _CACHE_REQUIRED}
        row.update({k: v for k in _CACHE_OPTIONAL if (v := getattr(m, k)) not in ("", None)})
        out.append(row)
    return out


def _stored_cache(cache: dict | None, stats: dict | None) -> tuple[dict | None, dict, bool]:
    """(кэш сервера, кэш образов, кэш старого вида в stats)."""
    if cache is not None:
        if cache.get("fmt") != CACHE_FMT:
            return None, {}, True
        return cache.get("host"), cache.get("images") or {}, False
    stats = stats or {}
    legacy = "cache" in stats or "images" in stats
    return stats.get("cache"), stats.get("images") or {}, legacy


EXTERNAL = frozenset(("grype", "trivy"))
_ENGINE_ERRORS = (engines.EngineError, ValueError, OSError)


def _write_sbom(sbom: bytes, path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        # распаковка потоком: SBOM сервера в несжатом виде - десятки мегабайт
        d = zlib.decompressobj(wbits=31)
        for i in range(0, len(sbom), 1 << 20):
            f.write(d.decompress(sbom[i:i + (1 << 20)]))
        f.write(d.flush())


async def _with_vendor(path: str, found: list, errors: dict[str, str]) -> list:
    """Пакеты поставщика (nginx из nginx.org): еще и по версии апстрима, трекер ОС их не видит (vendor.py).
    Сбой - сбой Grype: по нему находки не закрываются."""
    try:
        return found + await vendor.match(path)
    except _ENGINE_ERRORS as exc:
        errors["grype"] = engine_error(exc)
        return found


async def _run_external(sbom: bytes | None, binary_to_source: dict[str, str],
                        only: frozenset[str] = EXTERNAL) -> tuple[dict, dict]:
    """Grype и Trivy (или те, что в only) по SBOM. Возвращает результаты и ошибки по движкам.

    Движки идут по очереди, не вместе: каждый держит в памяти свою базу и разобранный SBOM,
    а память у них общая с matcher (лимит контейнера). Вдвоем на SBOM сервера с ядром Ubuntu
    они упирались в лимит, и ядро вытесняло страницы баз (major faults)."""
    results: dict[str, list] = {}
    errors: dict[str, str] = {}
    if sbom is None:
        return results, {e: NO_SBOM for e in sorted(only)}
    with tempfile.TemporaryDirectory(prefix="kaskan-match-") as tmp:
        path = os.path.join(tmp, "sbom.cdx.json")
        _write_sbom(sbom, path)
        for name, run in (("grype", lambda: engines.run_grype(path)),
                          ("trivy", lambda: engines.run_trivy(path, binary_to_source))):
            if name not in only:
                continue
            try:
                results[name] = await run()
            except _ENGINE_ERRORS as exc:
                errors[name] = engine_error(exc)
        if "grype" in results:
            results["grype"] = await _with_vendor(path, results["grype"], errors)
    return results, errors


async def _external(sbom: bytes | None, binary_to_source: dict[str, str], need: frozenset[str]) -> tuple[dict, dict]:
    """_run_external по нужным движкам; оба - вызов без only, как раньше (так его подменяют тесты)."""
    if need == EXTERNAL:
        return await _run_external(sbom, binary_to_source)
    res, errs = await _run_external(sbom, binary_to_source, only=need)
    return {e: v for e, v in res.items() if e in need}, {e: v for e, v in errs.items() if e in need}


async def images_one_by_one(imgs: list) -> AsyncIterator[tuple]:
    """Образы по одному: SBOM образа - отдельный запуск движков. Отдает (образ, результаты, ошибки)."""
    for img in imgs:
        need, pre = _pre_need(img)
        res, errs = await _external(img.sbom, {}, need) if need else ({}, {})
        if pre is not None:
            res["grype"] = pre
        yield img, res, errs


def _pre_need(img: "_Image") -> tuple[frozenset[str], list | None]:
    """Движки, которые нужно запустить по образу, и готовые совпадения Grype (prefetch), если они есть."""
    need = EXTERNAL - img.reuse
    pre, img.pre = img.pre, None
    if pre is None or "grype" not in need:
        return need, None
    return need - {"grype"}, pre


def _load_json(path: str):
    """Разобранный SBOM или None, если это не JSON."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except ValueError:
        return None


async def _images_batched(imgs: list) -> AsyncIterator[tuple]:
    """Grype - пачками до engines.BATCH_COMPONENTS компонентов (один запуск на пачку, а не на образ),
    Trivy и пакеты поставщика - по образу. В памяти - разобранный SBOM одного образа и совпадения
    одной пачки, на диске (/tmp) - SBOM образов текущей пачки. Сбой пачки - Grype по ее образам по
    одному: битый SBOM одного образа не роняет соседей. Отдает (образ, результаты, ошибки) по мере
    готовности, порядок - не порядок imgs."""
    with tempfile.TemporaryDirectory(prefix="kaskan-match-") as tmp:
        batch = engines.GrypeBatch(tmp)
        held: list[tuple[int, object, str, dict, dict]] = []  # образы пачки: ключ, образ, SBOM, итог, ошибки

        async def grype_one(path: str, res: dict, errs: dict) -> None:
            try:
                res["grype"] = await engines.run_grype(path)
            except _ENGINE_ERRORS as exc:
                errs["grype"] = engine_error(exc)

        async def flush() -> AsyncIterator[tuple]:
            nonlocal batch
            found: dict[int, list] = {}
            try:
                found = await engines.run_grype_batch(batch)
            except _ENGINE_ERRORS as exc:
                log.warning("grype batch of %s images failed, running them one by one: %s",
                            len(batch.keys), engine_error(exc))
            batch.remove()
            batch = engines.GrypeBatch(tmp)
            items = list(held)
            held.clear()
            for key, _img, path, res, errs in items:
                if key in found:
                    res["grype"] = found.pop(key)
                else:
                    await grype_one(path, res, errs)
            # пакеты поставщика образов пачки - тоже один запуск Grype (vendor.match_many)
            vend = await vendor.match_many({key: path for key, _img, path, res, _errs in items if "grype" in res})
            for key, img, path, res, errs in items:
                v = vend.get(key)
                if isinstance(v, _ENGINE_ERRORS):
                    errs["grype"] = str(v)[:300]
                elif isinstance(v, Exception):
                    raise v
                elif v:
                    res["grype"] = res["grype"] + v
                os.unlink(path)
                yield img, res, errs

        for key, img in enumerate(imgs):
            need, pre = _pre_need(img)
            res: dict[str, list] = {} if pre is None else {"grype": pre}
            errs: dict[str, str] = {}
            if not need:
                yield img, res, errs
                continue
            if img.sbom is None:
                yield img, res, {e: NO_SBOM for e in sorted(need)}
                continue
            path = os.path.join(tmp, f"image-{key}.cdx.json")
            try:
                _write_sbom(img.sbom, path)
            except (OSError, zlib.error, EOFError) as exc:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
                yield img, res, {e: f"sbom: {exc}"[:300] for e in sorted(need)}
                continue
            if "trivy" in need:
                try:
                    res["trivy"] = await engines.run_trivy(path, {})
                except _ENGINE_ERRORS as exc:
                    errs["trivy"] = engine_error(exc)
            doc = await asyncio.to_thread(_load_json, path) if "grype" in need else None
            if isinstance(doc, dict):
                n = engines._count_components(doc.get("components"))
                if batch.keys and batch.components + n > engines.BATCH_COMPONENTS:
                    async for item in flush():
                        yield item
                batch.add(key, doc)
                del doc
                held.append((key, img, path, res, errs))
                continue
            if "grype" in need:
                # SBOM не разобрался: Grype по образу отдельно, его ошибка - только его
                await grype_one(path, res, errs)
                if "grype" in res:
                    res["grype"] = await _with_vendor(path, res["grype"], errs)
            os.unlink(path)
            yield img, res, errs
        if held:
            async for item in flush():
                yield item


# точка подмены в тестах: образы по одному через _run_external (images_one_by_one)
_images_external = _images_batched


# ---------------------------------------------------------------- Grype заранее на несколько объектов
# Каждый запуск Grype дважды хэширует всю базу (engines.py), а после новой базы проход шел по объектам по
# одному: SBOM сервера - свой запуск, пакеты поставщика в нем - еще один, программы Windows - еще, образы -
# пачки своего объекта и пакеты поставщика каждой пачки (рабочая панель: 11 серверов и 210 образов - десятки
# запусков). Теперь перед проходом SBOM серверов и образов всех объектов, которым нужен Grype (новая база,
# новый объект), идут общими пачками (engines.GrypeBatch до BATCH_COMPONENTS компонентов), пакеты
# поставщика и программы Windows - одним запуском с полным JSON (services.run_grype_many). Объект потом
# берет готовое по ключу: SBOM сервера - по объекту и отпечатку SBOM, образ - по строке image_sboms и длине
# SBOM (как в отпечатке входа), программы - по SBOM программ. Чего нет (сбой пачки, другая база, вход
# сменился) - объект считает сам, как раньше.
# SBOM сервера с ядром Linux - десятки тысяч совпадений: Grype на одном таком SBOM (Ubuntu 26.04, 2170
# компонентов) - 77 с и 527 МБ, на пачке из трех - 290 с и 1 ГБ (упирается в GOMEMLIMIT), а сервер с образами
# - почти сумма по отдельности (замер на тестовом сервере, 13.12.2026). Поэтому в пачке не больше одного SBOM сервера,
# образы добирают ее до BATCH_COMPONENTS. Совпадения лежат в памяти до записи своего объекта, поэтому проход
# идет порциями: объекты набираются, пока готовых совпадений меньше PREFETCH_MATCHES, а SBOM - меньше
# PREFETCH_COMPONENTS компонентов.
PREFETCH_COMPONENTS = int(os.environ.get("KASKAN_GRYPE_PREFETCH_COMPONENTS", "0"))  # 0 - 4 пачки
PREFETCH_MATCHES = int(os.environ.get("KASKAN_GRYPE_PREFETCH_MATCHES", "60000"))
PREFETCH_MAX_SBOM = 256 << 20  # распакованный SBOM больше - его объект считает сам


@dataclass
class Prefetch:
    """Совпадения Grype, посчитанные заранее на несколько объектов (prefetch). Объект забирает свое."""

    db: str  # версия базы Grype: с другой базой совпадения не годятся (match_asset)
    host: dict[tuple[int, str], list] = field(default_factory=dict)  # (объект, sbom_digest) -> Grype + поставщик
    images: dict[tuple[int, int | None], list] = field(default_factory=dict)  # (image_sboms.id, длина SBOM)
    win: dict[str, list] = field(default_factory=dict)  # winapps.doc_key -> services.parse_grype
    runs: int = 0  # запусков Grype: пачки SBOM и запуск по SBOM поставщика и программ


def _pre_load(sbom_gz: bytes, digest: bool) -> tuple[dict, list, str] | None:
    """Распакованный и разобранный SBOM, пакеты поставщика в нем и (digest) отпечаток. None - SBOM битый или
    слишком большой: его объект считает сам и сам покажет ошибку."""
    d = zlib.decompressobj(wbits=31)
    try:
        raw = d.decompress(sbom_gz, PREFETCH_MAX_SBOM + 1)
        if len(raw) > PREFETCH_MAX_SBOM or d.unconsumed_tail:
            return None
        raw += d.flush()
        doc = json.loads(raw)
    except (zlib.error, ValueError, EOFError):
        return None
    if not isinstance(doc, dict):
        return None
    return doc, vendor.builds_in(raw, doc), sbom_digest(sbom_gz) if digest else ""


class _Prefetcher:
    def __init__(self, pre: Prefetch, tmp: str):
        self.pre, self.tmp = pre, tmp
        self.batch = engines.GrypeBatch(tmp)
        self.keys: dict[int, tuple[str, tuple]] = {}  # ключ в пачке -> ("host" | "image", ключ Prefetch)
        self.grype: dict[int, list] = {}  # ключ в пачке -> совпадения Grype
        self.vendor: dict[int, tuple[str, list]] = {}  # ключ в пачке -> (SHA-256 SBOM поставщика, пакеты)
        self.docs: dict[str, bytes] = {}  # SHA-256 -> SBOM поставщика или программ (одинаковые - один раз)
        self.win: set[str] = set()
        self.components = 0
        self.matches = 0  # готовых совпадений Grype в памяти
        self.batch_host = False  # в открытой пачке уже есть SBOM сервера
        self.counts = {"hosts": 0, "images": 0, "windows": 0}

    async def add(self, kind: str, key: tuple, sbom_gz: bytes, *, digest: bool = False) -> None:
        item = await asyncio.to_thread(_pre_load, sbom_gz, digest)
        if item is None:
            return
        doc, builds, dig = item
        n = engines._count_components(doc.get("components"))
        if self.batch.keys and (self.batch.components + n > engines.BATCH_COMPONENTS
                                or (kind == "host" and self.batch_host)):
            await self.flush()
        self.batch_host = self.batch_host or kind == "host"
        k = len(self.keys)
        self.keys[k] = (kind, (key[0], dig) if digest else key)
        await asyncio.to_thread(self.batch.add, k, doc)
        del doc
        if builds and (vdoc := vendor.grype_doc(builds)) is not None:
            sha = hashlib.sha256(vdoc).hexdigest()
            self.docs[sha] = vdoc
            self.vendor[k] = (sha, builds)
        self.components += n
        self.counts["hosts" if kind == "host" else "images"] += 1

    def add_windows(self, progs: list) -> None:
        if (doc := winapps.sbom(progs)) is not None:
            key = winapps.doc_key(doc)
            self.docs[key] = doc
            self.win.add(key)
            self.counts["windows"] += 1

    async def flush(self) -> None:
        if not self.batch.keys:
            return
        self.pre.runs += 1
        try:
            found = await engines.run_grype_batch(self.batch)
            self.grype.update(found)
            self.matches += sum(len(v) for v in found.values())
        except _ENGINE_ERRORS as exc:
            # объекты пачки посчитают Grype сами (и сами разложат сбой по образам)
            log.warning("grype prefetch batch of %s SBOMs failed: %s", len(self.batch.keys), engine_error(exc))
        self.batch.remove()
        self.batch = engines.GrypeBatch(self.tmp)
        self.batch_host = False

    async def finish(self) -> None:
        await self.flush()
        found: dict[str, list] = {}
        if self.docs:
            from app.match import services

            self.pre.runs += 1
            shas = list(self.docs)
            res = await services.run_grype_many({i: self.docs[sha] for i, sha in enumerate(shas)})
            self.docs.clear()
            # сбой SBOM поставщика или программ - их объект считает сам и сам покажет ошибку
            found = {shas[i]: r for i, r in res.items() if not isinstance(r, Exception)}
        for k, matches in self.grype.items():
            if k in self.vendor:
                sha, builds = self.vendor[k]
                if sha not in found:
                    continue
                matches = matches + vendor.to_matches(found[sha], builds)
            kind, key = self.keys[k]
            (self.pre.host if kind == "host" else self.pre.images)[key] = matches
        self.grype.clear()
        self.pre.win.update({sha: found[sha] for sha in self.win if sha in found})


async def prefetch(factory, todo: list["Due"], versions: dict[str, str]) -> tuple[Prefetch, int]:
    """Grype заранее для начала очереди todo. Возвращает совпадения и сколько объектов очереди они покрывают
    (не меньше одного): объекты набираются, пока готовых совпадений меньше PREFETCH_MATCHES, а их SBOM -
    меньше PREFETCH_COMPONENTS компонентов."""
    pre = Prefetch(versions.get("grype", ""))
    if not pre.db or not todo:
        return pre, len(todo)
    budget = PREFETCH_COMPONENTS or engines.BATCH_COMPONENTS * 4
    rules = rules_version()
    async with factory() as db:
        hms = {r.asset_id: r for r in (await db.execute(
            select(HostMatch.asset_id, HostMatch.grype_db, HostMatch.inputs)
            .where(HostMatch.asset_id.in_([d.asset_id for d in todo])))).all()}
        await db.rollback()
    taken = 0
    with tempfile.TemporaryDirectory(prefix="kaskan-prefetch-") as tmp:
        p = _Prefetcher(pre, tmp)
        try:
            for due in todo:
                taken += 1
                hm = hms.get(due.asset_id)
                # Grype по SBOM пойдет заново: объект новый или база Grype сменилась (_compute). У Windows
                # кэш программ сверяется и с правилами (_compute_windows)
                fresh = due.force or hm is None or hm.grype_db != pre.db
                rules_changed = hm is not None and (hm.inputs or {}).get("rules") != rules
                if fresh or rules_changed:
                    await _prefetch_asset(factory, p, due, fresh)
                if p.components >= budget or p.matches >= PREFETCH_MATCHES:
                    break
            await p.finish()
        finally:
            p.batch.remove()
    if pre.runs:
        log.info("grype prefetch: %s assets, %s host SBOMs, %s images, %s Windows, %s grype runs", taken,
                 p.counts["hosts"], p.counts["images"], p.counts["windows"], pre.runs)
    return pre, taken


async def _prefetch_asset(factory, p: _Prefetcher, due: "Due", fresh: bool) -> None:
    async with factory() as db:
        snap = (await db.execute(select(HostSnapshot.mode, HostSnapshot.os_id).where(
            HostSnapshot.id == due.snap_id, HostSnapshot.asset_id == due.asset_id))).first()
        if snap is None:
            return
        if (snap.os_id or "").lower() == "windows":
            rows = (await db.execute(select(HostPackage.type, HostPackage.name, HostPackage.version,
                                            HostPackage.source).where(HostPackage.asset_id == due.asset_id,
                                                                      HostPackage.type == winapps.TYPE))).all()
            await db.rollback()
            p.add_windows(winapps.programs(rows))
            return
        if not fresh:
            await db.rollback()
            return
        sbom = await db.scalar(select(HostSnapshot.sbom).where(HostSnapshot.id == due.snap_id))
        images = (await db.execute(
            select(ImageSbom.id, func.octet_length(ImageSbom.sbom).label("sbom_len"))
            .where(ImageSbom.asset_id == due.asset_id, ImageSbom.sbom.isnot(None)).order_by(ImageSbom.id))).all()
        await db.rollback()
    if sbom is not None and snap.mode != selfcheck.MODE:
        await p.add("host", (due.asset_id,), sbom, digest=True)
    del sbom
    # SBOM образов - по одному: в памяти один распакованный SBOM, остальное - в файле пачки
    for row_id, sbom_len in images:
        async with factory() as db:
            img_sbom = await db.scalar(select(ImageSbom.sbom).where(ImageSbom.id == row_id))
            await db.rollback()
        if img_sbom is not None and len(img_sbom) == sbom_len:
            await p.add("image", (row_id, sbom_len), img_sbom)


# ---------------------------------------------------------------- отпечаток входа
def _digest(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


# метка времени и серийный номер меняются в каждом SBOM, даже если пакеты те же
_VOLATILE = re.compile(rb'"(?:serialNumber|timestamp)":"[^",]*",?')


def sbom_digest(sbom_gz: bytes | None) -> str:
    """Хэш SBOM без метки времени и серийного номера. Распаковка потоком, кусками по 1 МБ:
    режем по запятой - внутри вычеркиваемых полей запятых нет."""
    if sbom_gz is None:
        return ""
    h = hashlib.sha256()
    d = zlib.decompressobj(wbits=31)
    tail = b""
    try:
        for i in range(0, len(sbom_gz), 1 << 20):
            buf = tail + d.decompress(sbom_gz[i:i + (1 << 20)])
            cut = buf.rfind(b",", 0, max(0, len(buf) - 256))
            if cut < 0:
                tail = buf
                continue
            h.update(_VOLATILE.sub(b"", buf[:cut + 1]))
            tail = buf[cut + 1:]
        h.update(_VOLATILE.sub(b"", tail + d.flush()))
    except zlib.error:
        return "raw:" + hashlib.sha256(sbom_gz).hexdigest()[:28]
    return h.hexdigest()[:32]


def report_digest(snap: HostSnapshot) -> str:
    """Часть отчета, от которой зависит результат: ОС, работающее ядро, что слушает на всех
    интерфейсах (открыт ли пакет наружу), опубликованные порты контейнеров и какие файлы пакетов
    отличаются от пакета (app/provenance.py: изменился измененный файл - пересмотр ручных решений)."""
    report = snap.report or {}
    procs, ports = merge.exposed_names(report)
    containers = []
    for c in (report.get("docker") or {}).get("containers") or []:
        if isinstance(c, dict):
            published = sorted((str(p.get("host_ip")), str(p.get("host_port")))
                               for p in c.get("ports") or [] if isinstance(p, dict))
            containers.append((str(c.get("name")), published))
    changed = provenance.integrity_digest(report)
    return _digest([snap.mode, snap.os_id, snap.os_version, kernels.release(report), sorted(procs), sorted(ports),
                    sorted(containers), *([changed] if changed else []), *_windows_digest(report, snap.collected_at)])


def _windows_digest(report: dict, collected_at: datetime | None = None) -> list:
    """У Windows от отчета зависят еще продукт MSRC (вид установки, сборка), установленные KB и ожидание
    перезагрузки (app/match/msrc.py). У Linux - ничего: отпечаток тот же, что до поддержки Windows."""
    win = report.get("windows")
    if not isinstance(win, dict):
        return []
    host = report.get("host") if isinstance(report.get("host"), dict) else {}
    kbs = sorted({str(h.get("id")) for h in win.get("hotfixes") or [] if isinstance(h, dict)})
    # версия ядра есть только у 6.x (вместо UBR): у Windows 10+ отпечаток тот же, что до нее
    kernel = [str(win.get("kernel_build"))] if win.get("kernel_build") else []
    # 6.x при ожидании перезагрузки: в счет KB, поставленные до последней загрузки (msrc.working_kbs) - их набор
    # меняется с загрузкой, а не только со списком KB
    working: list = []
    if host.get("reboot_required") and (legacy := msrc.host_of(report, collected_at)[0]) is not None \
            and legacy.legacy:
        working = [sorted(msrc.working_kbs(legacy))]
    # продукты Microsoft (msproducts): только у агентов, которые их собирают - у прежних отпечаток тот же
    products = [sorted([str(p.get(k) or "") for k in ("kind", "version", "instance", "arch", "error")]
                       for p in msproducts.products(report))] if isinstance(win.get("products"), list) else []
    return [["windows", str(win.get("installation_type")), str(win.get("build")), str(win.get("ubr")),
             str(host.get("arch")), bool(host.get("reboot_required")), kbs, *kernel, *working, *products]]


def _packages_digest(rows) -> str:
    return _digest(sorted(tuple(r) for r in rows))


# ---------------------------------------------------------------- шаги сопоставления
@dataclass
class _Image:
    image_id: str
    image: str
    containers: list[str]
    has_sbom: bool
    sbom: bytes | None = None
    reuse: frozenset[str] = frozenset()  # движки, чьи прошлые результаты по образу годятся
    # Grype по образу, посчитанный заранее вместе с другими объектами (prefetch): движок тогда не запускается
    pre: list | None = None


@dataclass
class _Input:
    """Что прочитано из базы на шаге 1. Дальше сопоставление идет без соединения с БД."""

    asset_id: int
    snap_id: int
    job_id: int | None
    mode: str
    report: dict
    sbom: bytes | None
    binary_to_source: dict[str, str]
    images: list[_Image]
    inputs: dict
    # состояние host_match на момент чтения: с ним сверяется запись на шаге 3
    prev: tuple[int, datetime] | None
    prev_snapshot: int | None
    prev_versions: dict[str, str]
    prev_inputs: dict
    prev_stats: dict
    host_cache: dict | None
    image_cache: dict
    legacy_cache: bool
    results: dict[str, list[osv_engine.Match]] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    # ошибки, которые не лечатся повтором по таймеру (нет SBOM, выпуск ОС еще грузится в OSV)
    waiting: set[str] = field(default_factory=set)
    # (место, версия) пакетов старых неработающих ядер: их находки - отдельно (kernels.py)
    old_kernels: set[tuple[str, str]] = field(default_factory=set)
    # пакеты для решений Ubuntu (app/match/ubuntu.py); None - правило выключено или ОС не Ubuntu
    ubuntu_pkgs: ubuntu.Pkgs | None = None
    os_id: str = ""
    os_version: str = ""
    # OSV еще публикует CVE для пакетов ОС этого выпуска (osv_covers_os): иначе он не второй движок
    osv_os: bool = True
    # работающее ядро из пакетов дистрибутива: совпадения по файлу ядра этих сборок не нужны,
    # kernels.distro_builds (пусто - ничего не отбрасывается)
    kernel_builds: set[str] = field(default_factory=set)
    # сервер Windows: SBOM нет, Grype - по CPE программ из проверенного списка (winapps), ОС - MSRC (msrc)
    windows: bool = False
    win_programs: list[winapps.Program] = field(default_factory=list)
    # MSRC: (место, CVE) -> пояснение «на разборе» (Hotpatch) и KB исправления
    msrc_review: dict[tuple[str, str], str] = field(default_factory=dict)
    msrc_kbs: dict[tuple[str, str], str] = field(default_factory=dict)
    # записи CNA продуктов программ (winapps.cna_records), совпадения по ним сверх Grype и пояснения
    # ((место, CVE) -> текст). Совпадения CNA в кэш Grype не идут: записи CVE List меняются без версии базы
    win_cna: list[winapps.CnaEntry] = field(default_factory=list)
    win_cna_found: list[osv_engine.Match] = field(default_factory=list)
    win_cna_notes: dict[tuple[str, str], str] = field(default_factory=dict)
    # места, которые прогон не проверил, хотя движок отработал (продукты Microsoft не собраны или не
    # сопоставлены): их находки не закрываются (findings.ingest unchecked)
    unchecked: list[str] = field(default_factory=list)


async def osv_covers_os(db: AsyncSession, os_id: str, os_version: str) -> bool:
    """Покрывает ли открытый OSV пакеты ОС сервера. Ubuntu после конца стандартной поддержки (по
    endoflife.date) - нет: новые CVE выпуска Canonical публикует только для Ubuntu Pro (ESM), а Grype
    по трекеру Ubuntu их видит. Другие ОС и неизвестный выпуск - покрывает."""
    if (os_id or "").lower() != "ubuntu" or not os_version:
        return True
    day = checks.release_eol(await checks.load_eol(db, os_id), os_version)
    return day is None or day > utcnow().date()


@dataclass
class _Same:
    """Вход не изменился: прогон не нужен, host_match переносится на новый снимок."""

    asset_id: int
    snap_id: int
    prev: tuple[int, datetime]


@dataclass
class _ImageResult:
    img: _Image
    merged: list[merge.Merged]
    published: bool


@dataclass
class _Output:
    merged: list[merge.Merged]
    images: list[_ImageResult]
    image_errors: dict[str, str]
    host_cache: dict | None  # None - кэш не менялся и не переписывается
    image_cache: dict | None
    reran: bool
    counts: dict[str, int]


_PKG_COLS = tuple(getattr(HostPackage, c) for c in ubuntu.PKG_COLS)


async def _read(db: AsyncSession, asset_id: int, snap_id: int, *, versions: dict[str, str], force_external: bool,
                may_skip: bool, vgen: str = "", ustate: str = "off", mgen: str = "",
                pre: "Prefetch | None" = None) -> _Input | _Same | None:
    """Шаг 1, только чтение. Свое сопоставление по OSV тоже здесь: ему нужна база.

    may_skip - объект в очереди только из-за нового снимка: если вход тот же, прогона нет (_Same).
    pre - Grype, посчитанный заранее на несколько объектов (prefetch): образ с готовым результатом Grype
    и прежним Trivy свой SBOM не читает."""
    snap = await db.get(HostSnapshot, snap_id)
    asset = await db.get(Asset, asset_id)
    if snap is None or asset is None:
        return None
    # пакеты - кортежами, без объектов ORM: на сервере с ядром Ubuntu их десятки тысяч
    rows = (await db.execute(select(*_PKG_COLS).where(HostPackage.asset_id == asset_id))).all()
    # образ - по id (содержимое образа) и длине сжатого SBOM: байты не читаются. Агент присылает для
    # известного панели образа прежний SBOM (sbom_cached) - те же байты; новый SBOM того же образа
    # отличается метками времени, но не длиной
    image_rows = (await db.execute(
        select(ImageSbom.id, ImageSbom.image_id, ImageSbom.image, ImageSbom.containers,
               func.octet_length(ImageSbom.sbom).label("sbom_len"))
        .where(ImageSbom.asset_id == asset_id).order_by(ImageSbom.id))).all()
    osv_os = await osv_covers_os(db, snap.os_id, snap.os_version)
    inputs = {
        "rules": rules_version(), "vulns": vgen, "ubuntu": ustate, "criticality": asset.criticality,
        "osv_os": osv_os,
        "packages": _packages_digest(rows),
        "sbom": sbom_digest(snap.sbom), "report": report_digest(snap),
        "images": _digest([[r.image_id, r.image, sorted(r.containers or []), r.sbom_len] for r in image_rows]),
    }
    windows = is_windows_report(snap)
    if windows:
        # данные MSRC сменились - пересопоставить (due_assets); у Linux ключа нет, вход как раньше
        inputs["msrc"] = mgen
    hm = (await db.execute(select(HostMatch.snapshot_id, HostMatch.matched_at, HostMatch.trivy_db,
                                  HostMatch.grype_db, HostMatch.inputs, HostMatch.stats)
                           .where(HostMatch.asset_id == asset_id))).first()
    if may_skip and hm is not None and hm.inputs == inputs:
        return _Same(asset_id, snap_id, (hm.snapshot_id, hm.matched_at))

    prev_versions = {"trivy": hm.trivy_db, "grype": hm.grype_db} if hm else {}
    cache = await db.scalar(select(HostMatch.cache).where(HostMatch.asset_id == asset_id)) if hm else None
    host_cache, image_cache, legacy = _stored_cache(cache, hm.stats if hm else None)
    del cache
    # базы движков по отдельности: новая база Trivy не перезапускает Grype (7.5 ГБ чтения на запуск)
    same_db = {e for e in EXTERNAL if prev_versions.get(e) == versions.get(e)}
    images: list[_Image] = []
    need: dict[int, _Image] = {}
    for r in image_rows:
        img = _Image(r.image_id, r.image, list(r.containers or []), r.sbom_len is not None)
        cached = image_cache.get(img.image_id) or {}
        if not force_external:
            img.reuse = frozenset(e for e in same_db if e in cached)
        if pre is not None and img.has_sbom and "grype" not in img.reuse:
            img.pre = pre.images.pop((r.id, r.sbom_len), None)
        images.append(img)
        ready = img.reuse | ({"grype"} if img.pre is not None else set())
        # SBOM образа читается, только если движки по нему пойдут (или для VEX самой панели)
        if img.has_sbom and (ready != EXTERNAL or snap.mode == selfcheck.MODE):
            need[r.id] = img
    ids = list(need)
    for i in range(0, len(ids), 4):
        for row_id, sbom in (await db.execute(select(ImageSbom.id, ImageSbom.sbom)
                                              .where(ImageSbom.id.in_(ids[i:i + 4])))).all():
            need[row_id].sbom = sbom

    pkgs = [osv_engine.Pkg(type=p.type, name=p.name, version=p.version, source=p.source,
                           source_version=p.source_version, location=p.location) for p in rows]
    split = kernels.classify(snap.report or {}, pkgs)
    pkgs = kernels.prepare(pkgs, split)
    inp = _Input(
        asset_id=asset_id, snap_id=snap.id, job_id=snap.job_id, mode=snap.mode, report=snap.report or {},
        sbom=snap.sbom,
        binary_to_source={p.name: p.source for p in rows if p.origin == "os" and p.source}, images=images,
        inputs=inputs,
        prev=(hm.snapshot_id, hm.matched_at) if hm else None, prev_snapshot=hm.snapshot_id if hm else None,
        prev_versions=prev_versions, prev_inputs=dict(hm.inputs or {}) if hm else {},
        prev_stats=dict(hm.stats or {}) if hm else {},
        host_cache=host_cache, image_cache=image_cache, legacy_cache=legacy,
        old_kernels=split.old if split else set(), kernel_builds=kernels.distro_builds(snap.report, pkgs),
        os_id=snap.os_id, os_version=snap.os_version, osv_os=osv_os,
    )
    if ustate != "off" and (snap.os_id or "").lower() == "ubuntu":
        inp.ubuntu_pkgs = ubuntu.Pkgs.of(rows, ubuntu.owners_checked(snap.report))
    if windows:
        inp.windows = True
        inp.win_programs = winapps.programs(rows)
        try:
            inp.win_cna, cut = await winapps.cna_records(db, inp.win_programs)
            if cut:
                # часть записей CNA не прочитана: их находки не проверены, а не исправлены
                inp.unchecked.append(f"{winapps.TYPE}:")
        except Exception as exc:  # noqa: BLE001 - сбой одного движка не роняет остальные
            # Раньше сбой глотался: Grype отрабатывал, и находки только по CNA (VMware Tools) закрывались как
            # исправленные. Теперь это ошибка движка cna: находки программ (windows-program:) не закрываются
            log.exception("windows programs: CNA records not read for asset %s", asset_id)
            inp.errors[WIN_CNA] = engine_error(exc)
        await _read_msrc(db, inp, snap.report or {}, snap.collected_at)
        await _read_msproducts(db, inp, snap.report or {})
    del rows
    try:
        inp.results["osv"] = await osv_engine.match(db, snap.os_id, snap.os_version, pkgs)
    except Exception as exc:  # noqa: BLE001 - сбой одного движка не роняет остальные
        log.exception("osv match failed for asset %s", asset_id)
        inp.errors["osv"] = engine_error(exc)
    if "osv" not in inp.errors and (loading := await osv_scope.pending(db, snap.os_id, snap.os_version)):
        # выпуск ОС сервера источник OSV еще догружает: пакеты ОС не проверены, а не «чисты».
        # Как у упавшего движка, находки не закрываются; после загрузки - пересопоставление
        # (feeds меняет поколение OSV), повтор по таймеру не нужен.
        inp.errors["osv"] = osv_scope.pending_message(loading)
        inp.waiting.add("osv")
    return inp


# записи CNA программ Windows (winapps.cna_records, cna_match): сбой - ошибка этого ключа, место - программы
WIN_CNA = "cna"
# движок Windows -> начало мест его находок (findings.ingest unchecked). Продукты Microsoft (msproducts.NOTES) -
# без общего места: непроверенные продукты перечислены поштучно (_Input.unchecked)
WINDOWS_PLACES = {msrc.ENGINE: f"{msrc.TYPE}:", "grype": f"{winapps.TYPE}:", WIN_CNA: f"{winapps.TYPE}:",
                  msproducts.NOTES: ""}


def is_windows_report(snap: HostSnapshot) -> bool:
    report = snap.report or {}
    return (snap.os_id or "").lower() == "windows" and isinstance(report.get("windows"), dict)


async def _read_msrc(db: AsyncSession, inp: _Input, report: dict, collected_at: datetime | None = None) -> None:
    """Уязвимости ОС Windows по MSRC (нужна база). Продукт не определен или данных MSRC еще нет - не сбой, а
    ожидание: находки ОС не закрываются, повтор по таймеру не нужен (придет новый снимок или новые данные)."""
    host, why = msrc.host_of(report, collected_at)
    if host is None:
        inp.errors[msrc.ENGINE] = why
        inp.waiting.add(msrc.ENGINE)
        return
    try:
        if not await msrc.loaded(db):
            inp.errors[msrc.ENGINE] = msrc.NO_DATA
            inp.waiting.add(msrc.ENGINE)
            return
        # продукта нет в последних документах (снят с поддержки, документ не загрузился): не «чисто»
        if gap := await msrc.product_gap(db, host.product):
            inp.errors[msrc.ENGINE] = gap
            inp.waiting.add(msrc.ENGINE)
            return
        res = await msrc.match(db, host)
    except Exception as exc:  # noqa: BLE001 - сбой одного движка не роняет остальные
        log.exception("msrc match failed for asset %s", inp.asset_id)
        inp.errors[msrc.ENGINE] = engine_error(exc)
        return
    inp.results[msrc.ENGINE] = res.matches
    inp.msrc_review, inp.msrc_kbs = res.review, res.kbs


async def _read_msproducts(db: AsyncSession, inp: _Input, report: dict) -> None:
    """Продукты Microsoft поверх Windows (Exchange, SQL Server, .NET) по MSRC: совпадения - в движок msrc рядом с ОС.
    Продукт не собран или не сопоставлен - не «чисто», а ожидание с пояснением (ключ msproducts.NOTES), и его
    место в unchecked: прошлые находки продукта не закрываются."""
    col = msproducts.collect(report)
    try:
        parser = await msrc._parser(db)  # noqa: SLF001 - версия разбора окна MSRC
        if col.items and (parser is None or parser < msproducts.SINCE_PARSER):
            res = msproducts.Result([], {}, [*col.notes, "MSRC data for Microsoft products is being loaded"],
                                    [msproducts.PLACE])
        else:
            res = msproducts.decide(col, await msproducts.load(db))
    except Exception as exc:  # noqa: BLE001 - сбой одного движка не роняет остальные
        log.exception("msproducts match failed for asset %s", inp.asset_id)
        inp.errors[msproducts.NOTES] = engine_error(exc)
        inp.unchecked.append(msproducts.PLACE)
        return
    inp.results.setdefault(msrc.ENGINE, []).extend(res.matches)
    inp.msrc_kbs.update(res.kbs)
    inp.unchecked += res.unchecked
    if res.notes:
        inp.errors[msproducts.NOTES] = "; ".join(dict.fromkeys(res.notes))[:300]
        inp.waiting.add(msproducts.NOTES)


async def _compute_windows(inp: _Input, force_external: bool, pre: "Prefetch | None" = None) -> bool:
    """Шаг 2 у Windows: SBOM нет, Grype и Trivy по SBOM не запускаются. Grype - только по CPE программ из
    проверенного списка (winapps), его результат кэшируется, как у SBOM. True - Grype перезапускался."""
    cache = inp.host_cache
    # правила в отпечатке: фильтры winapps (платформа CVE и т.п.) применяются к выводу Grype, и
    # кэш, собранный по старым правилам, после их смены не годится
    same_input = all(inp.prev_inputs.get(k) == inp.inputs.get(k) for k in ("packages", "rules"))
    progs = inp.win_programs
    if not force_external and same_input and cache is not None and "grype" in cache:
        inp.results["grype"] = _matches(cache["grype"], "grype")
        reran = False
    else:
        reran = True
        try:
            inp.results["grype"] = await (winapps.match(progs) if pre is None else winapps.match(progs, pre.win))
        except (engines.EngineError, ValueError, OSError) as exc:
            inp.errors["grype"] = engine_error(exc)
    # записи CNA - каждый раз по текущим данным (и при кэше Grype): CVE без CPE NVD, которых Grype не видит
    if "grype" not in inp.errors and inp.win_cna:
        try:
            inp.win_cna_found, inp.win_cna_notes, unsure = await winapps.cna_match(progs, inp.win_cna,
                                                                                    inp.results["grype"])
            inp.unchecked += sorted(unsure)
        except engines.EngineError as exc:
            inp.errors[WIN_CNA] = engine_error(exc)
    inp.win_cna = []
    return reran


async def _compute(inp: _Input, versions: dict[str, str], force_external: bool,
                   pre: "Prefetch | None" = None) -> _Output:
    """Шаг 2: Grype, Trivy и слияние. Соединения с БД здесь нет. pre - Grype, посчитанный заранее (prefetch)."""
    results, errors = inp.results, inp.errors
    cache = inp.host_cache
    # вход движков - SBOM сервера и его пакеты (исходные пакеты для Trivy); у строки старого вида
    # без отпечатка - сам снимок
    if inp.prev_inputs.get("sbom") is not None:
        same_input = all(inp.prev_inputs.get(k) == inp.inputs[k] for k in ("sbom", "packages"))
    else:
        same_input = inp.prev_snapshot == inp.snap_id
    # прошлый результат движка годится, если вход и его база те же и он тогда отработал (упавший
    # движок в кэш не пишется и перезапускается при следующем проходе). Базы - по отдельности
    reuse: set[str] = set()
    if not force_external and same_input and cache is not None:
        reuse = {e for e in EXTERNAL if e in cache and inp.prev_versions.get(e) == versions.get(e)}
    need = EXTERNAL - reuse
    reran = bool(need)
    if inp.windows:
        reran = await _compute_windows(inp, force_external or inp.prev_versions.get("grype") != versions.get("grype"),
                                       pre)
    else:
        for name in sorted(reuse):
            results[name] = _matches(cache[name], name)
        if need and inp.mode == selfcheck.MODE and inp.sbom is None:
            # снимок самой панели (app/selfcheck): своего SBOM у него нет, только SBOM компонентов
            # как образы; «no sbom» здесь не ошибка движка, а пустой результат
            results.update({e: [] for e in need})
        elif need:
            ready = pre.host.pop((inp.asset_id, inp.inputs["sbom"]), None) if pre and inp.sbom is not None else None
            if ready is not None and "grype" in need:
                # Grype и пакеты поставщика по SBOM сервера уже посчитаны общей пачкой (prefetch)
                results["grype"] = ready
                need = need - {"grype"}
            if need:
                ext, ext_err = await _external(inp.sbom, inp.binary_to_source, frozenset(need))
                results.update(ext)
                errors.update(ext_err)
                inp.waiting.update(e for e, msg in ext_err.items() if msg == NO_SBOM)
    inp.host_cache = None
    for name, found in results.items():
        kernels.rekey(found, inp.old_kernels)
        results[name] = kernels.drop_binary_kernel(found, inp.kernel_builds)
    ok = {e for e in merge.ENGINES if e in results and e not in errors}
    # совпадения программ Windows по записям CNA - вместе с Grype (то же место и покрытие), но не в его кэш
    merged = merge.merge({**results, "grype": results["grype"] + inp.win_cna_found} if inp.win_cna_found else results,
                         ok, osv_os=inp.osv_os)

    # образы работающих контейнеров: только Grype и Trivy, в SBOM образа нет исходных пакетов dpkg;
    # результаты кэшируются по id образа и версиям баз
    containers = {c.get("name"): c for c in ((inp.report.get("docker") or {}).get("containers") or [])}
    image_cache: dict = {}
    image_errors: dict[str, str] = {}
    images: list[_ImageResult] = []
    order = {id(img): i for i, img in enumerate(inp.images)}
    old_ids = set(inp.image_cache)

    def take(img: _Image, fresh: dict, errs: dict) -> None:
        # прошлый кэш образа уходит из памяти сразу: при новой базе он целиком заменяется новым
        raw = inp.image_cache.pop(img.image_id, None) or {}
        res = {e: _matches(raw[e], e) for e in sorted(img.reuse)}
        res.update(fresh)
        image_cache[img.image_id] = {**{e: raw[e] for e in img.reuse}, **{e: _cache(fresh[e]) for e in fresh}}
        for e, msg in errs.items():
            image_errors[f"{img.image}/{e}"] = msg
        ok_img = {e for e in EXTERNAL if e in res and e not in errs}
        published = any(p.get("host_ip") in ("0.0.0.0", "::", "") and p.get("host_port")  # noqa: S104
                        for name in img.containers for p in (containers.get(name) or {}).get("ports") or [])
        images.append(_ImageResult(img, merge.merge(res, ok_img), published))
        if inp.mode != selfcheck.MODE:
            img.sbom = None  # сжатый SBOM больше не нужен (VEX панели читает его в _write)

    todo = []
    for img in inp.images:
        if not img.has_sbom:
            continue
        if img.reuse == EXTERNAL:
            take(img, {}, {})
        elif img.pre is not None and img.reuse | {"grype"} == EXTERNAL:
            # Grype по образу посчитан заранее, Trivy - из кэша: движки не запускаются
            fresh, img.pre = {"grype": img.pre}, None
            reran = True
            take(img, fresh, {})
        else:
            todo.append(img)
    if todo:
        reran = True
        async for img, fresh, errs in _images_external(todo):
            take(img, fresh, errs)
    images.sort(key=lambda r: order[id(r.img)])
    # msrc - только у Windows: счетчики Linux как раньше
    counts = {e: len(results.get(e) or []) for e in merge.ENGINES if e != msrc.ENGINE or e in results}
    # большой кэш переписывается, только когда он изменился: движки перезапускались, состав
    # образов поменялся или кэш еще лежит в stats старого вида
    write_cache = reran or inp.legacy_cache or inp.prev is None or set(image_cache) != old_ids
    host_cache = {e: _cache(results[e]) for e in ("grype", "trivy") if e in results} if write_cache else None
    inp.results = {}  # дальше нужны только слитые результаты и счетчики
    inp.image_cache = {}
    return _Output(merged, images, image_errors, host_cache, image_cache if write_cache else None, reran, counts)


async def _vulns(db: AsyncSession, merged: list[merge.Merged]) -> dict[str, dict]:
    cve_ids = list({m.vuln_id for m in merged if m.vuln_id.startswith("CVE-")})
    vulns: dict[str, dict] = {}
    # только нужные колонки: строка vulns целиком (ссылки, затронутые продукты, эксплойты) на
    # 20 000 CVE - сотни мегабайт объектов ORM
    cols = (Vuln.id, Vuln.severity, Vuln.cvss_score, Vuln.kev, Vuln.epss,
            text("coalesce(vulns.exploits, '[]'::jsonb) NOT IN ('[]'::jsonb, '{}'::jsonb, 'null'::jsonb)"), Vuln.title,
            Vuln.description)
    for i in range(0, len(cve_ids), 2000):
        for vid, sev, cvss, kev, epss, exploits, title, desc in (
                await db.execute(select(*cols).where(Vuln.id.in_(cve_ids[i:i + 2000])))).all():
            vulns[vid] = {"severity": sev, "cvss_score": cvss, "kev": kev, "epss": epss,
                          "exploits": bool(exploits), "title": title, "description": desc}
    return vulns


_PRIO_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _cap(items: list[dict], limit: int | None = None) -> tuple[list[dict], frozenset[str]]:
    """Находки сверх предела (MAX_PKG_FINDINGS): остаются самые срочные, порядок не зависит от порядка движков
    (иначе граница гуляла бы от прогона к прогону). (находки, отпечатки отброшенных): отброшенные
    не записываются, но и не закрываются (findings.ingest over_limit) - их просто нет в этом прогоне."""
    limit = MAX_PKG_FINDINGS if limit is None else limit
    if len(items) <= limit:
        return items, frozenset()
    items = sorted(items, key=lambda it: (_PRIO_RANK.get(it["priority"], 9), _SEV_RANK.get(it["severity"], 9),
                                          it["rule_id"], it["location"]))
    return items[:limit], frozenset(findings.fingerprint(it["source"], it["rule_id"], it["location"])
                                    for it in items[limit:])


async def _write(db: AsyncSession, inp: _Input, out: _Output, *, gen: str, versions: dict[str, str],
                 started: float) -> dict | None:
    """Шаг 3, без commit. None - результат устарел, пока работали движки, и не записан."""
    latest = await db.scalar(select(func.max(HostSnapshot.id))
                             .where(HostSnapshot.asset_id == inp.asset_id, HostSnapshot.mode != "k8s"))
    if latest != inp.snap_id:
        log.info("asset %s: snapshot %s replaced by %s while matching, result dropped",
                 inp.asset_id, inp.snap_id, latest)
        return None
    cur = (await db.execute(select(HostMatch.snapshot_id, HostMatch.matched_at)
                            .where(HostMatch.asset_id == inp.asset_id).with_for_update())).first()
    if (tuple(cur) if cur else None) != inp.prev:
        log.info("asset %s: host_match changed while matching, result dropped", inp.asset_id)
        return None
    asset = await db.get(Asset, inp.asset_id)
    if asset is None:
        return None

    errors = inp.errors
    merged = out.merged
    every = merged + [m for r in out.images for m in r.merged]
    vulns = await _vulns(db, every)
    # сторонние сборки пакетов ОС без исправления от дистрибутива - по записи апстрима (app/match/thirdparty.py)
    upstream = await thirdparty.decide(db, every)
    for m in every:
        if (d := upstream.get((m.pkg_key, m.version, m.vuln_id))) is not None:
            thirdparty.apply(m, d)
    del every, upstream
    procs, ports = merge.exposed_names(inp.report)
    # решения Ubuntu по копиям компонента - до записи находок (app/match/ubuntu.py)
    bases = await ubuntu.decide(db, os_id=inp.os_id, os_version=inp.os_version, pkgs=inp.ubuntu_pkgs,
                                merged=merged) if inp.ubuntu_pkgs is not None else {}
    inp.ubuntu_pkgs = None
    items = [merge.finding(m, vulns.get(m.vuln_id), exposed=merge.is_exposed(m.name, procs, ports, m.type),
                           criticality=asset.criticality, display=m.name, basis=bases.get((m.pkg_key, m.vuln_id)))
             for m in merged]
    del bases
    if inp.windows:
        _windows_items(items, merged, vulns, inp, asset.criticality)

    job = await db.get(Job, inp.job_id) if inp.job_id else None
    if job is None:
        now = utcnow()
        job = Job(asset_id=asset.id, kind="collect", profile="passive", status="succeeded", requested_by="matcher",
                  started_at=now, finished_at=now, heartbeat_at=now, progress=100)
        db.add(job)
        await db.flush()
    # находки закрываются сами, только если отработали все движки: упавший
    # движок не должен «исправлять» то, что он просто не проверил. При пределе отброшенные находки
    # не «исправлены», их просто нет в этом прогоне: не закрываются только они (_cap). Раньше предел
    # выключал закрытие целиком, и у кластера со 100 образами не закрывалось ничего (рабочая панель, 11.12)
    items, over = _cap(items)
    dropped = len(over)
    coverage, unchecked = ([merge.SOURCE], ()) if not errors else ([], ())
    # Windows: движки смотрят разные места (MSRC - ОС windows:, Grype - программы windows-program:), ожидание
    # MSRC (продукт не сопоставляется, данных нет) не мешает закрывать находки программ, и наоборот
    if errors and inp.windows and set(errors) <= set(WINDOWS_PLACES):
        coverage, unchecked = [merge.SOURCE], tuple(p for e in sorted(errors) if (p := WINDOWS_PLACES[e]))
    unchecked += tuple(inp.unchecked)
    stats = await findings.ingest(db, job, items, coverage, sources=[merge.SOURCE], limit=MAX_PKG_FINDINGS,
                                  seen_every=SEEN_EVERY, over_limit=over, unchecked=unchecked)
    matched, needs_review = len(merged), sum(1 for it in items if it["needs_review"])
    del items, merged
    out.merged = []

    image_items: list[dict] = []
    vex = selfcheck_vex.load() if inp.mode == selfcheck.MODE else None
    for r in out.images:
        img = r.img
        panel_image = inp.mode == selfcheck.MODE and selfcheck.is_panel_image(img.image)
        os_index: dict | None = None
        for m in r.merged:
            it = merge.finding(m, vulns.get(m.vuln_id), exposed=_image_exposed(img.image, m.name, r.published),
                               criticality=asset.criticality, display=f"{m.name} ({img.image})")
            it["source"] = IMAGE_SOURCE
            it["location"] = f"{_image_place(img.image)}{m.pkg_key}"[:300]
            if panel_image and vex is not None and m.vuln_id.upper() in vex.ids:
                component = img.image.removeprefix(selfcheck.IMAGE_PREFIX)
                if os_index is None and m.type in selfcheck_vex.OS_TYPES:
                    os_index = _sbom_os_index(img.sbom)
                # VEX панели: «не затронуто» с обоснованием, находка видна, но не в задачах
                it["vex"] = selfcheck_vex.verdict(vex, component, [m.vuln_id], m.type, m.name, m.version, os_index)
            if panel_image:
                it["remediation"] = (
                    f"Update Kaskan: its component {img.image.removeprefix(selfcheck.IMAGE_PREFIX)} ships "
                    f"{m.name} {m.version}" + (f", fixed in {m.fix}." if m.fix else ", no fix from the vendor yet.")
                    + " Install a newer Kaskan release that ships the fix (docker compose pull, then"
                    " docker compose up -d); if there is none yet, report it to the Kaskan project.")
            else:
                it["remediation"] = (f"Rebuild or update the image {img.image}: it ships {m.name} {m.version}"
                                     + (f", fixed in {m.fix}." if m.fix else ", no fix from the vendor yet.")
                                     + " Then recreate the containers: " + ", ".join(img.containers[:5]) + ".")
            image_items.append(it)
    matched_images = len(image_items)
    image_items, image_over = _cap(image_items, MAX_IMAGE_FINDINGS)
    image_dropped = len(image_over)
    image_coverage = [IMAGE_SOURCE] if not out.image_errors else []
    # образ работает, но SBOM его в этом снимке нет (в очереди: не больше 15 SBOM за сбор, таймаут, ошибка
    # агента): движки его не проверяли, и его находки не «исправлены». Раньше они закрывались и снова
    # открывались со следующим SBOM - тысячи ложных «исправлено» за сбор (рабочая панель, 11.12)
    unchecked = tuple(_image_place(img.image) for img in inp.images if not img.has_sbom)
    image_findings = await findings.ingest(db, job, image_items, image_coverage, sources=[IMAGE_SOURCE],
                                           limit=MAX_IMAGE_FINDINGS, seen_every=SEEN_EVERY, unchecked=unchecked,
                                           over_limit=image_over)
    image_stats = {"images": len(inp.images), "matched": matched_images, "findings": image_findings,
                   "errors": out.image_errors}
    if unchecked:
        image_stats["unchecked"] = len(unchecked)
    if image_dropped:
        image_stats["dropped"], image_stats["limit"] = image_dropped, MAX_IMAGE_FINDINGS
        log.warning("asset %s: %s image findings over the limit %s are not stored", asset.id, image_dropped,
                    MAX_IMAGE_FINDINGS)
    all_errors = {**errors, **{f"image {k}": v for k, v in out.image_errors.items()}}
    # повтор по таймеру - только при сбое движка; на том же входе - все реже (_retry_due)
    retry = any(k not in inp.waiting for k in all_errors)
    same_input = inp.prev_inputs == inp.inputs and inp.prev_versions == versions
    retries = int(inp.prev_stats.get("retries") or 0) + 1 if retry and same_input and inp.prev_stats.get("retry") \
        else 0

    now = utcnow()
    summary = {
        "engines": out.counts, "errors": all_errors,
        "matched": matched, "findings": stats, "needs_review": needs_review,
        "image_stats": image_stats, "retry": retry, "retries": retries,
        # ожидание (нет SBOM, выпуск ОС грузится в OSV) - не сбой: карточка и оповещение его не считают
        "waiting": sorted(k for k in errors if k in inp.waiting),
    }
    if dropped:
        summary["dropped"], summary["limit"] = dropped, MAX_PKG_FINDINGS
        log.warning("asset %s: %s package findings over the limit %s are not stored", asset.id, dropped,
                    MAX_PKG_FINDINGS)
    # начало эпизода сбоя (app/match/health.py): переносится, пока движки падают подряд. У строки
    # прошлой версии без отметки - время ее сопоставления
    prev_issue = health.of_stats(inp.prev_stats, inp.prev[1] if inp.prev else None)
    if any(k not in inp.waiting for k in errors):
        since = prev_issue.since if prev_issue is not None and prev_issue.since is not None else now
        summary["failing_since"] = since.isoformat()
    if out.image_errors:
        since = prev_issue.images_since if prev_issue is not None and prev_issue.images_since is not None else now
        summary["images_failing_since"] = since.isoformat()
    values = dict(snapshot_id=inp.snap_id, osv_generation=gen, trivy_db=versions["trivy"], grype_db=versions["grype"],
                  matched_at=now, checked_at=now, duration_ms=int((time.monotonic() - started) * 1000),
                  stats=summary, inputs=inp.inputs,
                  error="; ".join(f"{k}: {v}" for k, v in all_errors.items())[:500])
    # большой кэш переписывается, только когда он изменился (_compute)
    if out.host_cache is not None:
        values["cache"] = {"host": out.host_cache, "images": out.image_cache, "fmt": CACHE_FMT}
    stmt = insert(HostMatch).values(asset_id=asset.id, **values)
    await db.execute(stmt.on_conflict_do_update(index_elements=[HostMatch.asset_id], set_=values))
    return summary


async def match_asset(factory, asset_id: int, snap_id: int, *, gen: str, force_external: bool,
                      may_skip: bool = False, vgen: str = "", ustate: str = "off",
                      mgen: str | None = None, pre: "Prefetch | None" = None) -> dict | None:
    """Сопоставление одного сервера: чтение, движки без транзакции, запись.

    None - сервер или снимок исчезли либо результат устарел, пока работали движки.
    {"skipped": ...} - вход не изменился, сопоставления не было.
    pre - Grype, посчитанный заранее на несколько объектов (prefetch); другой базой - не используется."""
    started = time.monotonic()
    versions = {"trivy": engines.db_version("trivy"), "grype": engines.db_version("grype")}
    if pre is not None and (not pre.db or pre.db != versions["grype"]):
        pre = None
    async with factory() as db:
        if mgen is None:
            mgen = await generation(db, MSRC_GENERATION)
        inp = await _read(db, asset_id, snap_id, versions=versions, force_external=force_external,
                          may_skip=may_skip, vgen=vgen, ustate=ustate, mgen=mgen, pre=pre)
        await db.rollback()  # только чтение; соединение возвращается в пул
    if inp is None:
        return None
    if isinstance(inp, _Same):
        async with factory() as db:
            # тот же вход: результат прошлого сопоставления верен и для нового снимка
            res = await db.execute(
                update(HostMatch)
                .where(HostMatch.asset_id == asset_id, HostMatch.snapshot_id == inp.prev[0],
                       HostMatch.matched_at == inp.prev[1])
                .values(snapshot_id=snap_id, checked_at=utcnow()))
            await db.commit()
        if not res.rowcount:
            return None
        return {"skipped": "input unchanged", "snapshot_id": snap_id}
    out = await _compute(inp, versions, force_external, pre)
    async with factory() as db:
        summary = await _write(db, inp, out, gen=gen, versions=versions, started=started)
        if summary is None:
            await db.rollback()
            return None
        await db.commit()
    return summary


IMAGE_SOURCE = "image"


def _windows_items(items: list[dict], merged: list[merge.Merged], vulns: dict[str, dict], inp: _Input,
                   criticality: str) -> None:
    """Находки ОС Windows (MSRC): CVSS из MSRC (если в общей базе его нет - и приоритет по нему), рекомендация
    «поставить накопительное обновление KB», ссылки MSRC и KB, «на разборе» при сборке Hotpatch. Находки программ
    по записям CNA (winapps.cna_match): откуда диапазон и ссылка на запись CVE."""
    for i, m in enumerate(merged):
        if m.type == winapps.TYPE and (note := inp.win_cna_notes.get((m.pkg_key, m.vuln_id))):
            # по записи CNA: откуда диапазон, ссылка на запись CVE
            items[i]["evidence"] = f"{items[i]['evidence']}; {note}"[:2000]
            items[i]["references"] = [f"https://www.cve.org/CVERecord?id={m.vuln_id}", *items[i]["references"]]
            continue
        if m.type not in (msrc.TYPE, msproducts.TYPE):
            continue
        key = (m.pkg_key, m.vuln_id)
        kb = inp.msrc_kbs.get(key, "")
        v = vulns.get(m.vuln_id)
        if m.cvss is not None and (v is None or v.get("cvss_score") is None):
            v = {**(v or {}), "cvss_score": m.cvss}
        it = merge.finding(m, v, exposed=False, criticality=criticality, display=m.name)
        it["cvss"] = m.cvss if m.cvss is not None else it["cvss"]
        if m.type == msproducts.TYPE:
            # продукт Microsoft: обновление продукта (SU Exchange, CU/GDR SQL Server, .NET), а не Windows Update
            it["remediation"] = msproducts.remediation(m.pkg_key, m.name, m.fix, kb)
            it["references"] = msproducts.references(m.vuln_id, kb)
            items[i] = it
            continue
        it["remediation"] = msrc.remediation(m.name, m.fix, kb)
        it["references"] = msrc.references(m.vuln_id, kb)
        if (note := inp.msrc_review.get(key)) is not None:
            it["needs_review"] = True
            it["evidence"] = f"{it['evidence']}; {note}"[:2000]
        items[i] = it


def _image_place(image: str) -> str:
    """Начало места находки образа: image:<образ>|<пакет>."""
    return f"image:{image}|"[:300]


def _sbom_os_index(sbom: bytes | None) -> dict:
    try:
        return selfcheck_vex.os_index(json.loads(gzip.decompress(sbom))) if sbom else {}
    except (OSError, ValueError, EOFError):
        return {}


def _image_exposed(image: str, pkg: str, published: bool) -> bool:
    """Пакет-служба образа (nginx в nginx:1.18) при опубликованных наружу портах."""
    if not published:
        return False
    repo = image.rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0]
    return bool(repo) and (pkg == repo or pkg.startswith(repo + "-") or repo.startswith(pkg))


def _retry_due(hm: HostMatch) -> bool:
    """После сбоя движка сервер пересопоставляется через 30 минут, при повторных сбоях на том же
    входе - вдвое реже, до RETRY_MAX. Ошибки без сбоя (нет SBOM, выпуск ОС грузится) по таймеру
    не повторяются: stats.retry = false."""
    stats = hm.stats or {}
    if not hm.error or not stats.get("retry", True):
        return False
    wait = min(RETRY_FIRST * 2 ** min(int(stats.get("retries") or 0), 10), RETRY_MAX)
    return utcnow() - hm.matched_at > wait


@dataclass
class Due:
    asset_id: int
    snap_id: int
    force: bool  # перезапустить Grype и Trivy, даже если их вход и базы прежние (объект новый)
    reason: str  # new | dbs | osv | rules | vulns | ubuntu | msrc | snapshot | retry | refresh


async def due_assets(db: AsyncSession, gen: str, vgen: str = "", ustate: str = "off", mgen: str = "") -> list[Due]:
    """Объекты, которым нужно сопоставление, и почему."""
    latest = (
        select(HostSnapshot.asset_id, func.max(HostSnapshot.id).label("snap_id"))
        .where(HostSnapshot.mode != "k8s")  # снимки кластеров сопоставлять нечем
        .group_by(HostSnapshot.asset_id).subquery()
    )
    rows = (await db.execute(
        select(latest.c.asset_id, latest.c.snap_id, HostMatch)
        .outerjoin(HostMatch, HostMatch.asset_id == latest.c.asset_id)
    )).all()
    versions = {"trivy": engines.db_version("trivy"), "grype": engines.db_version("grype")}
    rules = rules_version()
    now = utcnow()
    out = []
    for asset_id, snap_id, hm in rows:
        if hm is None:
            out.append(Due(asset_id, snap_id, True, "new"))
        elif hm.trivy_db != versions["trivy"] or hm.grype_db != versions["grype"]:
            # перезапуск - только движка, чья база сменилась (_read, _compute): не force
            out.append(Due(asset_id, snap_id, False, "dbs"))
        elif hm.osv_generation != gen:
            out.append(Due(asset_id, snap_id, False, "osv"))
        elif (hm.inputs or {}).get("rules") != rules:
            out.append(Due(asset_id, snap_id, False, "rules"))
        elif (hm.inputs or {}).get("vulns", "") != vgen:
            # KEV или порог EPSS: без движков, у всех объектов (см. app/feeds/store.py VULNS_GENERATION)
            out.append(Due(asset_id, snap_id, False, "vulns"))
        elif (hm.inputs or {}).get("ubuntu", "off") != ustate:
            # VEX Canonical или переключатель решений Ubuntu: без движков (app/match/ubuntu.py)
            out.append(Due(asset_id, snap_id, False, "ubuntu"))
        elif "msrc" in (hm.inputs or {}) and hm.inputs["msrc"] != mgen:
            # исправления Microsoft изменились: серверы Windows (ключ msrc есть только у них), без Grype
            out.append(Due(asset_id, snap_id, False, "msrc"))
        elif hm.snapshot_id != snap_id:
            # новый снимок: если вход тот же, прогона не будет (_Same)
            out.append(Due(asset_id, snap_id, False, "snapshot"))
        elif _retry_due(hm):
            out.append(Due(asset_id, snap_id, False, "retry"))
        elif now - hm.matched_at > REFRESH:
            out.append(Due(asset_id, snap_id, False, "refresh"))
    return out


@contextlib.asynccontextmanager
async def asset_lock(engine: AsyncEngine, asset_id: int) -> AsyncIterator[bool]:
    """Сессионный advisory lock на сервер на отдельном соединении в autocommit.

    Соединение все время простаивает вне транзакции и горизонт VACUUM не держит.
    Если снять замок не удалось, соединение закрывается: вместе с ним уходит и замок."""
    async with engine.connect() as conn:
        conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
        got = bool(await conn.scalar(text("SELECT pg_try_advisory_lock(:k, :a)"), {"k": LOCK_ID, "a": asset_id}))
        try:
            yield got
        finally:
            if got:
                try:
                    await conn.execute(text("SELECT pg_advisory_unlock(:k, :a)"), {"k": LOCK_ID, "a": asset_id})
                except Exception:  # noqa: BLE001
                    await conn.invalidate()


async def tick(factory) -> int:
    """Один проход: сопоставляет все серверы, которым это нужно, по одному.

    Блокировка - на сервер: два экземпляра matcher не возьмут один сервер одновременно,
    занятый сервер пропускается до следующего прохода. Возвращает число сопоставленных
    (объекты с прежним входом не считаются)."""
    done = 0
    async with factory() as db:
        gen = await generation(db)
        vgen = await generation(db, VULNS_GENERATION)
        ustate = await ubuntu.state(db, await generation(db, UBUNTU_GENERATION))
        mgen = await generation(db, MSRC_GENERATION)
        todo = await due_assets(db, gen, vgen, ustate, mgen)
        await db.commit()
    engine = factory.kw["bind"]
    versions = {"trivy": engines.db_version("trivy"), "grype": engines.db_version("grype")}
    start = 0
    while start < len(todo):
        # Grype для порции очереди - общими запусками (prefetch); сбой - объекты считают сами
        try:
            pre, n = await prefetch(factory, todo[start:], versions)
        except Exception:  # noqa: BLE001
            log.exception("grype prefetch failed")
            pre, n = None, len(todo) - start
        for due in todo[start:start + n]:
            done += await _tick_one(factory, engine, due, gen=gen, vgen=vgen, ustate=ustate, mgen=mgen, pre=pre)
        start += n
    return done


async def _tick_one(factory, engine, due: Due, *, gen: str, vgen: str, ustate: str, mgen: str,
                    pre: Prefetch | None) -> int:
    async with asset_lock(engine, due.asset_id) as got:
        if not got:
            return 0
        try:
            res = await match_asset(factory, due.asset_id, due.snap_id, gen=gen, force_external=due.force,
                                    may_skip=due.reason == "snapshot", vgen=vgen, ustate=ustate, mgen=mgen,
                                    pre=pre)
        except Exception:  # noqa: BLE001
            log.exception("match failed for asset %s", due.asset_id)
            return 0
    if res is None:
        return 0
    if "skipped" in res:
        log.info("asset %s: snapshot %s has the same input, match skipped", due.asset_id, due.snap_id)
        return 0
    log.info("asset %s (%s): %s", due.asset_id, due.reason, res)
    return 1


async def main(interval: float = 5) -> None:
    from app.config import get_settings
    from app.db import create_engine_and_factory

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    from app import panel_errors
    from app.match import ci as ci_checks
    from app.match import services

    engine, factory = create_engine_and_factory(get_settings().db_url, "matcher")
    panel_errors.install(factory, "matcher")
    svc_state: dict = {}  # ретро-сопоставление служб: когда кандидатов не было (services.tick)
    try:
        # каждый шаг сам по себе: сбой одного (например, сопоставления служб) не останавливает остальные
        steps = (("ci", ci_checks.tick),  # проверки из CI ждут ответа - они первыми
                 # службы внешних сканов: короткий SBOM на десяток CPE, ретро-сопоставление при смене базы
                 ("services", lambda f: services.tick(f, svc_state)),
                 ("snapshots", tick))
        while True:
            for name, step in steps:
                try:
                    await step(factory)
                except Exception:  # noqa: BLE001
                    log.exception("matcher %s tick failed", name)
            await asyncio.sleep(interval)
    finally:
        await engine.dispose()
