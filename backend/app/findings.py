"""Приём находок от сканера и их жизненный цикл.

- Отпечаток = sha256(источник | правило | место). Повторный скан той же
  проблемы обновляет last_seen_at, новых строк не плодит.
- Исправленная (fixed) находка, найденная снова, открывается заново (reopened).
- Открытая находка, которой нет в результате, закрывается как fixed, но
  только если ее источник есть в coverage этого скана: упавший инструмент
  не должен «исправлять» то, что он просто не проверил.
- accepted и false_positive сканом не меняются: это решение человека. open, поставленный человеком поверх
  автоматического «не затронуто» (status_by - пользователь), тоже: следующий прогон его не перетирает.
  Срок принятого риска истекает сам (maintenance), находка снова открыта.
- У уязвимости пакета появилась версия исправления (fix_version была пустой) - срок считается
  от этого момента (fix_seen_at), а не от первого обнаружения, и пишется событие fix_available
  («Вышло исправление», alerts.fix_available).
- not_affected ставит VEX (app/selfcheck/vex.py, только объект панели): находка с полем vex
  сразу получает этот статус с обоснованием, без оповещения; пропало заявление - снова open.
- not_affected ставит и решение Ubuntu (app/match/ubuntu.py): basis.resolved - все копии компонента
  исправлены в ревизии Ubuntu или не затронуты по Canonical. Основание лежит в basis и считается
  заново при каждом сопоставлении: откат пакета, отзыв бюллетеня или выключенное правило - находка
  снова open с событием и причиной. Пока основание то же, событий не прибавляется. Решение
  человека (accepted, false_positive) не трогается, basis у такой находки только для показа.
- not_affected ставит и запись апстрима для сторонней сборки пакета ОС (app/match/thirdparty.py, поле upstream):
  nginx 1.30.9-1~noble из nginx.org, по записи CNA версия 1.30.9 не затронута. Как и решение Ubuntu, считается
  заново при каждом сопоставлении: пропало основание - находка снова open с событием.
- not_affected ставит и оператор: «исправлено поставщиком» с доказательством (app/vendor_fix.py,
  status_by - оператор, доказательство и копии компонента в decision). Решение держится, пока копии
  компонента те же (версия deb-владельца, пути); другая версия, исчезнувшая или новая копия - снова
  open с событием и причиной. Решения Ubuntu и VEX его не перебивают.
- Не проверенные прогоном места (unchecked) не закрываются. Место может быть не проверено целиком (все
  источники: порт без ответа HTTP) или только одним источником, а внутри него - отдельными правилами
  (unchecked_by: шаблоны nuclei network, которые на порту упали по сети). Так неполный проход одного
  инструмента не держит открытыми находки других источников на том же месте (parse_unchecked).
- Находки на порту, которого этот скан не проверял, тоже не закрываются (port_scope): глубокий скан нашел службу на
  порту 31337, следующий стандартный проверяет ~1200 портов - раньше ее находки закрывались как исправленные и
  открывались снова на следующем глубоком; так же порты, до которых скан портов не дошел по времени.
"""

import hashlib
import ipaddress
import logging
import re
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app import alerts, exposure, vendor_fix
from app.models import Finding, FindingEvent, Job
from app.sessions import utcnow

log = logging.getLogger("kaskan.findings")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
MAX_PER_JOB = 2000
NOT_AFFECTED = "not_affected"
VEX_USER = "VEX"
UBUNTU_USER = "Ubuntu"  # app/match/ubuntu.USER
UPSTREAM_USER = "CNA"  # app/match/thirdparty.USER
AUTO_USERS = ("", VEX_USER, UBUNTU_USER, UPSTREAM_USER)


def human_open(status: str, status_by: str) -> bool:
    """Находку открыл человек (вернул open поверх «не затронуто» VEX, Ubuntu или CNA): автоматическое «не затронуто»
    ее больше не закрывает, иначе следующий прогон молча перетирал решение человека."""
    return status == "open" and status_by not in AUTO_USERS


class FindingIn(BaseModel):
    source: str = Field(min_length=1, max_length=32)
    rule_id: str = Field(min_length=1, max_length=160)
    title: str = Field(min_length=1, max_length=300)
    severity: Literal["critical", "high", "medium", "low", "info"]
    location: str = Field(default="", max_length=300)
    evidence: str = Field(default="", max_length=2000)
    description: str = Field(default="", max_length=4000)
    remediation: str = Field(default="", max_length=4000)
    cves: list[str] = Field(default_factory=list, max_length=20)
    cvss: float | None = Field(default=None, ge=0, le=10)
    references: list[str] = Field(default_factory=list, max_length=10)
    # уязвимости пакетов (этап 5)
    priority: Literal["", "P1", "P2", "P3", "P4"] = ""
    package: str = Field(default="", max_length=200)
    package_version: str = Field(default="", max_length=200)
    fix_version: str = Field(default="", max_length=200)
    engines: list[str] = Field(default_factory=list, max_length=5)
    needs_review: bool = False
    exposed: bool = False
    # без исправления: статус поставщика (affected | wont_fix | deferred | eol), merge.finding;
    # third_party - сторонняя сборка пакета ОС, решение дистрибутива не применимо (app/match/thirdparty.py)
    fix_state: Literal["", "affected", "wont_fix", "deferred", "eol", "third_party"] = ""
    # обоснование VEX «не затронуто» (app/selfcheck/vex.py): находка получает статус not_affected
    vex: str = Field(default="", max_length=1000)
    # основание решения Ubuntu (app/match/ubuntu.py): resolved - статус not_affected, note - объяснение
    basis: dict | None = None
    # сторонняя сборка пакета ОС, апстрим не затронут (app/match/thirdparty.py): статус not_affected, пояснение
    upstream: str = Field(default="", max_length=1000)

    @property
    def auto(self) -> tuple[str, str]:
        """(кто, обоснование) автоматического «не затронуто»: VEX панели, решение Ubuntu или запись апстрима
        для сторонней сборки; ("", "") - нет."""
        if self.vex:
            return VEX_USER, self.vex
        if self.basis and self.basis.get("resolved"):
            return UBUNTU_USER, str(self.basis.get("note") or "Ubuntu: fixed or not affected")[:1000]
        if self.upstream:
            return UPSTREAM_USER, self.upstream
        return "", ""


# Срок устранения по приоритету, от первого обнаружения. P4 - «по плану».
SLA = {"P1": timedelta(hours=48), "P2": timedelta(days=7), "P3": timedelta(days=30)}


def due_for(priority: str, first_seen: datetime) -> datetime | None:
    return first_seen + SLA[priority] if priority in SLA else None


PACKAGE_SOURCES = ("pkg", "image")


def fingerprint(source: str, rule_id: str, location: str) -> str:
    return hashlib.sha256(f"{source}|{rule_id}|{location}".encode()).hexdigest()


def _event(db: AsyncSession, finding_id: int, kind: str, *, user: str = "", note: str = "",
           job_id: int | None = None) -> None:
    db.add(FindingEvent(finding_id=finding_id, kind=kind, username=user[:64], note=note[:1000], job_id=job_id))


# Поля, которые прием переписывает из результата. Длинные тексты сравниваются по md5 из базы:
# на объекте с 20 000 находок их не нужно держать в памяти, чтобы понять, что ничего не изменилось.
_FIELDS = ("title", "severity", "evidence", "description", "remediation", "cves", "cvss", "references",
           "priority", "package", "package_version", "fix_version", "engines", "needs_review", "exposed",
           "fix_state", "basis")
_HASHED = ("title", "evidence", "description", "remediation")
_LOCK_CHUNK = 5000


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8", "surrogatepass"), usedforsecurity=False).hexdigest()


def _same(row, it: FindingIn, fields: dict, job_id: int, seen_before: datetime | None) -> bool:
    """Строка из базы (без длинных текстов) уже совпадает с результатом: писать нечего.

    Повторяет условия записи в ingest. Ошибка в сторону «не совпадает» безопасна: такая строка
    просто проходит обычный путь с блокировкой. Решение «исправлено поставщиком», которое
    больше не держится, сюда не попадает (ingest проверяет копии до вызова)."""
    by, note = it.auto
    if row.status == "fixed" or (note and row.status == "open" and not human_open(row.status, row.status_by)):
        return False
    manual = row.decision is not None and row.status == NOT_AFFECTED
    if row.status == NOT_AFFECTED and not manual and (not note or row.status_note != note or row.status_by != by):
        return False
    if row.last_job_id != job_id and (seen_before is None or row.last_seen_at <= seen_before):
        return False
    for k in _FIELDS:
        if k in _HASHED:
            if getattr(row, f"{k}_md5") != _md5(fields[k]):
                return False
        elif getattr(row, k) != fields[k]:
            return False
    anchor = row.fix_seen_at if (row.fix_seen_at is not None and it.fix_version) else row.first_seen_at
    return due_for(it.priority, anchor) == row.due_at


async def _relocate(db: AsyncSession, job: Job, wanted: set[str], sources: list[str] | None,
                    moved: Callable[[str], str | None], now: datetime) -> dict:
    """Находки, место которых сменилось (адрес CDN -> имя сайта, app/cdn_place.py), переезжают на новое место:
    та же строка с историей и сроком, событие moved. Переезжает только находка, которую этот прогон нашел
    снова на новом месте (wanted - отпечатки прогона). Вторая копия той же находки (другой адрес того же
    набора CDN) закрывается с пояснением; решения человека (accepted, false_positive) не трогаются."""
    query = select(Finding.id, Finding.fingerprint, Finding.source, Finding.rule_id, Finding.location,
                   Finding.status).where(Finding.asset_id == job.asset_id)
    if sources is not None:
        query = query.where(Finding.source.in_(sources))
    rows = (await db.execute(query)).all()
    present = {r.fingerprint for r in rows}
    taken: set[str] = set()
    out = {"moved": 0, "merged": 0}
    # открытые раньше закрытых и старые раньше новых: переезжает самая давняя открытая копия
    for r in sorted(rows, key=lambda r: (r.status not in ("open", NOT_AFFECTED), r.id)):
        if r.status == "fixed":
            continue
        new = moved(r.location)
        if not new or new == r.location:
            continue
        nfp = fingerprint(r.source, r.rule_id, new)
        if nfp not in wanted:
            continue
        if nfp in present or nfp in taken:
            if r.status in ("open", NOT_AFFECTED):
                await db.execute(update(Finding).where(Finding.id == r.id)
                                 .values(status="fixed", fixed_at=now, decision=None))
                _event(db, r.id, "fixed", job_id=job.id, note=f"merged: the same finding is now at {new}"[:1000])
                out["merged"] += 1
            continue
        taken.add(nfp)
        await db.execute(update(Finding).where(Finding.id == r.id).values(fingerprint=nfp, location=new))
        _event(db, r.id, "moved", job_id=job.id, note=f"{r.location} -> {new}"[:1000])
        out["moved"] += 1
    return out


# Не проверено источником: (источник, начало места, начала правил). Пустые правила - все правила источника на месте.
# Правило совпадает, если rule_id равен началу или продолжает его после «:» (nuclei.exposed-redis -
# nuclei.exposed-redis и nuclei.exposed-redis:<matcher>).
UncheckedBy = tuple[str, str, tuple[str, ...]]
MAX_UNCHECKED = 2000  # мест (и записей по источнику) из итога сканера
MAX_UNCHECKED_RULES = 500  # правил в одной записи по источнику; больше - вся запись без правил (все правила)


def _place(value: object) -> str | None:
    return value[:300] if isinstance(value, str) and value.strip() else None


def parse_unchecked(result: dict) -> tuple[tuple[str, ...], tuple[UncheckedBy, ...]]:
    """Не проверенные места из итога сканера: (для всех источников, по источникам).

    Два формата, оба понятны:
    - старый: result["unchecked"] - список начал мест, не проверенных ни одним источником;
    - после 1.1.0: result["unchecked_by"] = {"all": [места], "sources": [{"source", "place", "rules"?}]}. Если поле
      есть, unchecked не читается: там сканер оставляет объединение всех мест для бэкенда 1.1.0 и раньше.
    Запись по источнику без правил или с испорченными правилами держит все находки источника на месте;
    без понятного источника - все находки места (лишний раз не закрыть надежнее, чем закрыть ложно)."""
    scoped = result.get("unchecked_by")
    if not isinstance(scoped, dict):
        raw = result.get("unchecked") if isinstance(result.get("unchecked"), list) else []
        return tuple(dict.fromkeys(p for u in raw[:MAX_UNCHECKED] if (p := _place(u)))), ()
    raw_all = scoped.get("all") if isinstance(scoped.get("all"), list) else []
    every = [p for u in raw_all[:MAX_UNCHECKED] if (p := _place(u))]
    by: list[UncheckedBy] = []
    raw_by = scoped.get("sources") if isinstance(scoped.get("sources"), list) else []
    for e in raw_by[:MAX_UNCHECKED]:
        if not isinstance(e, dict) or (place := _place(e.get("place"))) is None:
            continue
        source = e.get("source")
        if not isinstance(source, str) or not source.strip() or len(source) > 64:
            every.append(place)
            continue
        rules = e.get("rules")
        ok = (isinstance(rules, list) and len(rules) <= MAX_UNCHECKED_RULES
              and all(isinstance(r, str) and 0 < len(r.strip()) and len(r) <= 300 for r in rules))
        by.append((source, place, tuple(dict.fromkeys(rules)) if ok else ()))
    return tuple(dict.fromkeys(every)), tuple(dict.fromkeys(by))


def _held_by(unchecked_by: tuple[UncheckedBy, ...] | list[UncheckedBy]) -> Callable[[str, str, str], bool]:
    """Проверка «не проверено источником» для (источник, правило, место)."""
    index: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    for source, place, rules in unchecked_by:
        index.setdefault(source, []).append((place, rules))

    def held(source: str, rule_id: str, location: str) -> bool:
        for place, rules in index.get(source, ()):
            if location.startswith(place) and (
                    not rules or any(rule_id == r or rule_id.startswith(r + ":") for r in rules)):
                return True
        return False

    return held


# место находки с портом: «192.0.2.1:443», «[2001:db8::1]:443», «site.example:443», «https://192.0.2.1:8443/.env»
_LOC_URL = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.-]{0,15})://(?P<host>\[[0-9a-f:.]{2,45}\]|[^/:?#\[\]\s]{1,253})"
                      r"(?::(?P<port>\d{1,5}))?(?:[/?#]|$)", re.I)
_LOC_PORT = re.compile(r"^(?P<host>\[[0-9a-f:.]{2,45}\]|[^/:?#\[\]\s]{1,253}):(?P<port>\d{1,5})(?:[/?#]|$)", re.I)
_DEFAULT_PORT = {"http": 80, "https": 443}


def _norm_host(host: str) -> str:
    host = host.strip("[]").lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host


def location_port(location: str) -> tuple[str, int] | None:
    """(хост, порт) места находки или None, если порта в месте нет (зона DNS, имя домена)."""
    if m := _LOC_URL.match(location):
        port = int(m.group("port")) if m.group("port") else _DEFAULT_PORT.get(m.group("scheme").lower())
    elif m := _LOC_PORT.match(location):
        port = int(m.group("port"))
    else:
        return None
    return (_norm_host(m.group("host")), port) if port and 0 < port < 65536 else None


def port_scope(result: dict, ips: list[str], names: list[str]) -> Callable[[str], bool] | None:
    """Проверка «порт места не сканировался этим прогоном» для findings.ingest(unscanned=...). Только для мест на
    адресах задачи (ips) и именах объекта (names): находки на чужих хостах (политика MTA-STS, бакет) к скану портов
    не относятся. Порты - result["scanned_ports"] (общие для всех адресов), по адресу - result["scanned_by_ip"],
    если адреса проверены по-разному (глубокий скан: все порты только на первых адресах); для места на имени - порт,
    проверенный хоть на одном адресе. None - скана портов в итоге нет."""
    common = exposure.port_set(result.get("scanned_ports"))
    if common is None:
        return None
    by_ip: dict[str, set[int]] = {}
    raw = result.get("scanned_by_ip")
    if isinstance(raw, dict):
        for ip, ports in list(raw.items())[:256]:
            got = exposure.port_set(ports)
            if isinstance(ip, str) and got is not None:
                by_ip[_norm_host(ip)] = got
    union = common.union(*by_ip.values())
    own_ips = {_norm_host(str(ip)) for ip in ips}
    own_names = {_norm_host(n) for n in names if n}

    def unscanned(location: str) -> bool:
        hit = location_port(location)
        if hit is None:
            return False
        host, port = hit
        if host in own_ips:
            return port not in by_ip.get(host, common)
        return host in own_names and port not in union

    return unscanned


async def ingest(db: AsyncSession, job: Job, raw_items: list, coverage: list[str], *,
                 sources: list[str] | None = None, limit: int = MAX_PER_JOB,
                 seen_every: timedelta | None = None, unchecked: tuple[str, ...] = (),
                 unchecked_by: tuple[UncheckedBy, ...] = (),
                 unscanned: Callable[[str], bool] | None = None,
                 over_limit: frozenset[str] = frozenset(),
                 moved: Callable[[str], str | None] | None = None,
                 gone_note: Callable[[Finding], str | None] | None = None) -> dict:
    """Без commit. Возвращает счетчики new/updated/reopened/fixed/invalid и changed.

    sources - какие источники вообще касаются этого прогона: находки других
    источников не трогаются (сопоставление пакетов не видит находок сканов).

    unchecked - начала мест (location), которые этот прогон не проверял, хотя источник покрыт:
    их открытые находки не закрываются (образ, SBOM которого еще в очереди или не собрался).
    unchecked_by - то же для одного источника и, если правила заданы, только для этих правил (parse_unchecked):
    шаблон nuclei network упал на порту - не закрываются только его находки там, а не находки всех источников.
    unscanned - место на порту, которого прогон не сканировал (port_scope): его находки не закрываются.

    over_limit - отпечатки находок, которые прогон нашел, но не записал (сверх предела matcher):
    они не закрываются, остальные закрываются как обычно.

    moved - новое место для старого (или None): находка, которая раньше лежала на другом месте, а этот прогон
    нашел ее на новом, переезжает, а не закрывается и открывается заново (_relocate, app/cdn_place.py).

    gone_note - почему закрылась находка, которой нет в результате (None - «не найдена сканом»): версия службы
    от агента сервера, CVE ведут находки пакета дистрибутива (app/match/services.py).

    updated - сколько известных находок подтверждено («подтверждено» в интерфейсе), changed -
    сколько строк уже известных находок на самом деле переписано. Неизменная находка не
    блокируется и не переписывается: строки объекта сначала читаются без блокировки и
    сравниваются с результатом, блокируются (FOR UPDATE) и пишутся только те, где есть что менять.

    seen_every - last_seen_at двигается не чаще этого шага (matcher: иначе каждый новый снимок
    сервера с 20 000 находок переписывал бы все строки ради одного времени)."""
    now = utcnow()
    seen_before = now - seen_every if seen_every else None
    stats = {"new": 0, "updated": 0, "reopened": 0, "fixed": 0, "invalid": 0, "changed": 0}
    prepared: list[tuple[FindingIn, str, dict]] = []
    seen: set[str] = set()
    for raw in raw_items[:limit]:
        try:
            item = FindingIn.model_validate(raw)
        except ValidationError:
            stats["invalid"] += 1
            continue
        # ссылки - только http(s), CVE - только в каноническом виде
        item.references = [r for r in item.references if r.startswith(("https://", "http://"))][:10]
        item.cves = [c.upper() for c in item.cves if c.upper().startswith("CVE-")][:20]
        fp = fingerprint(item.source, item.rule_id, item.location)
        if fp in seen:
            continue
        seen.add(fp)
        prepared.append((item, fp, {k: getattr(item, k) for k in _FIELDS}))
    seen |= over_limit  # найдены, но не записаны: не «исправлены»
    # то же - элементы сверх limit: прогон их нашел, а закрыть их как «исправленные» значило бы потерять
    # открытые находки при каждом большом прогоне (и открыть заново при следующем меньшем)
    for raw in raw_items[limit:]:
        if isinstance(raw, dict):
            src, rule, loc = raw.get("source"), raw.get("rule_id"), raw.get("location", "")
            if isinstance(src, str) and isinstance(rule, str) and isinstance(loc, str):
                seen.add(fingerprint(src, rule, loc))
    if moved is not None:
        relocated = await _relocate(db, job, {fp for _, fp, _ in prepared}, sources, moved, now)
        if relocated["moved"] or relocated["merged"]:
            stats.update(relocated)

    # шаг 1: строки объекта без блокировки и без длинных текстов
    cols = [Finding.id, Finding.fingerprint, Finding.status, Finding.source, Finding.status_note, Finding.status_by,
            Finding.last_job_id, Finding.last_seen_at, Finding.first_seen_at, Finding.fix_seen_at, Finding.due_at,
            Finding.location, Finding.decision, Finding.rule_id,
            *[getattr(Finding, k) for k in _FIELDS if k not in _HASHED],
            *[func.md5(getattr(Finding, k)).label(f"{k}_md5") for k in _HASHED]]
    query = select(*cols).where(Finding.asset_id == job.asset_id)
    if sources is not None:
        query = query.where(Finding.source.in_(sources))
    light = {r.fingerprint: r for r in (await db.execute(query)).all()}
    covered = set(coverage)
    held_by = _held_by(unchecked_by)

    def held(r) -> bool:
        return (r.location.startswith(unchecked) or held_by(r.source, r.rule_id, r.location)
                or (unscanned is not None and unscanned(r.location)))
    # решения «исправлено поставщиком»: копии компонента сейчас против копий на момент решения
    decided = {fp: r for fp, r in light.items() if r.decision is not None and r.status == NOT_AFFECTED}
    revoke: dict[str, str] = {}
    if decided:
        now_copies = await vendor_fix.copies(db, job.asset_id, {r.location for r in decided.values()})
        for fp, r in decided.items():
            if why := vendor_fix.drift(r.decision, now_copies.get(r.location) or []):
                revoke[fp] = why
    dirty: list[int] = []
    same: set[str] = set()
    for it, fp, fields in prepared:
        row = light.get(fp)
        if row is None:
            continue
        if fp not in revoke and _same(row, it, fields, job.id, seen_before):
            same.add(fp)
        else:
            dirty.append(row.id)
    # не найдены этим прогоном: закроются, если источник отработал
    dirty += [r.id for fp, r in light.items()
              if fp not in seen and r.status in ("open", NOT_AFFECTED) and r.source in covered
              and not held(r)]
    del light

    # шаг 2: блокировка и запись только строк, где есть что менять; один порядок блокировок у всех
    existing: dict[str, Finding] = {}
    dirty.sort()
    for i in range(0, len(dirty), _LOCK_CHUNK):
        part = dirty[i:i + _LOCK_CHUNK]
        for f in (await db.scalars(select(Finding).where(Finding.id.in_(part))
                                   .order_by(Finding.id).with_for_update())).all():
            existing[f.fingerprint] = f
    new_rows: list[Finding] = []
    reopened_rows: list[Finding] = []
    fix_rows: list[Finding] = []  # открытые уязвимости пакетов, у которых только что появилось исправление
    touched: list[Finding] = []
    for it, fp, fields in prepared:
        if fp in same:
            stats["updated"] += 1
            continue
        f = existing.get(fp)
        if f is None:
            by, note = it.auto
            f = Finding(asset_id=job.asset_id, fingerprint=fp, source=it.source, rule_id=it.rule_id,
                        location=it.location, status=NOT_AFFECTED if note else "open", first_seen_at=now,
                        last_seen_at=now, last_job_id=job.id, due_at=due_for(it.priority, now),
                        status_by=by, status_note=note, **fields)
            db.add(f)
            new_rows.append(f)
            stats["new"] += 1
            continue
        touched.append(f)
        appeared = bool(it.fix_version) and not f.fix_version and f.source in PACKAGE_SOURCES
        for k, v in fields.items():
            setattr(f, k, v)
        if appeared and f.fix_seen_at is None:
            # исправления ждали: срок - от его выхода (повторное мигание движков срок не сдвигает)
            f.fix_seen_at = now
            if f.status == "open":
                fix_rows.append(f)
        # приоритет мог измениться (CVE попала в KEV) - срок пересчитывается от первого обнаружения
        # или от выхода исправления
        anchor = f.fix_seen_at if (f.fix_seen_at is not None and it.fix_version) else f.first_seen_at
        f.due_at = due_for(it.priority, anchor)
        # Повторное сопоставление того же снимка (обновилась база OSV, Trivy или Grype) - не новое
        # наблюдение сервера: last_seen_at не двигаем, и неизменная находка не переписывается.
        # Раньше каждое такое сопоставление (несколько раз в сутки) переписывало все строки
        # находок сервера, и таблица findings раздувалась мертвыми версиями строк.
        # seen_every: время последнего наблюдения - с точностью до шага
        moved = f.last_job_id != job.id and (seen_before is None or f.last_seen_at <= seen_before)
        if moved or f.status == "fixed":
            f.last_seen_at, f.last_job_id = now, job.id
        by, note = it.auto
        if f.decision is not None and f.status == NOT_AFFECTED:
            if fp not in revoke:
                # «исправлено поставщиком» держится: та же сборка, решение Ubuntu или VEX его не меняет
                stats["updated"] += 1
                continue
            # сборка компонента другая: решение снимается, находка снова open (или решение Ubuntu)
            # снимает скан, а не оператор: событие без автора, причина - в note
            _event(db, f.id, f"status:{NOT_AFFECTED}->open", note=vendor_fix.revoke_note(revoke[fp]), job_id=job.id)
            f.status, f.status_by, f.status_note, f.decision = "open", "", "", None
            if not note:
                reopened_rows.append(f)
                stats["reopened"] += 1
                continue
        if note and human_open(f.status, f.status_by):
            stats["updated"] += 1  # человек вернул open: решение держится
        elif note and f.status in ("open", "fixed"):
            # VEX или Ubuntu: «не затронуто» с обоснованием; решение человека (accepted, false_positive) не трогаем
            _event(db, f.id, f"status:{f.status}->{NOT_AFFECTED}", user=by, note=note, job_id=job.id)
            f.status, f.fixed_at, f.status_by, f.status_note = NOT_AFFECTED, None, by, note
            stats["updated"] += 1
        elif f.status == NOT_AFFECTED and not note:
            # заявление убрали из VEX, основание Ubuntu пропало (откат пакета, отзыв бюллетеня,
            # правило выключено) - находка снова открыта, причина - в истории
            who = f.status_by or VEX_USER
            why = ("no VEX statement any more" if who == VEX_USER
                   else "upstream no longer says not affected" + (f": {it.evidence}" if it.evidence else "")
                   if who == UPSTREAM_USER
                   else f"no Ubuntu basis any more: {it.basis['note']}" if it.basis and it.basis.get("note")
                   else "no Ubuntu basis any more")
            f.status, f.status_by, f.status_note = "open", "", ""
            _event(db, f.id, f"status:{NOT_AFFECTED}->open", user=who, note=why, job_id=job.id)
            reopened_rows.append(f)
            stats["reopened"] += 1
        elif f.status == NOT_AFFECTED:
            if f.status_by != by:
                _event(db, f.id, f"status:{NOT_AFFECTED}->{NOT_AFFECTED}", user=by, note=note, job_id=job.id)
            f.status_note, f.status_by = note, by
            stats["updated"] += 1
        elif f.status == "fixed":
            f.status, f.fixed_at = "open", None
            _event(db, f.id, "reopened", job_id=job.id)
            reopened_rows.append(f)
            stats["reopened"] += 1
        else:
            stats["updated"] += 1

    for fp, f in existing.items():
        # not_affected по VEX или Ubuntu тоже закрывается: пакета с уязвимостью больше нет
        if (fp not in seen and f.status in ("open", NOT_AFFECTED) and f.source in covered
                and not held(f)):
            gone = ((gone_note(f) if gone_note is not None else None) or "not found by the scan") + (
                "; vendor fix decision dropped" if f.decision is not None else "")
            f.status, f.fixed_at, f.decision = "fixed", now, None
            _event(db, f.id, "fixed", job_id=job.id, note=gone)
            stats["fixed"] += 1
            touched.append(f)
    stats["changed"] = sum(1 for f in touched if db.is_modified(f))

    await db.flush()
    for f in new_rows:
        _event(db, f.id, "opened", job_id=job.id)
        if f.status == NOT_AFFECTED:
            _event(db, f.id, f"status:open->{NOT_AFFECTED}", user=f.status_by, note=f.status_note, job_id=job.id)
    # «не затронуто» - не повод для оповещения
    await alerts.from_findings(db, job.asset_id, [f for f in new_rows if f.status == "open"], reopened_rows)
    await alerts.fix_available(db, job.asset_id, [f for f in fix_rows if f.status == "open"])
    return stats


async def expire_acceptances(db: AsyncSession, now: datetime) -> int:
    """Срок принятого риска вышел - находка снова открыта. Без commit."""
    rows = (await db.scalars(
        select(Finding).where(Finding.status == "accepted", Finding.accepted_until.is_not(None),
                              Finding.accepted_until < now)
    )).all()
    for f in rows:
        _event(db, f.id, "accept_expired", note=f.status_note)
    if rows:
        await db.execute(
            update(Finding).where(Finding.id.in_([f.id for f in rows]))
            .values(status="open", accepted_until=None)
        )
    return len(rows)


async def set_status(db: AsyncSession, f: Finding, status: str, user: str, note: str,
                     accepted_until: datetime | None) -> None:
    previous = f.status
    f.status = status
    f.status_by, f.status_note = user[:64], note[:1000]
    # другое решение человека снимает «исправлено поставщиком» (app/vendor_fix.py)
    f.decision = None
    f.accepted_until = accepted_until if status == "accepted" else None
    if status != "fixed":
        f.fixed_at = None
    _event(db, f.id, f"status:{previous}->{status}", user=user, note=note)
