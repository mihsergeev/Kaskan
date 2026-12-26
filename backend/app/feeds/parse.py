"""Разбор форматов источников. Чистые функции без сети и базы.

Данные источников считаем полудоверенными: длины режутся, ссылки - только
http(s), ничего из них не исполняется и не попадает в пути файлов.
"""

import csv
import io
import json
import re
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, date, datetime
from urllib.parse import unquote

from app.match import msproducts
from app.match import msrc as msrc_match
from app.match.names import normalize_name, wanted_ecosystem
from app.match.ranges import intervals_from_osv

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,8}$")
# управляющие символы и одиночные суррогаты (\ud800 из экранирования JSON): PostgreSQL не принимает NUL, драйвер не
# кодирует суррогат - одна такая запись источника срывала всю пачку, и фид каждый раз падал на ней снова
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]")


def clip(value, limit: int) -> str:
    if value is None:
        return ""
    return _CONTROL.sub("", str(value)).strip()[:limit]


def parse_dt(value) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    v = value.strip()
    try:
        if len(v) == 10:
            d = date.fromisoformat(v)
            return datetime(d.year, d.month, d.day, tzinfo=UTC)
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def severity_from(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _urls(items: Iterable, limit: int = 20) -> list[str]:
    out: list[str] = []
    for r in items:
        url = r.get("url") if isinstance(r, dict) else r
        if isinstance(url, str) and url.startswith(("https://", "http://")) and url not in out:
            out.append(url[:500])
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------- CVE List (cvelistV5)
_CVSS_KEYS = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))


def _best_cvss(metrics) -> tuple[float, str, str] | None:
    """Лучшая оценка из блока metrics CNA/ADP: v4 > v3.1 > v3.0 > v2."""
    if not isinstance(metrics, list):
        return None
    for key, version in _CVSS_KEYS:
        for m in metrics:
            data = m.get(key) if isinstance(m, dict) else None
            if isinstance(data, dict) and isinstance(data.get("baseScore"), int | float):
                return float(data["baseScore"]), version, clip(data.get("vectorString"), 200)
    return None


def _en(descriptions) -> str:
    if not isinstance(descriptions, list):
        return ""
    for d in descriptions:
        if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en"):
            return clip(d.get("value"), 4000)
    return clip(descriptions[0].get("value"), 4000) if descriptions and isinstance(descriptions[0], dict) else ""


def _version_text(v: dict) -> str:
    base = clip(v.get("version"), 60)
    if v.get("lessThan"):
        base = f"{base} .. <{clip(v['lessThan'], 60)}"
    elif v.get("lessThanOrEqual"):
        base = f"{base} .. <={clip(v['lessThanOrEqual'], 60)}"
    status = v.get("status")
    return f"{base} ({clip(status, 24)})" if status and status != "affected" else base


def _change_texts(v: dict) -> list[str]:
    """changes диапазона «затронуто» (F5: «1.5.13 .. <*», changes at 1.26.2 и 1.27.1 unaffected) - строками
    «1.26.2 (fixed)»: исправление в ветке 1.26 (services.cna_verdict). Другие смены статуса cna_verdict не
    понимает: «X (changes to affected)» - строка, которую он не разобрал (решение - «не знаем»)."""
    out = []
    for c in (v.get("changes") or [])[:CNA_MAX_CHANGES] if isinstance(v.get("changes"), list) else []:
        if not isinstance(c, dict) or not clip(c.get("at"), 60):
            continue
        status = clip(c.get("status"), 24).lower()
        out.append(f"{clip(c['at'], 60)} (fixed)" if status == "unaffected" else f"{clip(c['at'], 60)} "
                   f"(changes to {status or 'unknown'})")
    return out


# Строк versions на продукт: у nginx и PHP их 1-6, у ядра Linux сотни. Сверх предела - флаг truncated: решение по
# обрезанному списку «не знаем», а не «не затронуто» (services.cna_verdict, thirdparty, winapps). Раньше брались
# первые 10 строк без флага, и диапазон с версией сервера мог просто не попасть в базу.
CNA_MAX_VERSIONS = 64
CNA_MAX_CHANGES = 16
CNA_MAX_PRODUCTS = 40
# defaultStatus записи CVE 5: статус версий вне перечисленных строк (affected у PHP, unknown у F5)
CNA_DEFAULTS = ("affected", "unaffected", "unknown")


def _affected(items) -> list[dict]:
    out = []
    for a in items if isinstance(items, list) else []:
        if not isinstance(a, dict):
            continue
        raw = [v for v in (a.get("versions") or []) if isinstance(v, dict)] if isinstance(a.get("versions"), list) \
            else []
        versions = []
        for v in raw[:CNA_MAX_VERSIONS]:
            versions.append(_version_text(v))
            if v.get("status", "affected") == "affected":
                versions += _change_texts(v)
        vendor = clip(a.get("vendor"), 100)
        product = clip(a.get("product") or a.get("packageName"), 150)
        # старые записи MITRE: «n/a / n/a» ничего не сообщает
        if vendor.lower() in ("", "n/a") and product.lower() in ("", "n/a"):
            continue
        versions = [v for v in versions if v.lower() not in ("n/a", "")]
        item = {"vendor": vendor, "product": product, "versions": versions}
        default = clip(a.get("defaultStatus"), 24).lower()
        if default in CNA_DEFAULTS:
            item["default"] = default
        if len(raw) > CNA_MAX_VERSIONS or len(versions) > 2 * CNA_MAX_VERSIONS:
            item["versions"] = versions[:2 * CNA_MAX_VERSIONS]
            item["truncated"] = True
        # платформы (Windows, Linux, macOS...): программы Windows не сопоставляются с CVE только для других ОС
        # (app/match/winapps.py). Ключ - только если поставщик их указал: пусто значит «все платформы»
        platforms = [clip(p, 40) for p in (a.get("platforms") or [])[:10] if isinstance(p, str) and p.strip()]
        if platforms:
            item["platforms"] = platforms
        out.append(item)
        if len(out) >= CNA_MAX_PRODUCTS:
            break
    return out


def parse_cve_record(doc: dict) -> dict | None:
    meta = doc.get("cveMetadata") if isinstance(doc, dict) else None
    if not isinstance(meta, dict):
        return None
    cve_id = clip(meta.get("cveId"), 32).upper()
    if not CVE_RE.match(cve_id):
        return None
    cna = (doc.get("containers") or {}).get("cna") or {}
    adps = (doc.get("containers") or {}).get("adp") or []
    state = clip(meta.get("state") or "PUBLISHED", 16).upper()
    row: dict = {
        "id": cve_id,
        "state": state,
        "published": parse_dt(meta.get("datePublished")),
        "modified": parse_dt(meta.get("dateUpdated")),
        "assigner": clip(meta.get("assignerShortName"), 64),
        "title": clip(cna.get("title"), 500),
        "description": _en(cna.get("descriptions")) if state != "REJECTED" else _en(cna.get("rejectedReasons")),
        "affected": _affected(cna.get("affected")),
        "references": _urls(cna.get("references") or []),
        "cwes": [],
        "cvss_score": None, "cvss_version": "", "cvss_vector": "", "cvss_source": "",
    }
    cwes: list[str] = []
    for pt in cna.get("problemTypes") or []:
        for d in (pt or {}).get("descriptions") or []:
            cwe = clip((d or {}).get("cweId"), 32)
            if cwe.startswith("CWE-") and cwe not in cwes:
                cwes.append(cwe)
    row["cwes"] = cwes[:10]
    best = _best_cvss(cna.get("metrics"))
    source = f"cna:{row['assigner']}"[:32] if best else ""
    if best is None:
        for adp in adps if isinstance(adps, list) else []:
            best = _best_cvss((adp or {}).get("metrics"))
            if best:
                source = f"adp:{clip(((adp or {}).get('providerMetadata') or {}).get('shortName'), 26)}"
                break
    if best:
        row["cvss_score"], row["cvss_version"], row["cvss_vector"] = best
        row["cvss_source"] = source
    return row


# ---------------------------------------------------------------- NVD API 2.0
_NVD_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


def parse_nvd_item(item: dict) -> dict | None:
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict):
        return None
    cve_id = clip(cve.get("id"), 32).upper()
    if not CVE_RE.match(cve_id):
        return None
    row: dict = {
        "id": cve_id,
        "published": parse_dt(cve.get("published")),
        "modified": parse_dt(cve.get("lastModified")),
        "nvd_status": clip(cve.get("vulnStatus"), 32),
        "description": _en(cve.get("descriptions")),
        "references": _urls(cve.get("references") or []),
        "cvss_score": None, "cvss_version": "", "cvss_vector": "",
    }
    metrics = cve.get("metrics") or {}
    # Только собственная оценка NVD (Primary): оценки CNA приходят из CVE List
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"),
                         ("cvssMetricV2", "2.0")):
        for m in metrics.get(key) or []:
            data = (m or {}).get("cvssData") or {}
            if (m or {}).get("type") == "Primary" and isinstance(data.get("baseScore"), int | float):
                row["cvss_score"] = float(data["baseScore"])
                row["cvss_version"] = version
                row["cvss_vector"] = clip(data.get("vectorString"), 200)
                break
        if row["cvss_score"] is not None:
            break
    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in (w or {}).get("description") or []:
            v = clip((d or {}).get("value"), 32)
            if v.startswith("CWE-") and v not in cwes:
                cwes.append(v)
    row["cwes"] = cwes[:10]
    return row


# ---------------------------------------------------------------- CISA KEV
def parse_kev(doc: dict) -> list[dict]:
    out = []
    for v in (doc or {}).get("vulnerabilities") or []:
        cve_id = clip((v or {}).get("cveID"), 32).upper()
        if not CVE_RE.match(cve_id):
            continue
        out.append({
            "id": cve_id,
            "kev_added": parse_dt(v.get("dateAdded")),
            "kev_due": parse_dt(v.get("dueDate")),
            "kev_ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "kev_name": clip(v.get("vulnerabilityName"), 300),
        })
    return out


# ---------------------------------------------------------------- FIRST EPSS
def parse_epss(lines: Iterable[str]) -> Iterator[tuple[str, float, float]]:
    """(cve, epss, percentile). Первая строка - комментарий с версией модели."""
    reader = csv.reader(line for line in lines if not line.startswith("#"))
    header = next(reader, None)
    if not header or header[:3] != ["cve", "epss", "percentile"]:
        raise ValueError(f"unexpected EPSS header: {header}")
    for row in reader:
        if len(row) < 3 or not CVE_RE.match(row[0]):
            continue
        try:
            yield row[0], float(row[1]), float(row[2])
        except ValueError:
            continue


def parse_epss_api(rows: Iterable) -> Iterator[tuple[str, float, float, str]]:
    """(cve, epss, percentile, день оценок) из data[] API FIRST: числа там строками."""
    for row in rows:
        if not isinstance(row, dict):
            continue
        cve, day = row.get("cve"), row.get("date")
        if not (isinstance(cve, str) and CVE_RE.match(cve) and isinstance(day, str) and _ISO_DAY.fullmatch(day)):
            continue
        try:
            e, p = float(row.get("epss")), float(row.get("percentile"))
        except (TypeError, ValueError):
            continue
        if 0 <= e <= 1 and 0 <= p <= 1:
            yield cve, e, p, day


# ---------------------------------------------------------------- OSV
def parse_osv(doc: dict, ecosystem: str, keep: Callable[[str], bool] | None = None) -> dict | None:
    """Бюллетень OSV. keep - какие экосистемы нужны для сопоставления (см. feeds/osv_scope.py):
    строки диапазонов остальных не собираются, но doc_ecosystems перечисляет все."""
    if not isinstance(doc, dict) or not doc.get("id"):
        return None
    aliases = [clip(a, 64).upper() for a in (doc.get("aliases") or []) + (doc.get("upstream") or [])
               if isinstance(a, str)]
    # Сам id тоже бывает CVE (бюллетени Ubuntu/Debian называются по CVE)
    for cand in re.findall(r"CVE-\d{4}-\d{4,8}", str(doc.get("id"))):
        aliases.append(cand)
    affected, packages, rows, ecosystems = [], [], [], []
    withdrawn = parse_dt(doc.get("withdrawn"))
    for a in doc.get("affected") or []:
        pkg = (a or {}).get("package") or {}
        name = clip(pkg.get("name"), 200)
        eco = clip(pkg.get("ecosystem"), 64)
        if name and name not in packages:
            packages.append(name)
        if eco and eco not in ecosystems:
            ecosystems.append(eco)
        # полные диапазоны для сопоставления с пакетами серверов (этап 5); фильтр выпусков
        # до потолка в 200 строк: у ядра Ubuntu записей больше, и нужные выпуски не теряются
        if (name and eco and withdrawn is None and wanted_ecosystem(eco) and (keep is None or keep(eco))
                and len(rows) < 200):
            ranges = intervals_from_osv(a or {})
            if ranges is not None:
                rows.append({"ecosystem": eco, "package": normalize_name(eco, name), "ranges": ranges})
        fixed = []
        for rng in (a or {}).get("ranges") or []:
            for ev in (rng or {}).get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    fixed.append(clip(ev["fixed"], 80))
        if len(affected) < 30:
            affected.append({"package": name, "ecosystem": eco, "fixed": fixed[:5]})
    return {
        "id": clip(doc["id"], 128),
        "ecosystem": clip(ecosystem, 64),
        "aliases": sorted(set(a for a in aliases if a))[:30],
        "packages": packages[:50],
        "affected": affected,
        "summary": clip(doc.get("summary") or doc.get("details"), 500),
        "published": parse_dt(doc.get("published")),
        "modified": parse_dt(doc.get("modified")),
        "withdrawn": withdrawn,
        "affected_rows": rows,
        "doc_ecosystems": ecosystems,
    }


# ---------------------------------------------------------------- Canonical OpenVEX
# Документ на CVE (security-metadata.canonical.com/vex, OpenVEX 0.2.0): заявления statements со
# статусом и продуктами-purl pkg:deb/ubuntu/<пакет>@<версия>?arch=<arch|source>&distro=<выпуск>.
# Берем только исходные пакеты (arch=source) обычного архива выпуска: distro=resolute, а не
# esm-apps/resolute или fips (другие подписки и другие сборки).
UBUNTU_VEX_STATUSES = ("fixed", "not_affected", "affected", "under_investigation")
_PURL = re.compile(r"^pkg:deb/ubuntu/([^@?#/]+)@([^?#]+)\?([^#]*)$")


def _purl_query(qs: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in qs.split("&"):
        k, _, v = part.partition("=")
        out.setdefault(unquote(k), unquote(v))
    return out


def parse_ubuntu_vex(doc: dict, releases: dict[str, str], skip: Callable[[str], bool] | None = None) -> list[dict]:
    """Документ OpenVEX Canonical -> строки ubuntu_vex. releases - кодовое имя -> выпуск
    (resolute -> 26.04), остальные выпуски не берутся. skip - исходные пакеты, которые не храним."""
    out: list[dict] = []
    if not isinstance(doc, dict):
        return out
    seen: set[tuple] = set()
    for st in doc.get("statements") or []:
        if not isinstance(st, dict):
            continue
        status = clip(st.get("status"), 24)
        vuln = st.get("vulnerability") or {}
        cve = clip(vuln.get("name") if isinstance(vuln, dict) else "", 32).upper()
        if status not in UBUNTU_VEX_STATUSES or not CVE_RE.match(cve):
            continue
        note = clip(st.get("impact_statement") or st.get("status_notes") or st.get("action_statement"), 300)
        just = clip(st.get("justification"), 64)
        for prod in st.get("products") or []:
            pid = prod.get("@id") if isinstance(prod, dict) else prod
            m = _PURL.match(pid) if isinstance(pid, str) else None
            if not m:
                continue
            q = _purl_query(m.group(3))
            release = releases.get(q.get("distro", ""))
            if q.get("arch") != "source" or not release:
                continue
            name, version = clip(unquote(m.group(1)), 200), clip(unquote(m.group(2)), 200)
            if not name or not version or (skip is not None and skip(name)):
                continue
            key = (release, name, cve, status)
            if key in seen:
                continue
            seen.add(key)
            out.append({"release": release, "package": name, "cve": cve, "status": status, "version": version,
                        "justification": just, "note": note})
    return out


# ---------------------------------------------------------------- эксплойты
def parse_exploitdb(text: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for row in csv.DictReader(io.StringIO(text)):
        codes = str(row.get("codes") or "")
        edb = clip(row.get("id"), 16)
        if not edb.isdigit():
            continue
        for code in codes.split(";"):
            code = code.strip().upper()
            if CVE_RE.match(code):
                out.setdefault(code, []).append({
                    "source": "exploit-db", "id": edb,
                    "name": clip(row.get("description"), 200),
                    "url": f"https://www.exploit-db.com/exploits/{edb}",
                    "verified": str(row.get("verified")) == "1",
                })
    return out


def parse_metasploit(doc: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for key, mod in (doc or {}).items():
        if not isinstance(mod, dict):
            continue
        for ref in mod.get("references") or []:
            code = str(ref).upper()
            if CVE_RE.match(code):
                out.setdefault(code, []).append({
                    "source": "metasploit", "id": clip(mod.get("fullname") or key, 200),
                    "name": clip(mod.get("name"), 200), "url": "",
                    "rank": mod.get("rank") if isinstance(mod.get("rank"), int) else None,
                })
    return out


def merge_exploits(*maps: dict[str, list[dict]]) -> dict[str, list[dict]]:
    merged: dict[str, list[dict]] = {}
    for m in maps:
        for cve, items in m.items():
            merged.setdefault(cve, []).extend(items)
    return {cve: items[:20] for cve, items in merged.items()}


# ---------------------------------------------------------------- endoflife.date
def parse_eol(doc: dict) -> list[dict]:
    out = []
    for p in (doc or {}).get("result") or []:
        name = clip((p or {}).get("name"), 100)
        if not name:
            continue
        releases = []
        for r in p.get("releases") or []:
            if not isinstance(r, dict):
                continue
            releases.append({
                "name": clip(r.get("name"), 60),
                "releaseDate": clip(r.get("releaseDate"), 10) or None,
                "isLts": bool(r.get("isLts")),
                "isEol": bool(r.get("isEol")),
                "eolFrom": clip(r.get("eolFrom"), 10) or None,
                "isMaintained": bool(r.get("isMaintained")),
                "latest": clip((r.get("latest") or {}).get("name"), 60),
            })
        out.append({"name": name, "label": clip(p.get("label"), 200), "category": clip(p.get("category"), 64),
                     "releases": releases[:200]})
    return out


# ---------------------------------------------------------------- курсор для показа
_EPSS_HEAD = re.compile(r"model_version:(?P<model>[^,\s]+)(?:,score_date:(?P<date>[^,\s]+))?")
_DOTTED_DATE = re.compile(r"(\d{4})\.(\d{2})\.(\d{2})")
_ISO_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
_VERSION = re.compile(r"v?\d+(?:\.\d+){1,3}")
_NANOS = re.compile(r"(\.\d{6})\d+")  # Go пишет наносекунды, fromisoformat берет до микросекунд


def _when(value) -> datetime | None:
    return parse_dt(_NANOS.sub(r"\1", value)) if isinstance(value, str) else None


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def cursor_info(cursor: str) -> tuple[str, str]:
    """Дата данных и версия из курсора источника - для страницы источников.

    Курсоры в разных форматах: время релиза или прохода (CVE List, NVD, эксплойты), catalogVersion
    KEV «2026.11.25», первая строка файла EPSS «#model_version:v2026.06.15,score_date:...», версия
    шаблонов Nuclei «10.5.2», UpdatedAt базы Trivy с наносекундами, JSON с курсором каждой
    экосистемы OSV (берем самый старый). Дата - «YYYY-MM-DD», если у источника только день, иначе
    ISO-время в UTC. Непонятный формат - пустые строки: сырой курсор интерфейс покажет подсказкой."""
    c = (cursor or "").strip()
    if not c:
        return "", ""
    if c.startswith("{"):
        try:
            doc = json.loads(c)
        except ValueError:
            return "", ""
        dates = [d for v in doc.values() if (d := _when(v))] if isinstance(doc, dict) else []
        return (_iso(min(dates)) if dates else ""), ""
    if m := _EPSS_HEAD.search(c):
        d = _when(m["date"])
        return (d.date().isoformat() if d else ""), clip(m["model"], 32)
    if m := _DOTTED_DATE.fullmatch(c):
        try:
            return date(int(m[1]), int(m[2]), int(m[3])).isoformat(), ""
        except ValueError:
            return "", ""
    if _ISO_DAY.fullmatch(c):
        d = _when(c)
        return (d.date().isoformat() if d else ""), ""
    if _VERSION.fullmatch(c):
        return "", c[:32]
    d = _when(c)
    return (_iso(d) if d else ""), ""


# ---------------------------------------------------------------- MSRC CVRF
MSRC_DOC_RE = re.compile(r"^\d{4}-[A-Z][a-z]{2}$")
_KB_DIGITS = re.compile(r"^\d{4,8}$")
# Threats.Type в CVRF: 0 - вид угрозы (Impact), 3 - важность (Severity); Remediations.Type 2 - исправление поставщика
_THREAT_IMPACT, _THREAT_SEVERITY, _VENDOR_FIX = 0, 3, 2


def _value(v) -> str:
    return v.get("Value", "") if isinstance(v, dict) else (v if isinstance(v, str) else "")


def _per_product(items, pick) -> dict[str, object]:
    out: dict[str, object] = {}
    for it in items or []:
        if not isinstance(it, dict):
            continue
        val = pick(it)
        if val in (None, ""):
            continue
        for pid in it.get("ProductID") or []:
            out.setdefault(str(pid), val)
    return out


def parse_msrc(doc: dict) -> tuple[str, list[dict]]:
    """Месячный документ MSRC CVRF (JSON) -> (ID документа, строки msrc_fixes).

    Берутся только продукты Windows и продукты Microsoft поверх ОС, которые сопоставляет панель (app/match/msrc.py
    keep_product), и только исправления поставщика с FixedBuild и KB: строка на (CVE, продукт, KB). Hotpatch -
    отдельной строкой с пометкой: у него своя ветка сборок. kind - вид исправления по SubType
    (Monthly Rollup, Security Only...)."""
    tracking = (doc or {}).get("DocumentTracking") or {}
    doc_id = clip(_value((tracking.get("Identification") or {}).get("ID")), 16)
    month = msrc_match.doc_month(doc_id)
    if not MSRC_DOC_RE.match(doc_id) or month is None:
        return "", []
    names: dict[str, str] = {}
    for p in ((doc.get("ProductTree") or {}).get("FullProductName") or []):
        if isinstance(p, dict) and msrc_match.keep_product(str(p.get("Value") or "")):
            names[str(p.get("ProductID"))] = msrc_match.norm(clip(p.get("Value"), 120))
    rows: list[dict] = []
    if not names:
        return doc_id, rows
    for v in doc.get("Vulnerability") or []:
        if not isinstance(v, dict):
            continue
        cve = clip(v.get("CVE"), 32).upper()
        if not CVE_RE.match(cve):
            continue
        rems = [r for r in v.get("Remediations") or [] if isinstance(r, dict) and r.get("Type") == _VENDOR_FIX]
        if not any(str(pid) in names for r in rems for pid in r.get("ProductID") or []):
            continue
        threats = v.get("Threats") or []
        severity = _per_product([t for t in threats if isinstance(t, dict) and t.get("Type") == _THREAT_SEVERITY],
                                lambda t: clip(_value(t.get("Description")), 16).lower())
        impact = _per_product([t for t in threats if isinstance(t, dict) and t.get("Type") == _THREAT_IMPACT],
                              lambda t: clip(_value(t.get("Description")), 64))
        cvss = _per_product(v.get("CVSSScoreSets"), lambda c: c.get("BaseScore")
                            if isinstance(c.get("BaseScore"), (int, float)) and 0 < c["BaseScore"] <= 10 else None)
        title = clip(_value(v.get("Title")), 300)
        for r in rems:
            kb = clip(_value(r.get("Description")), 16)
            build = clip(r.get("FixedBuild"), 32)
            if not _KB_DIGITS.match(kb):
                continue
            # Windows - одна сборка 10.0.x.y; продукты поверх ОС - свой разбор (Exchange 15.02.1748.055, .NET
            # списком «9.0.319, 9.0.122»: msproducts.fixed_builds)
            windows_build = msrc_match.build_key(build) is not None
            kind = msrc_match.kind_of(str(r.get("SubType") or ""))
            hotpatch = kind == "hotpatch"
            for pid in r.get("ProductID") or []:
                product = names.get(str(pid))
                if product is None:
                    continue
                if not (windows_build if msrc_match.keep_os(product) else msproducts.fixed_builds(product, build)):
                    continue
                rows.append({"cve": cve, "product": product, "kb": f"KB{kb}", "fixed_build": build,
                             "hotpatch": hotpatch, "kind": kind,
                             "cvss": float(cvss[str(pid)]) if str(pid) in cvss else None,
                             "severity": str(severity.get(str(pid), "")), "impact": str(impact.get(str(pid), "")),
                             "title": title, "doc": doc_id, "month": month})
    return doc_id, rows


def parse_msrc_updates(doc: dict) -> list[tuple[str, str, str]]:
    """Список /updates MSRC -> [(ID документа, начальная дата, текущая дата выпуска)], только месячные документы
    вида 2026-Nov (без «Mariner Release Notes» и ранних выпусков вида Dec-2026)."""
    out = []
    for u in (doc or {}).get("value") or []:
        if not isinstance(u, dict):
            continue
        doc_id = clip(u.get("ID"), 16)
        if not MSRC_DOC_RE.match(doc_id) or "security updates" not in str(u.get("DocumentTitle") or "").lower():
            continue
        out.append((doc_id, clip(u.get("InitialReleaseDate"), 40), clip(u.get("CurrentReleaseDate"), 40)))
    return out
