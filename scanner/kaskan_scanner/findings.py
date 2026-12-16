"""Находки в едином формате для бэкенда.

Все поля чистятся и обрезаются: это недоверенные данные от проверяемых систем.
Секреты из выдержек (например, строка из открытого .env) маскируются.
"""

import json
import re

from kaskan_scanner.text import clean

SEVERITIES = ("critical", "high", "medium", "low", "info")
# столько находок задача сдает (столько же принимает бэкенд, app/findings.MAX_PER_JOB)
MAX_ITEMS = 2000
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


def mask(value: str) -> str:
    """Оставляет начало значения, остальное скрывает: панель не хранит чужие секреты."""
    value = clean(value, 200)
    if len(value) <= 6:
        return value[:2] + "…" if len(value) > 2 else value
    return value[:4] + "…" + f" ({len(value)})"


def make(
    source: str,
    rule_id: str,
    title: str,
    severity: str,
    location: str,
    *,
    evidence: str = "",
    description: str = "",
    remediation: str = "",
    cves: list[str] | None = None,
    cvss: float | None = None,
    references: list[str] | None = None,
) -> dict:
    severity = severity.lower()
    if severity not in SEVERITIES:
        severity = "info"
    refs = [clean(r, 500) for r in (references or []) if isinstance(r, str) and r.startswith(("https://", "http://"))]
    return {
        "source": clean(source, 32),
        "rule_id": clean(rule_id, 160),
        "title": clean(title, 300),
        "severity": severity,
        "location": clean(location, 300),
        "evidence": clean(evidence, 2000),
        "description": clean(description, 4000),
        "remediation": clean(remediation, 4000),
        "cves": sorted({c.upper() for c in (cves or []) if isinstance(c, str) and _CVE.match(c)})[:20],
        "cvss": float(cvss) if isinstance(cvss, int | float) else None,
        "references": refs[:10],
    }


def from_cvss(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _drop_tail(result: dict, keep: list[dict], dropped: list[dict], why: str) -> None:
    """Оставить keep, а источники отброшенных находок убрать из покрытия: бэкенд не закроет их прошлые
    находки как исправленные (он закрывает пропавшие только у источников из coverage)."""
    sources = sorted({str(f.get("source", "")) for f in dropped})
    result["findings"] = keep
    if isinstance(result.get("coverage"), list):
        result["coverage"] = [c for c in result["coverage"] if c not in sources]
    prev = result.get("truncated") or {}
    result["truncated"] = {"dropped": int(prev.get("dropped", 0)) + len(dropped),
                           "sources": sorted(set(prev.get("sources", [])) | set(sources)), "why": why}


def _by_severity(items: list[dict]) -> list[dict]:
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(items, key=lambda f: rank.get(f.get("severity", "info"), len(SEVERITIES)))


def cap(result: dict, limit: int = MAX_ITEMS) -> None:
    """Не больше limit находок: остаются самые важные, источники отброшенных - вне покрытия."""
    items = result.get("findings") or []
    if len(items) <= limit:
        return
    ordered = _by_severity(items)
    _drop_tail(result, ordered[:limit], ordered[limit:], f"more than {limit} findings")


def _size(obj) -> int:
    return len(json.dumps(obj, separators=(",", ":")))


# Тексты находки при сжатии итога: что сколько символов оставить, по очереди, пока итог не влезет
_TRIM_STEPS = (("references", 3), ("evidence", 500), ("description", 1500), ("remediation", 1500),
               ("evidence", 200), ("description", 500), ("remediation", 500))


def fit(result: dict, limit: int) -> bool:
    """Итог задачи (JSON) не больше limit байт: сначала укорачиваются длинные тексты находок
    (ссылки, выдержка, описание, рекомендация), потом отбрасываются наименее важные находки - их
    источники уходят из покрытия (_drop_tail). False - не влезает и без находок."""
    if _size(result) <= limit:
        return True
    items = result.get("findings") or []
    for key, n in _TRIM_STEPS:
        for f in items:
            v = f.get(key)
            if isinstance(v, list) and len(v) > n:
                f[key] = v[:n]
            elif isinstance(v, str) and len(v) > n:
                f[key] = v[:n - 1] + "…"
        result["trimmed"] = key
        if _size(result) <= limit:
            return True
    rest = _size({k: v for k, v in result.items() if k != "findings"}) + 64
    if rest > limit:
        return False
    keep: list[dict] = []
    used = rest
    ordered = _by_severity(items)
    for f in ordered:
        n = _size(f) + 1
        if used + n > limit:
            break
        keep.append(f)
        used += n
    _drop_tail(result, keep, ordered[len(keep):], "result size limit")
    return _size(result) <= limit
