"""Диапазоны затронутых версий OSV.

В OSV диапазон - упорядоченные события introduced / fixed / last_affected.
Храним их в компактном виде: список интервалов {"i": от, "f": исправлено в,
"l": последняя уязвимая} плюс явный список версий "v", если он есть.
introduced "0" - с самой первой версии.
"""

import re

MAX_VERSIONS = 300
# версии из бюллетеня - недоверенный текст: NUL или одиночный суррогат срывали запись всей пачки фида (22P05)
_BAD = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")


def _v(value) -> str:
    return _BAD.sub("", str(value)[:80])
# интервалов на запись affected: у обычного бюллетеня их единицы. Раньше брались первые 50 без отметки, и интервал с
# версией сервера мог не попасть в базу; сверх предела - флаг "t" (обрезано), видно в данных
MAX_RANGES = 200


def intervals_from_osv(affected_entry: dict) -> dict | None:
    """Интервалы одной записи affected[] бюллетеня OSV или None, если проверять нечего."""
    out: list[dict] = []
    for rng in affected_entry.get("ranges") or []:
        if not isinstance(rng, dict) or rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue  # GIT-диапазоны описывают коммиты, а не версии пакетов
        start = None
        for ev in rng.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if "introduced" in ev:
                start = _v(ev["introduced"])
            elif "fixed" in ev and start is not None:
                out.append({"i": start, "f": _v(ev["fixed"])})
                start = None
            elif "last_affected" in ev and start is not None:
                out.append({"i": start, "l": _v(ev["last_affected"])})
                start = None
        if start is not None:
            out.append({"i": start})  # исправления нет
    versions = [_v(v) for v in (affected_entry.get("versions") or []) if isinstance(v, str)]
    if not out and not versions:
        return None
    doc: dict = {"r": out[:MAX_RANGES]}
    if len(out) > MAX_RANGES:
        doc["t"] = True
    # явный список версий нужен, только если диапазонов нет: он занимает
    # больше всего места, а диапазоны его покрывают
    if versions and not out:
        doc["v"] = versions[:MAX_VERSIONS]
    return doc


def is_affected(version: str, doc: dict, compare) -> bool:
    if version in (doc.get("v") or []):
        return True
    for iv in doc.get("r") or []:
        start = iv.get("i", "0")
        if start not in ("0", "") and compare(version, start) < 0:
            continue
        if "f" in iv and compare(version, iv["f"]) >= 0:
            continue
        if "l" in iv and compare(version, iv["l"]) > 0:
            continue
        return True
    return False


def fixed_versions(doc: dict) -> list[str]:
    return [iv["f"] for iv in doc.get("r") or [] if iv.get("f")]


def first_fix_above(version: str, doc: dict, compare) -> str:
    """Наименьшая версия с исправлением выше текущей ("" - исправления нет)."""
    cands = [f for f in fixed_versions(doc) if compare(f, version) > 0]
    best = ""
    for f in cands:
        if not best or compare(f, best) < 0:
            best = f
    return best
