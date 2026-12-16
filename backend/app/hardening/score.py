"""Балл защищенности: доля веса выполненных проверок среди применимых.

Неприменимые, без данных и принятые (исключения) в балл не входят.
"""

from app.hardening.catalog import CATEGORIES, CHECKS

GRADES = [(90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "E")]


def grade(score: int | None) -> str:
    if score is None:
        return ""
    return next(g for limit, g in GRADES if score >= limit)


def _pct(passed: int, total: int) -> int | None:
    return round(100 * passed / total) if total else None


def summarize(checks: list[dict], waived: set[str] | dict) -> dict:
    cats: dict[str, dict] = {}
    passed_w = total_w = 0
    counts = {"pass": 0, "fail": 0, "na": 0, "unknown": 0, "waived": 0}
    for r in checks:
        c = CHECKS.get(r["id"])
        if c is None:
            continue
        cat = cats.setdefault(c.category, {"id": c.category, "passed_w": 0, "total_w": 0,
                                            "pass": 0, "fail": 0, "na": 0, "unknown": 0, "waived": 0})
        status = r["status"]
        if r["id"] in waived and status in ("pass", "fail"):
            status = "waived"
        cat[status] += 1
        counts[status] += 1
        if status in ("pass", "fail"):
            cat["total_w"] += c.weight
            total_w += c.weight
            if status == "pass":
                cat["passed_w"] += c.weight
                passed_w += c.weight
    order = list(CATEGORIES)
    categories = []
    for cid in sorted(cats, key=order.index):
        cat = cats[cid]
        score = _pct(cat.pop("passed_w"), cat.pop("total_w"))
        categories.append({**cat, "score": score, "grade": grade(score)})
    score = _pct(passed_w, total_w)
    return {"score": score, "grade": grade(score), "categories": categories, "counts": counts}
