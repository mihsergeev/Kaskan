"""Выгрузка находок: CSV, JSON, SARIF 2.1.0.

CSV открывают в табличных редакторах: строка из баннера вида =HYPERLINK(...)
стала бы формулой. Ячейки, начинающиеся с = + - @ и управляющих символов,
получают апостроф в начале.
"""

import csv
import io
import json
import re
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app import selfcheck, threshold
from app.config import VERSION
from app.models import Asset, Finding
from app.reports import PACKAGE_SOURCES

MAX_ROWS = 100_000
FIELDS = ("asset", "asset_kind", "asset_target", "source", "rule_id", "title", "severity", "priority", "status",
          "location", "package", "package_version", "fix_version", "fix_state", "cves", "cvss", "first_seen_at",
          "last_seen_at", "due_at", "evidence", "remediation",
          # решение человека или автоматическое: кто, причина; «исправлено поставщиком» (app/vendor_fix.py) -
          # тип decision = vendor_fix, ссылка, артефакт и сборка, к которой решение привязано
          "status_by", "status_note", "decision", "decision_url", "decision_artifact", "decision_build")
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


PREVIEW_ROWS = 5
PREVIEW_CLIP = 200


def _where(assets: list[Asset], kind: str, status: str, include_muted: bool = False) -> list:
    cond = [Finding.asset_id.in_([a.id for a in assets])]
    if not include_muted:
        # находки, скрытые порогом показа или паузой, выгружаются только по явной просьбе (muted=1)
        cond.append(threshold.visible())
    if kind == "findings":
        cond.append(Finding.source.notin_(PACKAGE_SOURCES))
    elif kind == "packages":
        cond.append(Finding.source.in_(PACKAGE_SOURCES))
    if status != "all":
        cond.append(Finding.status == status)
    return cond


async def preview(db: AsyncSession, assets: list[Asset], kind: str, status: str, include_muted: bool = False) -> dict:
    """Первые строки выгрузки и их общее число - без выгрузки целиком."""
    total = await db.scalar(select(func.count()).select_from(Finding)
                            .where(*_where(assets, kind, status, include_muted))) or 0
    items = await rows(db, assets, kind, status, limit=PREVIEW_ROWS, include_muted=include_muted)
    clip = [{k: (v[:PREVIEW_CLIP] if isinstance(v, str) else v) for k, v in it.items() if k in FIELDS}
            for it in items]
    return {"columns": list(FIELDS), "rows": clip, "total": min(total, MAX_ROWS), "limited": total > MAX_ROWS}


async def rows(db: AsyncSession, assets: list[Asset], kind: str, status: str, limit: int = MAX_ROWS,
               include_muted: bool = False) -> list[dict]:
    by_id = {a.id: a for a in assets}
    q = select(Finding).where(*_where(assets, kind, status, include_muted))
    out = []
    for f in (await db.scalars(q.order_by(Finding.asset_id, Finding.id).limit(limit))).all():
        a = by_id[f.asset_id]
        out.append({
            "asset": a.name, "asset_kind": selfcheck.kind_of(a), "asset_target": selfcheck.display_target(a),
            "source": f.source,
            "rule_id": f.rule_id, "title": f.title, "severity": f.severity, "priority": f.priority or "",
            "status": f.status, "location": f.location, "package": f.package or "",
            "package_version": f.package_version or "", "fix_version": f.fix_version or "",
            # без исправления: статус поставщика (affected - ждем, wont_fix, deferred, eol, third_party)
            "fix_state": (f.fix_state or "affected") if f.source in PACKAGE_SOURCES and not f.fix_version else "",
            "cves": list(f.cves or []), "cvss": f.cvss, "first_seen_at": _iso(f.first_seen_at),
            "last_seen_at": _iso(f.last_seen_at), "due_at": _iso(f.due_at), "evidence": f.evidence or "",
            "remediation": f.remediation or "", "fingerprint": f.fingerprint, "asset_id": a.id, "id": f.id,
            "status_by": f.status_by or "", "status_note": f.status_note or "", **_decision(f),
        })
    return out


def _decision(f: Finding) -> dict:
    d = f.decision if isinstance(f.decision, dict) and f.status == "not_affected" else {}
    return {"decision": str(d.get("kind") or ""), "decision_url": str(d.get("url") or ""),
            "decision_artifact": str(d.get("artifact") or ""),
            "decision_build": ", ".join(" ".join(x for x in (c.get("package", ""), c.get("version", ""),
                                                             c.get("path", ""),
                                                             f"sha256:{c['sha256']}" if c.get("sha256") else "") if x)
                                        for c in (d.get("copies") or []) if isinstance(c, dict))[:2000]}


def _iso(d: datetime | None) -> str:
    return d.isoformat() if d else ""


def safe_cell(v) -> str:
    s = " ".join(v) if isinstance(v, list) else ("" if v is None else str(v))
    # Excel с русской локалью делит строку по ";" и кавычки CSV при этом не
    # соблюдает: кусок после ";" внутри значения становится отдельной ячейкой.
    # Формулу в начале такого куска тоже гасим апострофом. То же после табуляции и перевода строки:
    # без соблюдения кавычек это начало новой ячейки или строки.
    s = _AFTER_SEPARATOR.sub(r"\1\2'\3", s)
    if s and (s[0] in "=+-@\t\r" or s[0] == "\x00"):
        return "'" + s
    return s


_AFTER_SEPARATOR = re.compile(r"([;\t\r\n])([\s\"']*)([=+\-@])")


def to_csv(items: list[dict]) -> str:
    buf = io.StringIO()
    # QUOTE_ALL: Excel с русской локалью делит строку по ";", и значение вида
    # "x;=HYPERLINK(...)" без кавычек стало бы отдельной ячейкой-формулой
    w = csv.writer(buf, lineterminator="\r\n", quoting=csv.QUOTE_ALL)
    w.writerow(FIELDS)
    for it in items:
        w.writerow([safe_cell(it[k]) for k in FIELDS])
    # BOM - чтобы Excel открыл UTF-8 с кириллицей правильно
    return "﻿" + buf.getvalue()


def to_json(items: list[dict], meta: dict) -> str:
    return json.dumps({"generator": f"Kaskan {VERSION}", **meta, "findings": items}, ensure_ascii=False, indent=1)


def to_sarif(items: list[dict]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for it in items:
        rid = it["rule_id"]
        if rid not in rules:
            rules[rid] = {"id": rid, "name": rid, "shortDescription": {"text": it["title"][:500]},
                          "properties": {"tags": [it["source"]]}}
        msg = it["title"] + (f" - {it['evidence']}" if it["evidence"] else "")
        results.append({
            "ruleId": rid,
            "ruleIndex": list(rules).index(rid),
            "level": SARIF_LEVEL.get(it["severity"], "note"),
            "message": {"text": msg[:2000]},
            "locations": [{"logicalLocations": [{"name": f"{it['asset']}: {it['location']}"[:500],
                                                 "fullyQualifiedName": f"{it['asset_target']}/{it['location']}"[:500],
                                                 "kind": "resource"}]}],
            "partialFingerprints": {"kaskanFinding/v1": it["fingerprint"]},
            "properties": {"severity": it["severity"], "priority": it["priority"], "status": it["status"],
                           "asset": it["asset"], "package": it["package"], "fixVersion": it["fix_version"],
                           "fixState": it["fix_state"],
                           "cves": it["cves"],
                           **({"decision": {"kind": it["decision"], "by": it["status_by"], "reason": it["status_note"],
                                            "url": it["decision_url"], "artifact": it["decision_artifact"],
                                            "build": it["decision_build"]}} if it.get("decision") else {})},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Kaskan", "version": VERSION,
                                      "informationUri": "https://github.com/mihsergeev/Kaskan",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }
    return json.dumps(doc, ensure_ascii=False, indent=1)
