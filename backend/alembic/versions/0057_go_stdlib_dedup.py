"""Одна находка Go stdlib на CVE: место с версией как в SBOM (app/match/names.canonical_pkg_key).

Grype и Trivy писали место стандартной библиотеки Go как «go-module:stdlib@1.23.1» и
«...@v1.23.1», свое сопоставление и SBOM - как «...@go1.23.1». Отпечаток находки - по месту,
поэтому одна CVE жила в двух-трех находках, и счетчики P1-P4 у Go-приложений были завышены.
Сопоставление (правила 5) теперь пишет одно место. Здесь сливаются уже накопленные дубли:

- в группе (объект, источник, правило, место в виде SBOM) остается одна находка: та, что уже на
  нужном месте, иначе с решением человека, иначе открытая, иначе самая ранняя;
- статус группы: решение человека (риск принят, ложное, «исправлено поставщиком»), если оно есть,
  иначе «открыта», если открыта хоть одна, иначе статус оставшейся. Автоматические решения
  (Ubuntu, VEX) сопоставление посчитает заново;
- время обнаружения - самое раннее, последнего обнаружения - самое позднее; история (finding_events)
  дублей переходит к оставшейся, дубли удаляются. Закрытием «исправлено» дубли не считаются.

Откат: слияние необратимо (данные дублей были копией), downgrade ничего не делает.

Revision ID: 0057
Revises: 0056
"""

import hashlib
import json
import re

import sqlalchemy as sa
from alembic import op

revision = "0057"
down_revision = "0056"
branch_labels = None
depends_on = None

_TOOLCHAIN = re.compile(r"^(?:go|v)?(\d[0-9A-Za-z.+-]*)$")
_STDLIB = "go-module:stdlib"
_AUTO = ("Ubuntu", "VEX")  # app/findings.UBUNTU_USER, VEX_USER
_FIELDS = ("status", "status_note", "status_by", "accepted_until", "decision", "fixed_at")


def canonical(location: str) -> str:
    """То же, что app/match/names.canonical_pkg_key (миграция не зависит от кода приложения)."""
    head, sep, tail = location.rpartition("|")
    name, at, version = tail.rpartition("@")
    if at and name == _STDLIB:
        m = _TOOLCHAIN.match(version)
        if m:
            return f"{head}{sep}{name}@go{m.group(1)}"
    return location


def _human(r) -> bool:
    return r.status in ("accepted", "false_positive") or (r.status == "not_affected" and r.status_by not in _AUTO)


def dedup(conn) -> int:
    """Сливает дубли; возвращает, сколько находок удалено. Отдельно от upgrade - для теста."""
    rows = conn.execute(sa.text(
        "SELECT id, asset_id, source, rule_id, location, status, status_note, status_by, accepted_until, "
        "decision, fixed_at, first_seen_at, last_seen_at FROM findings "
        "WHERE location LIKE '%go-module:stdlib@%' ORDER BY id")).all()
    groups: dict[tuple, list] = {}
    for r in rows:
        groups.setdefault((r.asset_id, r.source, r.rule_id, canonical(r.location)), []).append(r)
    removed = 0
    for (_aid, source, rule_id, place), rs in groups.items():
        if len(rs) == 1 and rs[0].location == place:
            continue
        keeper = next((r for r in rs if r.location == place), None) or min(
            rs, key=lambda r: (not _human(r), r.status != "open", r.first_seen_at, r.id))
        human = [r for r in rs if _human(r)]
        opened = [r for r in rs if r.status == "open"]
        status_from = keeper if _human(keeper) else human[0] if human else \
            keeper if keeper.status == "open" or not opened else opened[0]
        values = {f: getattr(status_from, f) for f in _FIELDS}
        if status_from.status != "fixed":
            values["fixed_at"] = None
        others = [r.id for r in rs if r.id != keeper.id]
        if others:
            conn.execute(sa.text("UPDATE finding_events SET finding_id = :k WHERE finding_id = ANY(:ids)"),
                         {"k": keeper.id, "ids": others})
            conn.execute(sa.text("DELETE FROM findings WHERE id = ANY(:ids)"), {"ids": others})
            removed += len(others)
        conn.execute(
            sa.text("UPDATE findings SET location = :loc, fingerprint = :fp, status = :status, "
                    "status_note = :status_note, status_by = :status_by, accepted_until = :accepted_until, "
                    "decision = CAST(:decision AS jsonb), fixed_at = :fixed_at, first_seen_at = :first, "
                    "last_seen_at = :last WHERE id = :id"),
            {**values, "decision": None if values["decision"] is None else _json(values["decision"]),
             "loc": place, "fp": hashlib.sha256(f"{source}|{rule_id}|{place}".encode()).hexdigest(),
             "first": min(r.first_seen_at for r in rs), "last": max(r.last_seen_at for r in rs), "id": keeper.id})
    return removed


def _json(value) -> str:
    return json.dumps(value)


def upgrade() -> None:
    dedup(op.get_bind())


def downgrade() -> None:
    pass
