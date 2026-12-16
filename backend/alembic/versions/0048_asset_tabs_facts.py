"""Вкладки объектов по типу и связь сайт - сервер: новые короткие факты у последних снимков и задач.

Схема не меняется. К host_snapshots.summary добавляется web (кто держит веб-порты сервера:
контейнер или процесс, app/snapshot_facts.py), к jobs.facts - адреса скана и DNS (ips), открытые
порты (ports, open_ports), узлы кластера (nodes) и заголовки безопасности (headers, app/job_facts.py).
Новые снимки и задачи получают их слушателем ORM, а здесь пересчитываются последние - только их
читают список объектов и связь сайт - сервер (app/site_links.py).

Связь сайт - сервер не хранится: она считается на лету по этим фактам (почему - в app/site_links.py).

Пересчет батчами по BATCH строк, чтобы не держать в памяти все отчеты и результаты.
Откат ничего не делает: лишние ключи в summary и facts старый код не читает.

Revision ID: 0048
Revises: 0047
"""

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from app import job_facts, snapshot_facts

revision = "0048"
down_revision = "0047"
branch_labels = None
depends_on = None

BATCH = 100


def _batches(conn, ids: list[int], query: str, update: str, compute) -> int:
    done = 0
    for i in range(0, len(ids), BATCH):
        rows = conn.execute(sa.text(query).bindparams(ids=ids[i:i + BATCH])
                            .columns(id=sa.Integer, kind=sa.String, data=JSONB)).all()
        params = []
        for rid, kind, data in rows:
            value = compute(kind, data)
            # нет фактов (чужой тип результата) - SQL NULL, а не JSON null
            params.append({"id": rid, "s": None if value is None else json.dumps(value)})
        if params:
            conn.execute(sa.text(update), params)
            done += len(params)
    return done


def backfill(conn) -> tuple[int, int]:
    """summary последних снимков и facts последних задач; возвращает, сколько пересчитано (для теста)."""
    snaps = sorted(r[0] for r in conn.execute(sa.text(
        "(SELECT DISTINCT ON (asset_id, mode) id FROM host_snapshots ORDER BY asset_id, mode, id DESC)"
        " UNION "
        "(SELECT DISTINCT ON (asset_id) id FROM host_snapshots ORDER BY asset_id, collected_at DESC)")))
    n_snaps = _batches(conn, snaps, "SELECT id, mode AS kind, report AS data FROM host_snapshots WHERE id = ANY(:ids)",
                       "UPDATE host_snapshots SET summary = CAST(:s AS jsonb) WHERE id = :id",
                       snapshot_facts.summarize)
    jobs = sorted(r[0] for r in conn.execute(sa.text(
        "SELECT DISTINCT ON (asset_id, kind) id FROM jobs WHERE status = 'succeeded'"
        " AND kind IN ('discovery', 'external', 'k8s', 'collect') ORDER BY asset_id, kind, id DESC")))
    n_jobs = _batches(conn, jobs, "SELECT id, kind, result AS data FROM jobs WHERE id = ANY(:ids)",
                      "UPDATE jobs SET facts = CAST(:s AS jsonb) WHERE id = :id", job_facts.summarize)
    return n_snaps, n_jobs


def upgrade() -> None:
    backfill(op.get_bind())


def downgrade() -> None:
    pass
