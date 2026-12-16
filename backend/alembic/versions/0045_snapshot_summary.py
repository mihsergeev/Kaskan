"""Короткие факты снимка: host_snapshots.summary.

Список объектов (бейджи «N контейнеров», ОС) и первая страница отчета на обзоре читали их из
host_snapshots.report - большого JSONB в TOAST, который распаковывался по каждому объекту. Теперь
при сохранении снимка считается маленький JSONB summary (app/snapshot_facts.py, слушатель ORM в
app/models.py), а списки читают только его.

Заполнение: только последние снимки каждого объекта (последний в каждом режиме сбора - этим
пользуются и список, и отчеты), батчами по BATCH снимков, чтобы не держать в памяти все отчеты.
Старые снимки остаются с '{}': в списках они не участвуют.

Откат: столбец удаляется.

Revision ID: 0045
Revises: 0044
"""

import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

from app.snapshot_facts import summarize

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None

BATCH = 100


def backfill(conn) -> int:
    """summary последних снимков; возвращает, сколько снимков заполнено (для теста)."""
    # последний по id в каждом режиме (отчеты) и последний по времени сбора (список объектов)
    ids = sorted(r[0] for r in conn.execute(sa.text(
        "(SELECT DISTINCT ON (asset_id, mode) id FROM host_snapshots ORDER BY asset_id, mode, id DESC)"
        " UNION "
        "(SELECT DISTINCT ON (asset_id) id FROM host_snapshots ORDER BY asset_id, collected_at DESC)")))
    update = sa.text("UPDATE host_snapshots SET summary = CAST(:s AS jsonb) WHERE id = :id")
    done = 0
    for i in range(0, len(ids), BATCH):
        rows = conn.execute(sa.text("SELECT id, mode, report FROM host_snapshots WHERE id = ANY(:ids)")
                            .bindparams(ids=ids[i:i + BATCH])
                            .columns(id=sa.Integer, mode=sa.String, report=JSONB)).all()
        params = [{"id": sid, "s": json.dumps(summarize(mode, report))} for sid, mode, report in rows]
        if params:
            conn.execute(update, params)
            done += len(params)
    return done


def upgrade() -> None:
    op.add_column("host_snapshots", sa.Column("summary", JSONB, nullable=False,
                                              server_default=sa.text("'{}'::jsonb")))
    backfill(op.get_bind())


def downgrade() -> None:
    op.drop_column("host_snapshots", "summary")
