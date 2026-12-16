"""Ретро-сопоставление служб внешнего скана и повтор зависших задач (app/match/services.py).

jobs.svc_inputs - метка базы уязвимостей (версия базы Grype, поколения vulns и cve, версия правил),
с которой задача сопоставлена последний раз: если метка сменилась, matcher пересопоставляет
последний внешний скан объекта без нового скана. jobs.svc_cache - результат Grype по SBOM служб
с версией базы и хэшем SBOM: при смене KEV или записей CNA Grype не перезапускается.
jobs.svc_at и jobs.svc_attempts - когда matcher взял задачу и сколько раз: задача, которая
висит в running (matcher упал посреди), возвращается в очередь, после нескольких попыток - failed.

Индексы частичные: ix_jobs_svc_running держит только взятые задачи, ix_jobs_svc_latest - задачи
с инвентарем служб (последний скан объекта).

Откат: колонки и индексы удаляются, сопоставление служб снова только при новом скане.

Revision ID: 0061
Revises: 0060
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0061"
down_revision = "0060"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("svc_inputs", sa.String(200), nullable=False, server_default=""))
    op.add_column("jobs", sa.Column("svc_cache", JSONB(), nullable=True))
    op.add_column("jobs", sa.Column("svc_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("jobs", sa.Column("svc_attempts", sa.SmallInteger(), nullable=False, server_default="0"))
    op.create_index("ix_jobs_svc_running", "jobs", ["id"], postgresql_where=sa.text("svc_match = 'running'"))
    op.create_index("ix_jobs_svc_latest", "jobs", ["asset_id", "id"], postgresql_where=sa.text("svc_match <> ''"))


def downgrade() -> None:
    op.drop_index("ix_jobs_svc_latest", table_name="jobs")
    op.drop_index("ix_jobs_svc_running", table_name="jobs")
    op.drop_column("jobs", "svc_attempts")
    op.drop_column("jobs", "svc_at")
    op.drop_column("jobs", "svc_cache")
    op.drop_column("jobs", "svc_inputs")
