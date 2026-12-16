"""Службы внешнего скана против CVE (app/match/services.py).

jobs.svc_match - очередь matcher: внешний скан с инвентарем служб (продукт и версия на порту)
ставится в queued при приеме результата, matcher сопоставляет его с CVE (Grype по CPE и записи
CNA) и пишет находки источника svc. Частичный индекс держит только ждущие задачи.

Откат: колонка и индекс удаляются, находки svc остаются как есть (новых не будет).

Revision ID: 0060
Revises: 0059
"""

import sqlalchemy as sa
from alembic import op

revision = "0060"
down_revision = "0059"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("svc_match", sa.String(16), nullable=False, server_default=""))
    op.create_index("ix_jobs_svc_match", "jobs", ["id"], postgresql_where=sa.text("svc_match = 'queued'"))


def downgrade() -> None:
    op.drop_index("ix_jobs_svc_match", table_name="jobs")
    op.drop_column("jobs", "svc_match")
