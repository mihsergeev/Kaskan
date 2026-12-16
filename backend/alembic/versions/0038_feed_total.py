"""Сколько всего в базе у источника: feed_state.total.

last_items - записи, полученные за последний проход (у CVE List, NVD и OSV это только изменения),
поэтому на странице источников оно выглядело размером базы и путало. total считает сервис feeds
после каждого прохода: записи источника в базе, у шаблонов Nuclei - число шаблонов, у баз Trivy и
Grype - размер базы в байтах. NULL - еще не считали (feeds досчитывает при старте).

Откат: столбец удаляется, страница снова показывает только last_items.

Revision ID: 0038
Revises: 0033
"""

import sqlalchemy as sa
from alembic import op

revision = "0038"
down_revision = "0033"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("feed_state", sa.Column("total", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("feed_state", "total")
