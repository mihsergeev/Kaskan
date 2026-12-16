"""Время сборки SBOM образа: агент не пересобирает SBOM образов, свежий SBOM которых есть в панели.

image_sboms.sbom_at - когда агент собрал этот SBOM. Строки пишутся заново при каждом отчете, и
образ, помеченный агентом sbom_cached, получает прежний SBOM вместе с прежним sbom_at: так панель
знает возраст SBOM и раз в неделю дает агенту пересобрать его (fresh_image_ids в app/collector/report.py).

Заполняется временем снимка для строк с SBOM. Откат убирает столбец: старый код его не знает.

Revision ID: 0050
Revises: 0049
"""

import sqlalchemy as sa
from alembic import op

revision = "0050"
down_revision = "0049"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("image_sboms", sa.Column("sbom_at", sa.DateTime(timezone=True), nullable=True))
    op.execute("UPDATE image_sboms i SET sbom_at = s.collected_at FROM host_snapshots s "
               "WHERE s.id = i.snapshot_id AND i.sbom IS NOT NULL")


def downgrade() -> None:
    op.drop_column("image_sboms", "sbom_at")
