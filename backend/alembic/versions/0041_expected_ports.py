"""Порты, нужные снаружи: assets.expected_ports.

Блок «Что видно из интернета» в карточке объекта: оператор отмечает порт нужным снаружи
(«Нужен снаружи»), и он больше не помечается как нестандартный или опасный по справочнику
служб. Значения - протокол и порт: tcp/8443.

Откат: столбец удаляется, отметки пропадают, порты снова получают пометку по справочнику.

Revision ID: 0041
Revises: 0040
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("expected_ports", postgresql.ARRAY(sa.String(16)), nullable=False,
                                      server_default="{}"))


def downgrade() -> None:
    op.drop_column("assets", "expected_ports")
