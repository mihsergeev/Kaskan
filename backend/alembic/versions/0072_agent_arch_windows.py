"""Архитектура сборки агента Windows (host_connections.agent_arch).

Агент Windows сообщает windows-amd64, legacy-сборка - windows-amd64-legacy (20 символов): в String(8) они не
помещались, и панель сохраняла пустую строку - состояние сборки агента сравнивалось не с той платформой.

Откат: значения длиннее 8 символов становятся пустыми, колонка снова String(8).

Revision ID: 0072
Revises: 0071
"""

import sqlalchemy as sa
from alembic import op

revision = "0072"
down_revision = "0071"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("host_connections", "agent_arch", type_=sa.String(32), existing_type=sa.String(8),
                    existing_nullable=False, existing_server_default="")


def downgrade() -> None:
    op.execute("UPDATE host_connections SET agent_arch = '' WHERE length(agent_arch) > 8")
    op.alter_column("host_connections", "agent_arch", type_=sa.String(8), existing_type=sa.String(32),
                    existing_nullable=False, existing_server_default="")
