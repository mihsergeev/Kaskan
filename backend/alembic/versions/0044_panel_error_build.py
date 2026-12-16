"""Журнал ошибок панели: номер сборки и пометка «старая вкладка».

build - сборка, в которой случилась ошибка (app/buildinfo.py): у ошибки интерфейса - сборка
вкладки, у остальных - бэкенда. stale - ошибка пришла из вкладки, открытой до выката: ее
сборка старше той, что уже раздает панель. Такие ошибки обычно лечит перезагрузка страницы.

Откат: столбцы удаляются, номера сборок у записанных ошибок пропадают.

Revision ID: 0044
Revises: 0043
"""

import sqlalchemy as sa
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("panel_errors", sa.Column("build", sa.String(32), nullable=False, server_default=""))
    op.add_column("panel_errors", sa.Column("stale", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("panel_errors", "stale")
    op.drop_column("panel_errors", "build")
