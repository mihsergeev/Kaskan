"""Системный объект «эта панель» для самопроверки.

assets.system: "" - обычный объект, panel - объект самой панели (app/selfcheck). Такой объект
создает бэкенд, удалить его, сменить адрес или запустить по нему сканы нельзя. Объект панели
один: частичный уникальный индекс по непустому system.

Откат: столбец и индекс удаляются, объект панели остается обычным сервером, который можно удалить.

Revision ID: 0033
Revises: 0031
"""

import sqlalchemy as sa
from alembic import op

revision = "0033"
down_revision = "0031"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("system", sa.String(16), nullable=False, server_default=""))
    op.create_check_constraint(op.f("ck_assets_system"), "assets", "system IN ('', 'panel')")
    op.create_index("uq_assets_system", "assets", ["system"], unique=True, postgresql_where=sa.text("system <> ''"))


def downgrade() -> None:
    op.drop_index("uq_assets_system", table_name="assets")
    op.drop_constraint(op.f("ck_assets_system"), "assets", type_="check")
    op.drop_column("assets", "system")
