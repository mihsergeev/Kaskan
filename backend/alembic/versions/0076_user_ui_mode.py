"""Вид интерфейса пользователя (users.ui_mode): full - полный, для инженера ИБ, simple - простой.

Это только представление: что видно и как разложено в интерфейсе. Права по-прежнему задает роль, простой вид
на сервере ничего не открывает и не закрывает. Существующим пользователям - full, ничего не меняется молча.
Вид для новых пользователей задает админ (app_settings ui_mode_default, app/api/users.py).

Откат: колонка удаляется.

Revision ID: 0076
Revises: 0075
"""

import sqlalchemy as sa
from alembic import op

revision = "0076"
down_revision = "0075"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("ui_mode", sa.String(8), nullable=False, server_default="full"))
    op.create_check_constraint(op.f("ck_users_ui_mode"), "users", "ui_mode IN ('full', 'simple')")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_users_ui_mode"), "users", type_="check")
    op.drop_column("users", "ui_mode")
