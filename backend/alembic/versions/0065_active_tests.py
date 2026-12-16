"""Активные проверки веб-приложения (DAST) на объекте.

assets.active_tests - администратор разрешил внешнему скану обходить сайт GET-запросами и запускать
DAST-шаблоны nuclei (кто и когда - active_tests_by/_at). Действует только вместе с одобрением объекта
или подтвержденным владением (app/jobs.py, ключ active в задаче сканера). Новая колонка - false у всех
объектов: до явного включения ничего не меняется.

Откат: колонки удаляются, находки источника dast остаются как есть (новых не будет).

Revision ID: 0065
Revises: 0064
"""

import sqlalchemy as sa
from alembic import op

revision = "0065"
down_revision = "0064"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("active_tests", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("assets", sa.Column("active_tests_by", sa.String(64), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("active_tests_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for col in ("active_tests_at", "active_tests_by", "active_tests"):
        op.drop_column("assets", col)
