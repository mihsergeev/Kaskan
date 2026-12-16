"""Тег выпуска Go-модуля по ревизии исходников (app/go_tags.py).

go_revisions - очередь и ответы proxy.golang.org: какой тег выпуска у коммита, из которого собран
основной модуль Go-бинарника с псевдоверсией. Ставит в очередь бэкенд (карточка находки), отвечает
feeds. Справка для разбора: находки и сопоставление не меняются.

Откат: таблица удаляется, карточка снова показывает только ревизию.

Revision ID: 0059
Revises: 0058
"""

import sqlalchemy as sa
from alembic import op

revision = "0059"
down_revision = "0058"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "go_revisions",
        sa.Column("module", sa.String(300), primary_key=True),
        sa.Column("revision", sa.String(64), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("version", sa.String(100), nullable=False, server_default=""),
        sa.Column("ref", sa.String(200), nullable=False, server_default=""),
        sa.Column("error", sa.String(300), nullable=False, server_default=""),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("checked_at", sa.DateTime(timezone=True)),
    )


def downgrade() -> None:
    op.drop_table("go_revisions")
