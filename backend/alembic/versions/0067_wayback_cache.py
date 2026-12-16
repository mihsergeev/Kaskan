"""Кэш списка адресов из веб-архива (внешний скан, источник wayback).

wayback_cache - последний успешный ответ CDX web.archive.org по имени хоста: адреса из архива (без ответов
сайтов), когда получены, с каким лимитом строк и обрезан ли ответ. Пишет и читает бэкенд по запросу сканера
(/internal/jobs/{id}/wayback), запись старше 7 дней не отдается и удаляется.

Откат: таблица удаляется, сканер снова спрашивает архив в каждом скане.

Revision ID: 0067
Revises: 0066
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0067"
down_revision = "0066"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "wayback_cache",
        sa.Column("host", sa.String(253), primary_key=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("max_rows", sa.Integer(), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("truncated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("rows", postgresql.JSONB(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("wayback_cache")
