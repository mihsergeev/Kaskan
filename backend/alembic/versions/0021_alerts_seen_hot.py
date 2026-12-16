"""Новые события и скрытое «Горячее» у учетки.

alerts_seen_at - когда учетка последний раз видела ленту событий; у уже
существующих учеток - время миграции, чтобы старые события не стали «новыми».

Revision ID: 0021
Revises: 0018
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0021"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("alerts_seen_at", sa.DateTime(timezone=True), nullable=False,
                                     server_default=sa.func.now()))
    op.add_column("users", sa.Column("hot_hidden", postgresql.ARRAY(sa.String(32)), nullable=False,
                                     server_default="{}"))


def downgrade() -> None:
    op.drop_column("users", "hot_hidden")
    op.drop_column("users", "alerts_seen_at")
