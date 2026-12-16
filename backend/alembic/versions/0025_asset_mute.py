"""Заглушение объекта и пометка заглушенных событий.

assets.mute_* - режим (all - скрыть все, below - только ниже порога), порог,
срок (NULL - бессрочно), причина, кто и когда включил. alerts.muted - событие
по заглушенному объекту: в ленте есть, в каналы не уходит.

Revision ID: 0025
Revises: 0024
"""

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("mute_mode", sa.String(8), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("mute_min", sa.String(8), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("mute_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("assets", sa.Column("mute_reason", sa.String(500), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("mute_by", sa.String(64), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("mute_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(op.f("ck_assets_mute_mode"), "assets", "mute_mode IN ('', 'all', 'below')")
    op.create_check_constraint(op.f("ck_assets_mute_min"), "assets", "mute_min IN ('', 'critical', 'high')")
    op.add_column("alerts", sa.Column("muted", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("alerts", "muted")
    op.drop_constraint(op.f("ck_assets_mute_min"), "assets", type_="check")
    op.drop_constraint(op.f("ck_assets_mute_mode"), "assets", type_="check")
    for col in ("mute_at", "mute_by", "mute_reason", "mute_until", "mute_min", "mute_mode"):
        op.drop_column("assets", col)
