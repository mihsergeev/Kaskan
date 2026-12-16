"""Оценка защищенности: результаты проверок и принятые отклонения

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "hardening_results",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("snapshot_id", sa.Integer, sa.ForeignKey("host_snapshots.id", ondelete="SET NULL")),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("version", sa.Integer, nullable=False, server_default="1"),
        sa.Column("computed_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("collected_at", TS),
        sa.Column("checks", postgresql.JSONB, nullable=False, server_default="[]"),
    )
    op.create_index("ix_hardening_results_asset", "hardening_results", ["asset_id", "computed_at"])
    op.create_table(
        "hardening_waivers",
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("check_id", sa.String(64), primary_key=True),
        sa.Column("note", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("hardening_waivers")
    op.drop_index("ix_hardening_results_asset", table_name="hardening_results")
    op.drop_table("hardening_results")
