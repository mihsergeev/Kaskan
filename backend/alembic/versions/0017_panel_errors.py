"""Журнал ошибок самой панели.

Revision ID: 0017
Revises: 0016
"""

import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "panel_errors",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fp", sa.String(40), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("action", sa.String(200), nullable=False, server_default=""),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("status", sa.Integer(), nullable=True),
        sa.Column("username", sa.String(64), nullable=False, server_default=""),
        sa.Column("page", sa.String(300), nullable=False, server_default=""),
        sa.Column("version", sa.String(32), nullable=False, server_default=""),
        sa.Column("count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("reopened", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index("ix_panel_errors_fp", "panel_errors", ["fp"])
    op.create_index("ix_panel_errors_source", "panel_errors", ["source"])
    op.create_index("ix_panel_errors_last_at", "panel_errors", ["last_at"])
    op.create_index("ix_panel_errors_resolved", "panel_errors", ["resolved"])


def downgrade() -> None:
    op.drop_table("panel_errors")
