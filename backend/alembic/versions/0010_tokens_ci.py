"""Токены API и проверки SBOM из CI

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("prefix", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("scopes", postgresql.ARRAY(sa.String(16)), nullable=False, server_default="{}"),
        sa.Column("expires_at", TS),
        sa.Column("last_used_at", TS),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_api_tokens_user_id", "api_tokens", ["user_id"])
    op.create_table(
        "ci_checks",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("project", sa.String(128), nullable=False),
        sa.Column("ref", sa.String(128), nullable=False, server_default=""),
        sa.Column("fail_on", sa.String(2), nullable=False, server_default="P2"),
        sa.Column("format", sa.String(16), nullable=False, server_default=""),
        sa.Column("components", sa.Integer, nullable=False, server_default="0"),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("verdict", sa.String(8), nullable=False, server_default=""),
        sa.Column("result", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("error", sa.String(500), nullable=False, server_default=""),
        sa.Column("sbom", sa.LargeBinary),
        sa.Column("requested_by", sa.String(80), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("finished_at", TS),
    )
    op.create_index("ix_ci_checks_status", "ci_checks", ["status", "id"])


def downgrade() -> None:
    op.drop_index("ix_ci_checks_status", table_name="ci_checks")
    op.drop_table("ci_checks")
    op.drop_index("ix_api_tokens_user_id", table_name="api_tokens")
    op.drop_table("api_tokens")
