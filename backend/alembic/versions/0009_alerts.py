"""Мониторинг и оповещения: события, каналы, наблюдение, поверхность атаки

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False, server_default="info"),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="SET NULL")),
        sa.Column("text_ru", sa.String(1000), nullable=False, server_default=""),
        sa.Column("text_en", sa.String(1000), nullable=False, server_default=""),
        sa.Column("details", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("link", sa.String(200), nullable=False, server_default=""),
        sa.Column("dedup_key", sa.String(200), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_alerts_created", "alerts", ["created_at"])
    op.create_index("ix_alerts_dedup", "alerts", ["dedup_key"])
    op.create_table(
        "notify_channels",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("type", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("config", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("min_severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("kinds", postgresql.ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("mode", sa.String(8), nullable=False, server_default="instant"),
        sa.Column("digest_hour", sa.Integer, nullable=False, server_default="8"),
        sa.Column("language", sa.String(2), nullable=False, server_default="ru"),
        sa.Column("last_alert_id", sa.Integer, nullable=False, server_default="0"),
        sa.Column("fail_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("next_try_at", TS),
        sa.Column("last_digest_at", TS),
        sa.Column("last_ok_at", TS),
        sa.Column("last_error", sa.String(500), nullable=False, server_default=""),
        sa.Column("pending_action", sa.String(16), nullable=False, server_default=""),
        sa.Column("discovered", postgresql.JSONB, nullable=False, server_default="[]"),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "notify_deliveries",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("channel_id", sa.Integer, sa.ForeignKey("notify_channels.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", sa.Integer, sa.ForeignKey("alerts.id", ondelete="SET NULL")),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("status", sa.String(8), nullable=False),
        sa.Column("error", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_notify_deliveries_channel", "notify_deliveries", ["channel_id", "id"])
    op.create_table(
        "watch_terms",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("term", sa.String(100), nullable=False, unique=True),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "surface_names",
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("name", sa.String(255), primary_key=True),
        sa.Column("first_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_table(
        "domain_status",
        sa.Column("domain", sa.String(255), primary_key=True),
        sa.Column("expires_at", TS),
        sa.Column("registrar", sa.String(200), nullable=False, server_default=""),
        sa.Column("checked_at", TS),
        sa.Column("error", sa.String(300), nullable=False, server_default=""),
    )


def downgrade() -> None:
    for t in ("domain_status", "surface_names", "watch_terms", "notify_deliveries", "notify_channels"):
        op.drop_table(t)
    op.drop_index("ix_alerts_dedup", table_name="alerts")
    op.drop_index("ix_alerts_created", table_name="alerts")
    op.drop_table("alerts")
