"""Коллектор: подключения серверов, снимки и пакеты

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "host_connections",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("enroll_token_hash", sa.String(64), unique=True),
        sa.Column("enroll_expires_at", TS),
        sa.Column("agent_token_hash", sa.String(64), unique=True),
        sa.Column("ssh_user", sa.String(32), nullable=False, server_default="kaskan-audit"),
        sa.Column("ssh_port", sa.Integer, nullable=False, server_default="22"),
        sa.Column("ssh_from", sa.String(255), nullable=False, server_default=""),
        sa.Column("host_keys", postgresql.ARRAY(sa.Text), nullable=False, server_default="{}"),
        sa.Column("ttl_minutes", sa.Integer),
        sa.Column("expires_at", TS),
        sa.Column("interval_minutes", sa.Integer, nullable=False, server_default="720"),
        sa.Column("collect_requested_at", TS),
        sa.Column("collect_started_at", TS),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("agent_version", sa.String(32), nullable=False, server_default=""),
        sa.Column("remote_ip", sa.String(64), nullable=False, server_default=""),
        sa.Column("last_seen_at", TS),
        sa.Column("last_report_at", TS),
        sa.Column("last_error", sa.String(500), nullable=False, server_default=""),
        sa.Column("installed_at", TS),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("mode IN ('ssh', 'agent', 'once')", name="ck_host_connections_mode"),
        sa.CheckConstraint("status IN ('pending', 'active', 'done', 'expired', 'revoked')",
                           name="ck_host_connections_status"),
    )
    op.create_index("ix_host_connections_asset_id", "host_connections", ["asset_id"])

    op.create_table(
        "host_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("connection_id", sa.Integer, sa.ForeignKey("host_connections.id", ondelete="SET NULL")),
        sa.Column("job_id", sa.Integer, sa.ForeignKey("jobs.id", ondelete="SET NULL")),
        sa.Column("mode", sa.String(8), nullable=False),
        sa.Column("collected_at", TS, nullable=False),
        sa.Column("received_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("agent_version", sa.String(32), nullable=False, server_default=""),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("os_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("os_version", sa.String(64), nullable=False, server_default=""),
        sa.Column("package_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("sbom_components", sa.Integer, nullable=False, server_default="0"),
        sa.Column("size_bytes", sa.Integer, nullable=False, server_default="0"),
        sa.Column("report", postgresql.JSONB, nullable=False),
        sa.Column("sbom", sa.LargeBinary),
    )
    op.create_index("ix_host_snapshots_asset_collected", "host_snapshots", ["asset_id", "collected_at"])

    op.create_table(
        "host_packages",
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("snapshot_id", sa.Integer, sa.ForeignKey("host_snapshots.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("origin", sa.String(8), nullable=False),
        sa.Column("type", sa.String(32), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("version", sa.String(200), nullable=False, server_default=""),
        sa.Column("arch", sa.String(32), nullable=False, server_default=""),
        sa.Column("source", sa.String(200), nullable=False, server_default=""),
        sa.Column("source_version", sa.String(200), nullable=False, server_default=""),
        sa.Column("purl", sa.String(500), nullable=False, server_default=""),
        sa.Column("location", sa.String(500), nullable=False, server_default=""),
    )
    op.create_index("ix_host_packages_asset", "host_packages", ["asset_id"])
    op.create_index("ix_host_packages_name", "host_packages", ["name"])
    op.create_index("ix_host_packages_snapshot_id", "host_packages", ["snapshot_id"])


def downgrade() -> None:
    op.drop_table("host_packages")
    op.drop_table("host_snapshots")
    op.drop_table("host_connections")
