"""Узлы проверки: проверка портов сервера с чужого адреса (app/probe.py).

probe_nodes - узлы (kaskan-agent probe): токены только хэшами, адрес узла, сборка, выданное
задание. probe_results - результат узла по (сервер, адрес, порт): open | closed | filtered | error
и время. probe_checks - когда узел последний раз проверил сервер: по нему панель решает,
пора ли выдать сервер снова.

Без узлов ничего не меняется: «Что видно из интернета» строится как раньше.

Откат: таблицы удаляются вместе с результатами.

Revision ID: 0055
Revises: 0054
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0055"
down_revision = "0054"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "probe_nodes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("enroll_token_hash", sa.String(64), nullable=True, unique=True),
        sa.Column("enroll_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("node_token_hash", sa.String(64), nullable=True, unique=True),
        sa.Column("remote_ip", sa.String(64), nullable=False, server_default=""),
        sa.Column("hostname", sa.String(255), nullable=False, server_default=""),
        sa.Column("version", sa.String(32), nullable=False, server_default=""),
        sa.Column("build", sa.String(64), nullable=False, server_default=""),
        sa.Column("arch", sa.String(8), nullable=False, server_default=""),
        sa.Column("released", sa.DateTime(timezone=True), nullable=True),
        sa.Column("auto_update", sa.Boolean(), nullable=True),
        sa.Column("update_status", sa.String(16), nullable=False, server_default=""),
        sa.Column("update_error", sa.String(300), nullable=False, server_default=""),
        sa.Column("task", postgresql.JSONB(), nullable=True),
        sa.Column("task_issued_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_report_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=False, server_default=""),
        sa.Column("installed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('pending', 'active')", name="status"),
    )
    op.create_table(
        "probe_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("node_id", sa.Integer(), sa.ForeignKey("probe_nodes.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ip", sa.String(64), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("rtt_ms", sa.Integer(), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("node_id", "asset_id", "ip", "port", name="uq_probe_results_node_asset_ip_port"),
        sa.CheckConstraint("state IN ('open', 'closed', 'filtered', 'error')", name="state"),
    )
    op.create_index("ix_probe_results_asset", "probe_results", ["asset_id"])
    op.create_table(
        "probe_checks",
        sa.Column("node_id", sa.Integer(), sa.ForeignKey("probe_nodes.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_probe_checks_asset_id", "probe_checks", ["asset_id"])


def downgrade() -> None:
    op.drop_table("probe_checks")
    op.drop_table("probe_results")
    op.drop_table("probe_nodes")
