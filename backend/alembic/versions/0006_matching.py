"""Сопоставление пакетов с уязвимостями: диапазоны OSV, приоритеты находок

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "osv_affected",
        sa.Column("id", sa.BigInteger, primary_key=True),
        sa.Column("advisory_id", sa.String(128), nullable=False),
        sa.Column("ecosystem", sa.String(64), nullable=False),
        sa.Column("package", sa.String(200), nullable=False),
        sa.Column("ranges", postgresql.JSONB, nullable=False),
    )
    op.create_index("ix_osv_affected_eco_pkg", "osv_affected", ["ecosystem", "package"])
    op.create_index("ix_osv_affected_advisory_id", "osv_affected", ["advisory_id"])

    op.create_table(
        "host_match",
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("snapshot_id", sa.Integer, nullable=False),
        sa.Column("osv_generation", sa.String(40), nullable=False, server_default=""),
        sa.Column("trivy_db", sa.String(64), nullable=False, server_default=""),
        sa.Column("grype_db", sa.String(64), nullable=False, server_default=""),
        sa.Column("matched_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("duration_ms", sa.Integer, nullable=False, server_default="0"),
        sa.Column("stats", postgresql.JSONB, nullable=False, server_default="{}"),
        sa.Column("error", sa.String(500), nullable=False, server_default=""),
    )

    for col in (
        sa.Column("priority", sa.String(2), nullable=False, server_default=""),
        sa.Column("due_at", TS),
        sa.Column("package", sa.String(200), nullable=False, server_default=""),
        sa.Column("package_version", sa.String(200), nullable=False, server_default=""),
        sa.Column("fix_version", sa.String(200), nullable=False, server_default=""),
        sa.Column("engines", postgresql.ARRAY(sa.String(16)), nullable=False, server_default="{}"),
        sa.Column("needs_review", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("exposed", sa.Boolean, nullable=False, server_default=sa.false()),
    ):
        op.add_column("findings", col)
    op.create_index("ix_findings_asset_source", "findings", ["asset_id", "source"])

    # Диапазоны OSV появились только сейчас: источник перечитывается целиком.
    op.execute("UPDATE feed_state SET cursor = '', next_run_at = now() WHERE name = 'osv'")


def downgrade() -> None:
    op.drop_index("ix_findings_asset_source", table_name="findings")
    for col in ("exposed", "needs_review", "engines", "fix_version", "package_version", "package", "due_at",
                "priority"):
        op.drop_column("findings", col)
    op.drop_table("host_match")
    op.drop_table("osv_affected")
