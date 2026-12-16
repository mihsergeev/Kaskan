"""Docker и Kubernetes: SBOM образов, доступ к API кластеров

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "image_sboms",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("snapshot_id", sa.Integer, sa.ForeignKey("host_snapshots.id", ondelete="CASCADE"), nullable=False),
        sa.Column("image_id", sa.String(80), nullable=False),
        sa.Column("image", sa.String(255), nullable=False),
        sa.Column("containers", postgresql.ARRAY(sa.String(128)), nullable=False, server_default="{}"),
        sa.Column("components", sa.Integer, nullable=False, server_default="0"),
        sa.Column("error", sa.String(300), nullable=False, server_default=""),
        sa.Column("sbom", sa.LargeBinary),
    )
    op.create_index("ix_image_sboms_asset", "image_sboms", ["asset_id"])
    op.create_table(
        "cluster_access",
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("token", sa.Text, nullable=False),
        sa.Column("ca_pem", sa.Text, nullable=False, server_default=""),
        sa.Column("subject", sa.String(255), nullable=False, server_default=""),
        sa.Column("token_fp", sa.String(64), nullable=False, server_default=""),
        sa.Column("interval_minutes", sa.Integer, nullable=False, server_default="720"),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_ok_at", TS),
        sa.Column("last_error", sa.String(500), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_table("cluster_access")
    op.drop_table("image_sboms")
