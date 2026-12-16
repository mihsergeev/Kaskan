"""Находки и их история

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-22
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE",
                  name="fk_findings_asset_id_assets"), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("rule_id", sa.String(160), nullable=False),
        sa.Column("title", sa.String(300), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="open"),
        sa.Column("location", sa.String(300), nullable=False, server_default=""),
        sa.Column("evidence", sa.Text, nullable=False, server_default=""),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("remediation", sa.Text, nullable=False, server_default=""),
        sa.Column("cves", postgresql.ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("cvss", sa.Float),
        sa.Column("references", postgresql.ARRAY(sa.String(500)), nullable=False, server_default="{}"),
        sa.Column("first_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("fixed_at", TS),
        sa.Column("last_job_id", sa.Integer, sa.ForeignKey("jobs.id", ondelete="SET NULL",
                  name="fk_findings_last_job_id_jobs")),
        sa.Column("status_note", sa.String(1000), nullable=False, server_default=""),
        sa.Column("status_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("accepted_until", TS),
        sa.CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info')", name="ck_findings_severity"),
        sa.CheckConstraint("status IN ('open', 'fixed', 'accepted', 'false_positive')", name="ck_findings_status"),
        sa.UniqueConstraint("asset_id", "fingerprint", name="uq_findings_asset_fingerprint"),
    )
    op.create_index("ix_findings_asset_id", "findings", ["asset_id"])
    op.create_index("ix_findings_status_severity", "findings", ["status", "severity"])

    op.create_table(
        "finding_events",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("finding_id", sa.Integer, sa.ForeignKey("findings.id", ondelete="CASCADE",
                  name="fk_finding_events_finding_id_findings"), nullable=False),
        sa.Column("ts", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("username", sa.String(64), nullable=False, server_default=""),
        sa.Column("note", sa.String(1000), nullable=False, server_default=""),
        sa.Column("job_id", sa.Integer),
    )
    op.create_index("ix_finding_events_finding_id", "finding_events", ["finding_id"])


def downgrade() -> None:
    op.drop_table("finding_events")
    op.drop_table("findings")
