"""База уязвимостей: CVE, OSV, сроки поддержки, состояние источников

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-22
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)
JSONB = postgresql.JSONB


def upgrade() -> None:
    # поиск по подстроке в названиях CVE и бюллетеней
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    op.create_table(
        "vulns",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("state", sa.String(16), nullable=False, server_default="PUBLISHED"),
        sa.Column("published", TS),
        sa.Column("modified", TS),
        sa.Column("title", sa.String(500), nullable=False, server_default=""),
        sa.Column("description", sa.Text, nullable=False, server_default=""),
        sa.Column("cvss_score", sa.Float),
        sa.Column("cvss_version", sa.String(8), nullable=False, server_default=""),
        sa.Column("cvss_vector", sa.String(200), nullable=False, server_default=""),
        sa.Column("cvss_source", sa.String(32), nullable=False, server_default=""),
        sa.Column("severity", sa.String(16), nullable=False, server_default=""),
        sa.Column("cwes", postgresql.ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("references", postgresql.ARRAY(sa.String(500)), nullable=False, server_default="{}"),
        sa.Column("affected", JSONB, nullable=False, server_default="[]"),
        sa.Column("assigner", sa.String(64), nullable=False, server_default=""),
        sa.Column("nvd_status", sa.String(32), nullable=False, server_default=""),
        sa.Column("kev", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("kev_added", TS),
        sa.Column("kev_due", TS),
        sa.Column("kev_ransomware", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("kev_name", sa.String(300), nullable=False, server_default=""),
        sa.Column("epss", sa.Float),
        sa.Column("epss_percentile", sa.Float),
        sa.Column("exploits", JSONB, nullable=False, server_default="[]"),
        sa.Column("sources", postgresql.ARRAY(sa.String(16)), nullable=False, server_default="{}"),
        sa.Column("first_seen_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_vulns_published", "vulns", ["published"])
    op.create_index("ix_vulns_first_seen", "vulns", ["first_seen_at"])
    op.create_index("ix_vulns_kev", "vulns", ["kev"], postgresql_where=sa.text("kev"))
    op.create_index("ix_vulns_epss", "vulns", ["epss"])
    op.execute("CREATE INDEX ix_vulns_title_trgm ON vulns USING gin (title gin_trgm_ops)")

    op.create_table(
        "osv_advisories",
        sa.Column("id", sa.String(128), primary_key=True),
        sa.Column("ecosystem", sa.String(64), nullable=False),
        sa.Column("aliases", postgresql.ARRAY(sa.String(64)), nullable=False, server_default="{}"),
        sa.Column("packages", postgresql.ARRAY(sa.String(200)), nullable=False, server_default="{}"),
        sa.Column("affected", JSONB, nullable=False, server_default="[]"),
        sa.Column("summary", sa.String(500), nullable=False, server_default=""),
        sa.Column("published", TS),
        sa.Column("modified", TS),
        sa.Column("withdrawn", TS),
    )
    op.create_index("ix_osv_advisories_ecosystem", "osv_advisories", ["ecosystem"])
    op.execute("CREATE INDEX ix_osv_aliases ON osv_advisories USING gin (aliases)")
    op.execute("CREATE INDEX ix_osv_packages ON osv_advisories USING gin (packages)")

    op.create_table(
        "eol_products",
        sa.Column("name", sa.String(100), primary_key=True),
        sa.Column("label", sa.String(200), nullable=False, server_default=""),
        sa.Column("category", sa.String(64), nullable=False, server_default=""),
        sa.Column("releases", JSONB, nullable=False, server_default="[]"),
        sa.Column("updated_at", TS, nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "feed_state",
        sa.Column("name", sa.String(32), primary_key=True),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("status", sa.String(16), nullable=False, server_default="idle"),
        sa.Column("cursor", sa.Text, nullable=False, server_default=""),
        sa.Column("last_run_at", TS),
        sa.Column("last_success_at", TS),
        sa.Column("last_error", sa.Text, nullable=False, server_default=""),
        sa.Column("last_items", sa.Integer, nullable=False, server_default="0"),
        sa.Column("duration_ms", sa.Integer, nullable=False, server_default="0"),
        sa.Column("next_run_at", TS),
    )


def downgrade() -> None:
    op.drop_table("feed_state")
    op.drop_table("eol_products")
    op.drop_table("osv_advisories")
    op.drop_table("vulns")
