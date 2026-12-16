"""Активы, группы, область сканирования, расписания, задачи

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-22
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "asset_groups",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("description", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("name", name="uq_asset_groups_name"),
    )

    op.create_table(
        "assets",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("criticality", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("group_id", sa.Integer, sa.ForeignKey("asset_groups.id", ondelete="SET NULL",
                  name="fk_assets_group_id_asset_groups")),
        sa.Column("tags", postgresql.ARRAY(sa.String(32)), nullable=False, server_default="{}"),
        sa.Column("owner", sa.String(128), nullable=False, server_default=""),
        sa.Column("notes", sa.Text, nullable=False, server_default=""),
        sa.Column("verify_token", sa.String(64), nullable=False),
        sa.Column("verified_method", sa.String(16), nullable=False, server_default=""),
        sa.Column("verified_at", TS),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("last_job_at", TS),
        sa.CheckConstraint("kind IN ('site', 'host', 'network', 'cluster')", name="ck_assets_kind"),
        sa.CheckConstraint("criticality IN ('critical', 'high', 'medium', 'low')", name="ck_assets_criticality"),
        sa.UniqueConstraint("kind", "target", name="uq_assets_kind_target"),
    )
    op.create_index("ix_assets_group_id", "assets", ["group_id"])

    op.create_table(
        "scope_rules",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("value", sa.String(255), nullable=False),
        sa.Column("note", sa.String(255), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("kind IN ('cidr', 'domain')", name="ck_scope_rules_kind"),
        sa.UniqueConstraint("kind", "value", name="uq_scope_rules_kind_value"),
    )

    op.create_table(
        "schedules",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE",
                  name="fk_schedules_asset_id_assets"), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("profile", sa.String(16), nullable=False),
        sa.Column("interval_minutes", sa.Integer, nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("next_run_at", TS, nullable=False),
        sa.Column("last_run_at", TS),
        sa.Column("last_status", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_schedules_asset_id", "schedules", ["asset_id"])
    op.create_index("ix_schedules_next_run_at", "schedules", ["next_run_at"])

    op.create_table(
        "jobs",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("asset_id", sa.Integer, sa.ForeignKey("assets.id", ondelete="CASCADE",
                  name="fk_jobs_asset_id_assets"), nullable=False),
        sa.Column("schedule_id", sa.Integer, sa.ForeignKey("schedules.id", ondelete="SET NULL",
                  name="fk_jobs_schedule_id_schedules")),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("profile", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="queued"),
        sa.Column("priority", sa.Integer, nullable=False, server_default="100"),
        sa.Column("requested_by", sa.String(64), nullable=False, server_default=""),
        sa.Column("runner", sa.String(64), nullable=False, server_default=""),
        sa.Column("cancel_requested", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("progress", sa.Integer, nullable=False, server_default="0"),
        sa.Column("message", sa.String(255), nullable=False, server_default=""),
        sa.Column("targets", postgresql.JSONB),
        sa.Column("result", postgresql.JSONB),
        sa.Column("error", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
        sa.Column("started_at", TS),
        sa.Column("heartbeat_at", TS),
        sa.Column("finished_at", TS),
        sa.CheckConstraint("status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')",
                           name="ck_jobs_status"),
        sa.CheckConstraint("profile IN ('passive', 'standard', 'deep')", name="ck_jobs_profile"),
    )
    op.create_index("ix_jobs_asset_id", "jobs", ["asset_id"])
    op.create_index("ix_jobs_queue", "jobs", ["status", "priority", "id"])
    # одна активная задача на актив и вид проверки: защита от дублей на уровне базы
    op.create_index("uq_jobs_active_asset_kind", "jobs", ["asset_id", "kind"], unique=True,
                    postgresql_where=sa.text("status IN ('queued', 'running')"))

    op.create_table(
        "app_settings",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text, nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_table("app_settings")
    op.drop_table("jobs")
    op.drop_table("schedules")
    op.drop_table("scope_rules")
    op.drop_table("assets")
    op.drop_table("asset_groups")
