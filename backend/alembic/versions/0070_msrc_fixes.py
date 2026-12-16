"""Исправления Microsoft для Windows из MSRC CVRF API (источник msrc).

msrc_fixes - строка на (CVE, продукт Windows, KB): сборка с исправлением (FixedBuild), ветка Hotpatch, CVSS,
важность и вид угрозы MSRC, месячный документ. Пишет feeds (app/feeds/sources.py msrc), читает matcher
(app/match/msrc.py): уязвимость ОС открыта, если сборка сервера 10.0.<build>.<ubr> ниже FixedBuild.

Откат: таблица удаляется, находки Windows по MSRC перестают обновляться (закрываться сами не будут).

Revision ID: 0070
Revises: 0069
"""

import sqlalchemy as sa
from alembic import op

revision = "0070"
down_revision = "0069"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "msrc_fixes",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("cve", sa.String(32), nullable=False),
        sa.Column("product", sa.String(120), nullable=False),
        sa.Column("kb", sa.String(16), nullable=False),
        sa.Column("fixed_build", sa.String(32), nullable=False),
        sa.Column("hotpatch", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cvss", sa.Float(), nullable=True),
        sa.Column("severity", sa.String(16), nullable=False, server_default=""),
        sa.Column("impact", sa.String(64), nullable=False, server_default=""),
        sa.Column("title", sa.String(300), nullable=False, server_default=""),
        sa.Column("doc", sa.String(16), nullable=False, server_default=""),
        sa.Column("month", sa.Date(), nullable=False),
        sa.UniqueConstraint("cve", "product", "kb", name="uq_msrc_fixes"),
    )
    op.create_index("ix_msrc_fixes_product", "msrc_fixes", ["product"])
    op.create_index("ix_msrc_fixes_doc", "msrc_fixes", ["doc"])


def downgrade() -> None:
    op.drop_index("ix_msrc_fixes_doc", table_name="msrc_fixes")
    op.drop_index("ix_msrc_fixes_product", table_name="msrc_fixes")
    op.drop_table("msrc_fixes")
