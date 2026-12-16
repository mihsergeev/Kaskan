"""Вид исправления MSRC (msrc_fixes.kind) для Windows 6.x.

kind - SubType исправления в документе MSRC: rollup (Monthly Rollup), security_only, security_update, ie (IE
Cumulative), ssu (Servicing Stack Update), hotpatch или "". У Windows Server 2008 R2 SP1 - 2012 R2 сопоставление
идет по установленным KB, и накопительный Monthly Rollup нужно отличать от Security Only (app/match/msrc.py
decide_legacy). Старые строки получают "": источник msrc с новой версией разбора перекачает окно целиком.

Откат: колонка удаляется, сопоставление 6.x перестает отличать накопительные обновления.

Revision ID: 0071
Revises: 0070
"""

import sqlalchemy as sa
from alembic import op

revision = "0071"
down_revision = "0070"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("msrc_fixes", sa.Column("kind", sa.String(16), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("msrc_fixes", "kind")
