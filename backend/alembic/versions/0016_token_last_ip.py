"""Адрес, с которого токен API использовали последний раз.

Revision ID: 0016
Revises: 0015
"""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("api_tokens", sa.Column("last_used_ip", sa.String(64), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("api_tokens", "last_used_ip")
