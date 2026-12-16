"""Шифрование секретов: длиннее колонка секрета TOTP

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-23
"""

import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("users", "totp_secret", type_=sa.String(255), existing_type=sa.String(64),
                    existing_nullable=False)


def downgrade() -> None:
    op.alter_column("users", "totp_secret", type_=sa.String(64), existing_type=sa.String(255),
                    existing_nullable=False)
