"""Вложенные группы активов.

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("asset_groups", sa.Column("parent_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_asset_groups_parent_id_asset_groups", "asset_groups", "asset_groups",
        ["parent_id"], ["id"], ondelete="SET NULL",
    )
    op.create_check_constraint(op.f("ck_asset_groups_not_own_parent"), "asset_groups", "parent_id <> id")
    op.create_index("ix_asset_groups_parent_id", "asset_groups", ["parent_id"])


def downgrade() -> None:
    op.drop_index("ix_asset_groups_parent_id", table_name="asset_groups")
    op.drop_constraint(op.f("ck_asset_groups_not_own_parent"), "asset_groups", type_="check")
    op.drop_constraint("fk_asset_groups_parent_id_asset_groups", "asset_groups", type_="foreignkey")
    op.drop_column("asset_groups", "parent_id")
