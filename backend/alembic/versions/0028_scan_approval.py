"""Допуск к активным проверкам - свойство объекта.

assets.scan_approved - администратор разрешил активные проверки объекта (кто и
когда - scan_approved_by/_at), allow_internal - вдобавок его адреса во внутренней
сети. Внутренняя сеть без одобрения не действует (ограничение internal_approved).

Перенос существующих разрешений из правил области в объекты делает однократная
функция при старте (app/scan_approval.py, отметка scan_approval_migrated в
app_settings): решение зависит от свежего DNS и от логики app/scope.py, повторять
ее на SQL ненадежно. Откат убирает отметку, чтобы после повторного обновления
перенос прошел заново; правила, удаленные переносом, откат не восстанавливает.

Revision ID: 0028
Revises: 0027
"""

import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("scan_approved", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("assets", sa.Column("scan_approved_by", sa.String(64), nullable=False, server_default=""))
    op.add_column("assets", sa.Column("scan_approved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("assets", sa.Column("allow_internal", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_check_constraint(op.f("ck_assets_internal_approved"), "assets", "NOT allow_internal OR scan_approved")


def downgrade() -> None:
    op.execute("DELETE FROM app_settings WHERE key = 'scan_approval_migrated'")
    op.drop_constraint(op.f("ck_assets_internal_approved"), "assets", type_="check")
    for col in ("allow_internal", "scan_approved_at", "scan_approved_by", "scan_approved"):
        op.drop_column("assets", col)
