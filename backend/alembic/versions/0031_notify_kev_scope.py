"""Выбор KEV у канала оповещений: только CVE с наших объектов или все новые записи каталога.

notify_channels.kev_scope: mine (по умолчанию) - событие kev_added уходит, только если CVE есть
в открытых находках объектов; all - любая новая запись KEV. «Не присылать» - вида kev_added нет
в kinds канала, как и раньше. Все существующие каналы получают mine: новые записи KEV про ПО,
которого нет на объектах, перестают приходить сразу после обновления.

Откат: столбец удаляется, каналы снова получают все записи KEV (если вид не выключен).

Revision ID: 0031
Revises: 0030
"""

import sqlalchemy as sa
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("notify_channels", sa.Column("kev_scope", sa.String(8), nullable=False, server_default="mine"))
    op.create_check_constraint(op.f("ck_notify_channels_kev_scope"), "notify_channels",
                               "kev_scope IN ('mine', 'all')")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_notify_channels_kev_scope"), "notify_channels", type_="check")
    op.drop_column("notify_channels", "kev_scope")
