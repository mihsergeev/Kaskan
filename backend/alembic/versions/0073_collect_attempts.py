"""Счетчик выдач команды собирать без отчета (host_connections.collect_attempts).

Агент, перезапущенный посреди сбора (самообновление, рестарт службы, перезагрузка), команду не помнит, а панель
ждала отчет до повтора через 30 минут. Теперь панель повторяет команду сразу, как только агент выходит на связь
новым процессом, но не больше нескольких раз подряд; после этого на карточке «сбор прерван». Для этого нужен
счетчик выдач: первая выдача - 1, отчет или новая просьба человека начинают счет заново.

Откат: колонка удаляется.

Revision ID: 0073
Revises: 0072
"""

import sqlalchemy as sa
from alembic import op

revision = "0073"
down_revision = "0072"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_connections",
                  sa.Column("collect_attempts", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    op.drop_column("host_connections", "collect_attempts")
