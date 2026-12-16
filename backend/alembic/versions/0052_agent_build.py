"""Сборка агента: панель видит пересборки той же версии.

Номер версии агента меняется только при релизе, исправления выходят пересборками той же версии
(другой SHA-256 и более поздняя дата выпуска в подписанном манифесте). Агент при опросе сообщает
SHA-256 своего бинарника, архитектуру, дату выпуска сборки, если знает, и когда таймер
самообновления последний раз сверялся с панелью. Только для показа (app/collector/agent_build.py).

host_connections.agent_build - SHA-256 бинарника агента (64 hex), '' - не сообщает;
host_connections.agent_arch - amd64 | arm64 | '';
host_connections.agent_released - дата выпуска этой сборки;
host_connections.agent_update_checked - последняя проверка обновления таймером.

Старые агенты полей не шлют: колонки остаются пустыми, панель показывает «сборка неизвестна».

Откат: колонки удаляются.

Revision ID: 0052
Revises: 0051
"""

import sqlalchemy as sa
from alembic import op

revision = "0052"
down_revision = "0051"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_connections", sa.Column("agent_build", sa.String(64), nullable=False, server_default=""))
    op.add_column("host_connections", sa.Column("agent_arch", sa.String(8), nullable=False, server_default=""))
    op.add_column("host_connections", sa.Column("agent_released", sa.DateTime(timezone=True), nullable=True))
    op.add_column("host_connections", sa.Column("agent_update_checked", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for name in ("agent_update_checked", "agent_released", "agent_arch", "agent_build"):
        op.drop_column("host_connections", name)
