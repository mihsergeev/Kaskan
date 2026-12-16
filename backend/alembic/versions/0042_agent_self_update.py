"""Самообновление агента: что агент сообщает панели.

Агент при опросе говорит, включено ли самообновление в /etc/kaskan/agent.conf
(agent_auto_update, NULL - агент об этом не сообщает), и итог последней попытки:
ok, rolled_back, failed или pending, версии до и после, время и причину. Панель
только показывает это в карточке подключения, на обновление она не влияет.

Откат: столбцы удаляются, сведения о самообновлении пропадают до следующего опроса.

Revision ID: 0042
Revises: 0041
"""

import sqlalchemy as sa
from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None

COLUMNS = ("agent_auto_update", "agent_update_status", "agent_update_version", "agent_update_from",
           "agent_update_at", "agent_update_error")


def upgrade() -> None:
    op.add_column("host_connections", sa.Column("agent_auto_update", sa.Boolean(), nullable=True))
    op.add_column("host_connections", sa.Column("agent_update_status", sa.String(16), nullable=False,
                                                server_default=""))
    op.add_column("host_connections", sa.Column("agent_update_version", sa.String(32), nullable=False,
                                                server_default=""))
    op.add_column("host_connections", sa.Column("agent_update_from", sa.String(32), nullable=False,
                                                server_default=""))
    op.add_column("host_connections", sa.Column("agent_update_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("host_connections", sa.Column("agent_update_error", sa.String(300), nullable=False,
                                                server_default=""))


def downgrade() -> None:
    for name in reversed(COLUMNS):
        op.drop_column("host_connections", name)
