"""Помощник в кластере: подключение кластера в режиме push.

host_connections.mode получает значение cluster: под kaskan-agent cluster внутри кластера
регистрируется, опрашивает панель и присылает снимок тем же механизмом, что агент сервера.
cluster_uid - UID kube-system, к которому подключение привязывает первая регистрация:
повторно токеном установки регистрируется только тот же кластер (под после перезапуска).

Откат: подключения cluster удаляются (старый код их не знает), столбец и значение уходят.

Revision ID: 0049
Revises: 0048
"""

import sqlalchemy as sa
from alembic import op

revision = "0049"
down_revision = "0048"
branch_labels = None
depends_on = None

# имя из 0005: create_table применил соглашение об именах к уже полному имени
NAME = "ck_host_connections_ck_host_connections_mode"


def upgrade() -> None:
    op.add_column("host_connections", sa.Column("cluster_uid", sa.String(64), nullable=False, server_default=""))
    op.drop_constraint(op.f(NAME), "host_connections", type_="check")
    op.create_check_constraint(op.f(NAME), "host_connections", "mode IN ('ssh', 'agent', 'once', 'cluster')")


def downgrade() -> None:
    op.execute("DELETE FROM host_connections WHERE mode = 'cluster'")
    op.drop_constraint(op.f(NAME), "host_connections", type_="check")
    op.create_check_constraint(op.f(NAME), "host_connections", "mode IN ('ssh', 'agent', 'once')")
    op.drop_column("host_connections", "cluster_uid")
