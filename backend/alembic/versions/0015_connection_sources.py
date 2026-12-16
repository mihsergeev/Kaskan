"""Адреса, с которых сервер ходит в панель (автосписок для путей коллектора).

Revision ID: 0015
Revises: 0014
"""

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_connections", sa.Column("source_ips", sa.String(1000), nullable=False, server_default=""))
    # существующие подключения: адрес, с которого сервер уже приходил, иначе IP объекта -
    # иначе после включения KASKAN_COLLECTOR_IPS=auto работающие агенты потеряли бы связь
    op.execute("UPDATE host_connections SET source_ips = remote_ip WHERE remote_ip <> ''")
    op.execute(
        "UPDATE host_connections AS c SET source_ips = a.target FROM assets AS a "
        "WHERE c.asset_id = a.id AND c.source_ips = '' AND a.target ~ '^[0-9]{1,3}(\\.[0-9]{1,3}){3}$'"
    )


def downgrade() -> None:
    op.drop_column("host_connections", "source_ips")
