"""Одна проблема общей службы: частичный индекс по отпечатку находок с местом IP:порт.

Сайты на одном IP и порту получают одинаковые находки службы (svc, testssl, ssh, ports, service) с одним
отпечатком. Список и карточка находки ищут ту же находку на других объектах (app/shared_place.py) по
fingerprint, а отдельного индекса по нему нет: только (asset_id, fingerprint). Индекс частичный - только
строки с местом IP:порт ([IPv6]:порт); находок пакетов и образов (их большинство) в нем нет.
Условие то же, что models.SHARED_PLACE_WHERE.

Данные не меняются. Откат - удаление индекса.

Revision ID: 0069
Revises: 0068
"""

import sqlalchemy as sa
from alembic import op

revision = "0069"
down_revision = "0068"
branch_labels = None
depends_on = None

WHERE = r"location ~ '^(\[[0-9a-fA-F:.]+\]|[0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$'"


def upgrade() -> None:
    op.create_index("ix_findings_shared_place", "findings", ["fingerprint"], postgresql_where=sa.text(WHERE))


def downgrade() -> None:
    op.drop_index("ix_findings_shared_place", table_name="findings")
