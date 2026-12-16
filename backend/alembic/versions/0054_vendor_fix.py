"""Решение оператора «исправлено поставщиком» по уязвимости пакета (app/vendor_fix.py).

findings.decision - доказательство и привязка решения: обоснование, ссылка и/или артефакт (имя
патча), копии компонента на момент решения (путь, deb-владелец и его версия; у пакета ОС - пакет и
версия), кто и когда. Статус находки при этом not_affected, status_by - оператор. Новый снимок с
другой версией владельца, исчезнувшей или новой копией снимает решение: находка снова open,
переход и причина - в истории. NULL - решения нет.

Откат: находки с решением снова открыты (старая версия не умеет его проверять), колонка удаляется.

Revision ID: 0054
Revises: 0053
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0054"
down_revision = "0053"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("decision", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.execute("UPDATE findings SET status = 'open', status_by = '', status_note = '' "
               "WHERE decision IS NOT NULL AND status = 'not_affected'")
    op.drop_column("findings", "decision")
