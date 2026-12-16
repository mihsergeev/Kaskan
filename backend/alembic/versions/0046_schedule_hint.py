"""Отказ от предложения внешних проверок по расписанию после подключения агента.

assets.schedule_hint_dismissed_at - когда на карточке объекта нажали «Не нужно»
(app/schedule_hint.py). Пусто - предложение еще может появиться.

Откат: столбец удаляется, отказы забываются и предложение покажется снова.

Revision ID: 0046
Revises: 0045
"""

import sqlalchemy as sa
from alembic import op

revision = "0046"
down_revision = "0045"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("schedule_hint_dismissed_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("assets", "schedule_hint_dismissed_at")
