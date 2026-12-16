"""Режим канала «срочное сразу, остальное сводкой» и курсоры доставки.

notify_channels.mode - новое значение smart и оно же по умолчанию. Каналы в режиме
instant переводятся в smart: в чат сразу уходит только high и critical, а low и
medium, которые раньше сыпались по одному, теперь приходят сводкой раз в сутки.
Ничего не теряется: порог min_severity и виды событий остаются как были.
Каналы в режиме digest не меняются.

digest_alert_id - курсор сводки (в режиме smart она идет отдельно от мгновенной
отправки), стартует с текущего курсора канала, чтобы первая сводка не собрала
старое. sent_ids - отправленные события выше курсора: сведение одинаковых событий
по объектам отправляет их не подряд.

Revision ID: 0027
Revises: 0025
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0027"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("notify_channels", sa.Column("digest_alert_id", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("notify_channels", sa.Column("sent_ids", postgresql.JSONB(), nullable=False,
                                               server_default=sa.text("'[]'::jsonb")))
    op.execute("UPDATE notify_channels SET digest_alert_id = last_alert_id")
    op.execute("UPDATE notify_channels SET mode = 'smart' WHERE mode = 'instant'")


def downgrade() -> None:
    op.execute("UPDATE notify_channels SET mode = 'instant' WHERE mode = 'smart'")
    op.drop_column("notify_channels", "sent_ids")
    op.drop_column("notify_channels", "digest_alert_id")
