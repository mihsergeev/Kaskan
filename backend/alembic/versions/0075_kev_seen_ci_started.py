"""Когда панель увидела запись KEV (vulns.kev_seen_at) и когда matcher взял проверку CI (ci_checks.started_at).

kev_seen_at ставит feeds при переходе kev False -> True (feeds.store.set_kev): радар KEV (app/notify/watch.py) идет по
нему, а не по дате добавления в каталог (kev_added) - после долгой недоступности cisa.gov записи, добавленные за это
время, иначе терялись. У записей, которые уже в KEV, отметки нет: радар о них не пишет.

started_at ставит matcher, когда берет проверку CI (app/match/ci.py): проверка, которая висит в running дольше
предела (matcher упал посреди проверки), завершается с ошибкой и не занимает очередь пользователя.

Откат: колонки удаляются.

Revision ID: 0075
Revises: 0074
"""

import sqlalchemy as sa
from alembic import op

revision = "0075"
down_revision = "0074"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulns", sa.Column("kev_seen_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("ci_checks", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("ci_checks", "started_at")
    op.drop_column("vulns", "kev_seen_at")
