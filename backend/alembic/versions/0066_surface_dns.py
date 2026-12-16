"""Куда резолвятся имена поверхности атаки сайта.

surface_names.dns_state - класс адресов имени по последнему ответу DNS (public | private | forbidden |
none | error), null - еще не резолвилось; addresses - публичные адреса (у частных и служебных хранится
только класс); cname - первая цель CNAME; resolved_at - когда резолвилось. Заполняет фоновый проход
поверхности (app/notify/watch.py) и кнопка «обновить» (POST /api/assets/{id}/surface/resolve).
У имеющихся имен колонки пустые: проход резолвит их в ближайшую проверку сайта.

Откат: колонки удаляются, сами имена остаются.

Revision ID: 0066
Revises: 0065
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0066"
down_revision = "0065"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("surface_names", sa.Column("dns_state", sa.String(16), nullable=True))
    op.add_column("surface_names", sa.Column("addresses", postgresql.ARRAY(sa.String(64)), nullable=True))
    op.add_column("surface_names", sa.Column("cname", sa.String(255), nullable=False, server_default=""))
    op.add_column("surface_names", sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for col in ("resolved_at", "cname", "addresses", "dns_state"):
        op.drop_column("surface_names", col)
