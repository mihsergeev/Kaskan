"""Кэш совпадений Grype и Trivy в отдельной колонке host_match.cache.

Раньше кэш лежал в host_match.stats ("cache" - сервер, "images" - образы), и вся
большая строка переписывалась при каждом сопоставлении, даже когда Grype и Trivy
не перезапускались. Миграция переносит кэш в новую колонку без пересборки, stats
остается маленьким. matcher старого вида кэш тоже читает (если строку записал
старый процесс после миграции), а при следующей записи переносит его в колонку.

Revision ID: 0024
Revises: 0022
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0024"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_match", sa.Column("cache", postgresql.JSONB(), nullable=True))
    op.execute(
        "UPDATE host_match SET "
        "cache = (CASE WHEN stats->'cache' IS NOT NULL THEN jsonb_build_object('host', stats->'cache') ELSE '{}' END)"
        " || (CASE WHEN stats->'images' IS NOT NULL THEN jsonb_build_object('images', stats->'images') ELSE '{}' END), "
        "stats = stats - 'cache' - 'images' "
        "WHERE stats->'cache' IS NOT NULL OR stats->'images' IS NOT NULL"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE host_match SET stats = stats"
        " || (CASE WHEN cache->'host' IS NOT NULL THEN jsonb_build_object('cache', cache->'host') ELSE '{}' END)"
        " || (CASE WHEN cache->'images' IS NOT NULL THEN jsonb_build_object('images', cache->'images') ELSE '{}' END) "
        "WHERE cache IS NOT NULL"
    )
    op.drop_column("host_match", "cache")
