"""Индексы пагинации и счетчиков каталога CVE.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

_PUBLISHED = "state = 'PUBLISHED'"
_PUBLISHED_ORDER = (sa.text("published DESC NULLS LAST"), sa.text("id DESC"))
_INDEXES = (
    ("ix_vulns_catalog_published", ("state", *_PUBLISHED_ORDER), None),
    ("ix_vulns_catalog_severity", ("severity",), sa.text(_PUBLISHED)),
    ("ix_vulns_catalog_exploits", _PUBLISHED_ORDER, sa.text(f"{_PUBLISHED} AND jsonb_array_length(exploits) > 0")),
)
_INDEX_INVALID = sa.text("SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)")
_SET_LOCK_TIMEOUT = sa.text("SELECT set_config('lock_timeout', :timeout, false)")


def upgrade() -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "10s"})
        try:
            for name, columns, predicate in _INDEXES:
                # Прерванный CREATE INDEX CONCURRENTLY может оставить недостроенный индекс.
                if conn.scalar(_INDEX_INVALID, {"name": name}):
                    op.drop_index(name, table_name="vulns", postgresql_concurrently=True, if_exists=True)
                op.create_index(
                    name, "vulns", columns, postgresql_where=predicate, postgresql_concurrently=True,
                    if_not_exists=True,
                )
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})


def downgrade() -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "10s"})
        try:
            for name, _, _ in reversed(_INDEXES):
                op.drop_index(name, table_name="vulns", postgresql_concurrently=True, if_exists=True)
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})
