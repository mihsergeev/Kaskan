"""Хранение данных: разовое сжатие findings и host_match, индексы для чистки старых задач.

findings и host_match раздуты мертвыми версиями строк: каждое повторное сопоставление сервера
(несколько раз в сутки) переписывало все его находки и весь кэш Grype/Trivy (исправлено в
app/findings.py и app/match/service.py). Обычный VACUUM место не возвращает, поэтому один раз
VACUUM FULL: таблица переписывается заново, под эксклюзивной блокировкой на секунды. Если таблицу
держит другая служба дольше lock_timeout, сжатие пропускается (миграция не падает) - его можно
сделать вручную: VACUUM (FULL, ANALYZE) findings, host_match.

Индексы по last_job_id и job_id нужны чистке старых задач (app/retention.py): без них каждое
удаление задачи - полный просмотр findings и host_snapshots (ON DELETE SET NULL).

Revision ID: 0018
Revises: 0017
"""

import logging

import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

log = logging.getLogger("alembic.runtime.migration")

_SET_LOCK_TIMEOUT = sa.text("SELECT set_config('lock_timeout', :timeout, false)")
LOCK_NOT_AVAILABLE = "55P03"


def _compact(tables: tuple[str, ...]) -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "5s"})
        try:
            for table in tables:
                try:
                    conn.execute(sa.text(f"VACUUM (FULL, ANALYZE) {table}"))
                except sa.exc.DBAPIError as exc:
                    if getattr(exc.orig, "sqlstate", None) != LOCK_NOT_AVAILABLE:
                        raise
                    log.warning("%s is busy, VACUUM FULL skipped: run it by hand later", table)
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})


def upgrade() -> None:
    _compact(("findings", "host_match"))
    op.create_index("ix_findings_last_job_id", "findings", ["last_job_id"])
    op.create_index("ix_host_snapshots_job_id", "host_snapshots", ["job_id"])


def downgrade() -> None:
    op.drop_index("ix_host_snapshots_job_id", table_name="host_snapshots")
    op.drop_index("ix_findings_last_job_id", table_name="findings")
