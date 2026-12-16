"""vulns: без индекса по epss и с запасом места на странице, чтобы обновления шли HOT.

Индекс ix_vulns_epss запросам не помогал: сортировка каталога идет по epss DESC NULLS LAST, а
индекс (epss ASC NULLS LAST) дает при обратном проходе только DESC NULLS FIRST, «Горячее» отбирает
строки по датам. Зато из-за него каждое ежедневное обновление EPSS было не-HOT: новая версия строки
на другой странице и новые записи во всех девяти индексах vulns. Без него обновление EPSS меняет
только неиндексированные колонки, и при свободном месте на странице PostgreSQL пишет его HOT.
fillfactor=90 оставляет это место (действует на новые страницы и после VACUUM FULL).

Сжатие уже раздутой vulns здесь не делается: VACUUM FULL держит эксклюзивную блокировку на
минуты, его запускают вручную в окно обслуживания. Если таблицу держит другая служба дольше
lock_timeout, шаг пропускается с предупреждением (миграция не падает) - тогда вручную:
DROP INDEX CONCURRENTLY IF EXISTS ix_vulns_epss; ALTER TABLE vulns SET (fillfactor = 90);

Revision ID: 0022
Revises: 0021
"""

import logging

import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

log = logging.getLogger("alembic.runtime.migration")

_SET_LOCK_TIMEOUT = sa.text("SELECT set_config('lock_timeout', :timeout, false)")
LOCK_NOT_AVAILABLE = "55P03"


def _run(statements: tuple[str, ...]) -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "10s"})
        try:
            for sql in statements:
                try:
                    conn.execute(sa.text(sql))
                except sa.exc.DBAPIError as exc:
                    if getattr(exc.orig, "sqlstate", None) != LOCK_NOT_AVAILABLE:
                        raise
                    log.warning("vulns is busy, skipped: %s - run it by hand later", sql)
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})


def upgrade() -> None:
    _run(("DROP INDEX CONCURRENTLY IF EXISTS ix_vulns_epss",
          "ALTER TABLE vulns SET (fillfactor = 90)"))


def downgrade() -> None:
    _run(("ALTER TABLE vulns RESET (fillfactor)",
          "CREATE INDEX CONCURRENTLY IF NOT EXISTS ix_vulns_epss ON vulns (epss)"))
