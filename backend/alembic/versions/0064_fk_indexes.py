"""Индексы на внешние ключи с ON DELETE, у которых их не было.

PostgreSQL выполняет ON DELETE CASCADE / SET NULL запросом по ссылающейся таблице на каждую
удаленную строку, и без индекса это полный проход по ней:

- alerts.asset_id - удаление объекта проходило всю ленту событий (180+ дней), а лента объекта
  (GET /api/alerts?asset_id=) шла по всем событиям от новых к старым;
- image_sboms.snapshot_id и hardening_results.snapshot_id - ночная чистка снимков (app/retention.py)
  удаляет их пачками по 1000, и на каждый снимок шел проход по обеим таблицам;
- host_snapshots.connection_id, jobs.schedule_id - удаление подключения и расписания (и объекта
  вместе с ними) проходило все снимки и все задачи;
- notify_deliveries.alert_id - для порядка, таблица маленькая.

Индексы строятся CONCURRENTLY: запись в таблицы на время миграции не останавливается. lock_timeout
10 с - миграция не ждет бесконечно за долгой транзакцией. Прерванная сборка оставляет недостроенный
индекс - повтор миграции удаляет его и строит заново.

Откат: индексы удаляются.

Revision ID: 0064
Revises: 0061
"""

import sqlalchemy as sa
from alembic import op

revision = "0064"
down_revision = "0061"
branch_labels = None
depends_on = None

_INDEXES = (
    ("ix_alerts_asset", "alerts", ("asset_id", "id")),
    ("ix_image_sboms_snapshot", "image_sboms", ("snapshot_id",)),
    ("ix_hardening_results_snapshot", "hardening_results", ("snapshot_id",)),
    ("ix_host_snapshots_connection", "host_snapshots", ("connection_id",)),
    ("ix_jobs_schedule", "jobs", ("schedule_id",)),
    ("ix_notify_deliveries_alert", "notify_deliveries", ("alert_id",)),
)
_INDEX_INVALID = sa.text("SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)")
_SET_LOCK_TIMEOUT = sa.text("SELECT set_config('lock_timeout', :timeout, false)")


def upgrade() -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "10s"})
        try:
            for name, table, columns in _INDEXES:
                if conn.scalar(_INDEX_INVALID, {"name": name}):
                    op.drop_index(name, table_name=table, postgresql_concurrently=True, if_exists=True)
                op.create_index(name, table, list(columns), postgresql_concurrently=True, if_not_exists=True)
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})


def downgrade() -> None:
    with op.get_context().autocommit_block():
        conn = op.get_bind()
        timeout = conn.scalar(sa.text("SHOW lock_timeout"))
        conn.execute(_SET_LOCK_TIMEOUT, {"timeout": "10s"})
        try:
            for name, table, _ in reversed(_INDEXES):
                op.drop_index(name, table_name=table, postgresql_concurrently=True, if_exists=True)
        finally:
            conn.execute(_SET_LOCK_TIMEOUT, {"timeout": timeout})
