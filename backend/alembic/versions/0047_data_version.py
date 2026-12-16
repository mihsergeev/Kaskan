"""Версия данных для короткого кэша сводок, индексы под открытые находки, короткие факты задач.

data_versions - счетчики изменений. Строка overview растет на единицу при фиксации любой
транзакции, которая изменила находки, объекты, группы, снимки серверов, оценки защищенности,
исключения проверок или общий порог показа (app_settings show_threshold). По ней бэкенд
понимает, что посчитанная сводка (первая страница отчета, сводка каталога CVE) устарела
(app/datacache.py).

Счетчик меняется в отложенном триггере (DEFERRABLE INITIALLY DEFERRED): перед самой фиксацией,
один раз на транзакцию, вместе с данными. Обычный триггер поднял бы версию до фиксации, и
параллельное чтение сохранило бы старые данные под новой версией. Строка счетчика блокируется
только на время фиксации, после всех остальных изменений транзакции, поэтому писатели (бэкенд,
matcher) не ждут друг друга на ней и не попадают во взаимную блокировку. Функция - SECURITY
DEFINER: роли сервисов с узкими правами (app/dbroles.py) счетчик не видят и прав на него не
получают. TRUNCATE (тесты, ручная чистка) поднимает версию сразу.

Индексы:
- ix_findings_open_asset - открытые находки по объекту: почти все сводки читают только их, а
  закрытые копятся месяцами;
- ix_findings_first_seen - новые за период (ряды обзора, «Главное за месяц»);
- ix_findings_fixed_at - исправленные за период.

jobs.facts - короткие факты результата задачи для списка объектов (app/job_facts.py): число
адресов, сроки сертификатов, хостов в подсети, подов, адрес сбора. Список объектов больше не
распаковывает большой result каждой последней задачи. Заполняется у последней успешной задачи
каждого вида на объекте (только их читает список), дальше - при записи результата.

Откат: триггеры, функция, таблица, индексы и jobs.facts удаляются.

Revision ID: 0047
Revises: 0046
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0047"
down_revision = "0046"
branch_labels = None
depends_on = None

# что входит в сводки обзора и отчета
TABLES = ("findings", "assets", "asset_groups", "host_snapshots", "hardening_results", "hardening_waivers",
          "app_settings")

# jobs.facts у последней задачи каждого вида на объекте - то же, что app/job_facts.py, средствами SQL:
# строки обрезаются, чужие типы - NULL
BACKFILL = """
        UPDATE jobs SET facts = jsonb_build_object(
            'hosts', CASE WHEN jsonb_typeof(result->'hosts') = 'array' THEN jsonb_array_length(result->'hosts')
                          ELSE 0 END,
            'not_after', COALESCE((SELECT jsonb_agg(left(d #>> '{}', 40)) FROM (
                SELECT d FROM jsonb_path_query(result, '$.hosts[*].open_ports[*].http.tls.not_after') d
                WHERE jsonb_typeof(d) = 'string' LIMIT 200) x), '[]'::jsonb),
            'hosts_up', CASE WHEN jsonb_typeof(result#>'{summary,hosts_up}') = 'number'
                             THEN result#>'{summary,hosts_up}' END,
            'pods', CASE WHEN jsonb_typeof(result#>'{counts,pods}') = 'number' THEN result#>'{counts,pods}' END,
            'ip', CASE WHEN jsonb_typeof(result->'ip') = 'string' THEN to_jsonb(left(result->>'ip', 64)) END,
            'first_ip', CASE WHEN jsonb_typeof(result#>'{hosts,0,ip}') = 'string'
                             THEN to_jsonb(left(result#>>'{hosts,0,ip}', 64)) END)
        WHERE id IN (SELECT DISTINCT ON (asset_id, kind) id FROM jobs
                     WHERE status = 'succeeded' AND kind IN ('discovery', 'external', 'k8s', 'collect')
                     ORDER BY asset_id, kind, id DESC)
          AND jsonb_typeof(result) = 'object'
    """

FUNCTION = """
CREATE FUNCTION kaskan_data_changed() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    -- из настроек в сводки входит только общий порог показа (app/threshold.py)
    IF TG_TABLE_NAME = 'app_settings' AND TG_LEVEL = 'ROW' THEN
        IF TG_OP = 'DELETE' THEN
            IF OLD.key <> 'show_threshold' THEN RETURN NULL; END IF;
        ELSIF NEW.key <> 'show_threshold' THEN
            RETURN NULL;
        END IF;
    END IF;
    -- один раз на транзакцию: отложенный триггер срабатывает на каждую измененную строку
    IF current_setting('kaskan.data_changed', true) IS DISTINCT FROM pg_current_xact_id()::text THEN
        PERFORM set_config('kaskan.data_changed', pg_current_xact_id()::text, true);
        UPDATE data_versions SET version = version + 1 WHERE name = 'overview';
    END IF;
    RETURN NULL;
END
$$
"""


def upgrade() -> None:
    op.create_table(
        "data_versions",
        sa.Column("name", sa.String(32), primary_key=True),
        sa.Column("version", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.execute("INSERT INTO data_versions (name, version) VALUES ('overview', 0)")
    op.execute(FUNCTION)
    for table in TABLES:
        op.execute(f"CREATE CONSTRAINT TRIGGER data_changed AFTER INSERT OR UPDATE OR DELETE ON {table} "
                   "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION kaskan_data_changed()")
        op.execute(f"CREATE TRIGGER data_changed_truncate AFTER TRUNCATE ON {table} "
                   "FOR EACH STATEMENT EXECUTE FUNCTION kaskan_data_changed()")
    op.create_index("ix_findings_open_asset", "findings", ["asset_id"], postgresql_where=sa.text("status = 'open'"))
    op.create_index("ix_findings_first_seen", "findings", ["first_seen_at"])
    op.create_index("ix_findings_fixed_at", "findings", ["fixed_at"], postgresql_where=sa.text("status = 'fixed'"))
    op.add_column("jobs", sa.Column("facts", JSONB(), nullable=True))
    op.execute(BACKFILL)


def downgrade() -> None:
    op.drop_column("jobs", "facts")
    op.drop_index("ix_findings_fixed_at", table_name="findings")
    op.drop_index("ix_findings_first_seen", table_name="findings")
    op.drop_index("ix_findings_open_asset", table_name="findings")
    for table in TABLES:
        op.execute(f"DROP TRIGGER data_changed_truncate ON {table}")
        op.execute(f"DROP TRIGGER data_changed ON {table}")
    op.execute("DROP FUNCTION kaskan_data_changed()")
    op.drop_table("data_versions")
