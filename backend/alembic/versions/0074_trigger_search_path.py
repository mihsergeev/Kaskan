"""search_path триггера kaskan_data_changed с pg_temp в конце.

Функция SECURITY DEFINER выполняется с правами владельца базы. Без pg_temp в search_path
временная схема вызывающего просматривается первой, и роль с правом TEMP могла бы подложить
временную таблицу data_versions: счетчик кэша сводок обновлялся бы в ней, а не в настоящей.
Рекомендация PostgreSQL для SECURITY DEFINER - явный pg_temp последним. Право TEMP у ролей
сервисов отзывает app/dbroles.py.

Откат: прежний search_path (pg_catalog, public).

Revision ID: 0074
Revises: 0073
"""

from alembic import op

revision = "0074"
down_revision = "0073"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER FUNCTION kaskan_data_changed() SET search_path = pg_catalog, public, pg_temp")


def downgrade() -> None:
    op.execute("ALTER FUNCTION kaskan_data_changed() SET search_path = pg_catalog, public")
