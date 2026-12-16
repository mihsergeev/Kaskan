"""Индекс «та же уязвимость пакета на этом объекте».

Подсчет новых и исправленных за период в отчетах и на обзоре (reports.history_counts)
для каждой новой находки пакета ищет такую же по объекту, источнику, правилу и пакету
раньше нее. Без индекса это перебор всех находок объекта на каждую новую: на стенде
с 20 тыс. находок предпросмотр отчета шел 17 с, с индексом - доли секунды.

Revision ID: 0029
Revises: 0028
"""

from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_findings_same_place", "findings",
                    ["asset_id", "source", "rule_id", "package", "first_seen_at"])


def downgrade() -> None:
    op.drop_index("ix_findings_same_place", table_name="findings")
