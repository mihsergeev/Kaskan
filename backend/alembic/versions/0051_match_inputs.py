"""Отпечаток входа сопоставления: matcher пропускает прогон, если на входе ничего не изменилось.

host_match.inputs - хэши того, из чего matcher получил последний результат: пакеты, SBOM сервера
(без меток времени и серийного номера), образы (id и длина SBOM), значимая часть отчета (что
слушает на всех интерфейсах, опубликованные порты контейнеров, работающее ядро, ОС), критичность
объекта и версия правил сопоставления. Версии баз OSV, Trivy и Grype уже лежат в своих колонках.
Новый снимок с тем же входом больше не запускает Grype, Trivy и прием находок: matcher только
переносит host_match на этот снимок и отмечает checked_at.

host_match.checked_at - когда matcher последний раз сверял вход (в том числе без прогона).
matched_at остается временем последнего настоящего сопоставления.

Строки до миграции получают пустой inputs: первый проход после обновления сопоставляет их как
раньше и записывает отпечаток.

Откат: колонки удаляются.

Revision ID: 0051
Revises: 0050
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0051"
down_revision = "0050"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_match", sa.Column("inputs", postgresql.JSONB(), nullable=False,
                                          server_default=sa.text("'{}'::jsonb")))
    op.add_column("host_match", sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("host_match", "checked_at")
    op.drop_column("host_match", "inputs")
