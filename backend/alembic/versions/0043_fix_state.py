"""Уязвимости без исправления: статус поставщика и с какого момента считается срок.

- findings.fix_state - что поставщик говорит об уязвимости без исправления (из Grype и Trivy):
  affected (ждем исправления), wont_fix, deferred, eol; пусто - исправление есть или статус неизвестен.
- findings.fix_seen_at - когда у уязвимости пакета появилась версия исправления. Срок исправления
  такой находки считается от этого момента, а не от первого обнаружения: иначе исправление, которого
  ждали месяц, сразу оказалось бы просроченным.
- host_match.osv_generation сбрасывается: matcher пересопоставит серверы (Grype и Trivy не перезапускаются,
  их результаты в кэше), и находки без исправления получат новый приоритет (P4 без срока, если это
  не KEV и не эксплойт при открытой наружу службе) и статус поставщика.

Откат: столбцы удаляются; приоритеты и сроки пересчитаются при следующем сопоставлении.

Revision ID: 0043
Revises: 0042
"""

import sqlalchemy as sa
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None

REMATCH = "rematch-0043"


def upgrade() -> None:
    op.add_column("findings", sa.Column("fix_state", sa.String(16), nullable=False, server_default=""))
    op.add_column("findings", sa.Column("fix_seen_at", sa.DateTime(timezone=True), nullable=True))
    op.execute(sa.text("UPDATE host_match SET osv_generation = :g").bindparams(g=REMATCH))


def downgrade() -> None:
    op.drop_column("findings", "fix_seen_at")
    op.drop_column("findings", "fix_state")
    op.execute(sa.text("UPDATE host_match SET osv_generation = :g").bindparams(g=REMATCH))
