"""Целостность и SHA-256 установленных копий (app/provenance.py, collector/provenance.go).

host_packages.integrity - итог сверки файлов deb-пакета-владельца копии (у пакета ОС - самого
пакета) с md5sums dpkg: ok | changed | unknown, пусто - не проверялась (снимок старого агента,
файл не из deb). host_packages.sha256 - SHA-256 файла копии (Go-бинарники и пути без deb-владельца):
к нему привязывается ручное решение «исправлено поставщиком» по копии без deb-владельца.

Старые строки получают пустые значения: решения Ubuntu и ручные решения по ним - как раньше.

Откат: колонки удаляются; ручные решения, привязанные к SHA-256 (копия без deb-владельца), снова
открываются - старая версия не умеет их проверять.

Revision ID: 0056
Revises: 0055
"""

import sqlalchemy as sa
from alembic import op

revision = "0056"
down_revision = "0055"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("host_packages", sa.Column("integrity", sa.String(16), nullable=False, server_default=""))
    op.add_column("host_packages", sa.Column("sha256", sa.String(64), nullable=False, server_default=""))


def downgrade() -> None:
    op.execute(
        "UPDATE findings SET status = 'open', status_by = '', status_note = '', decision = NULL "
        "WHERE decision IS NOT NULL AND status = 'not_affected' AND EXISTS ("
        "SELECT 1 FROM jsonb_array_elements(decision->'copies') c "
        "WHERE coalesce(c->>'package', '') = '' AND coalesce(c->>'sha256', '') <> '')")
    op.drop_column("host_packages", "sha256")
    op.drop_column("host_packages", "integrity")
