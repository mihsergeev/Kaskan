"""Решения Ubuntu по установленной копии компонента: владелец файла, VEX Canonical, основание.

host_packages.owner, owner_version, owner_source, owner_source_version - deb-пакет, которому
принадлежит файл пакета языка из SBOM (агент читает /var/lib/dpkg/info/*.list только для путей
из SBOM), его версия, исходный пакет и версия исходного. Пусто - файл не из deb или агент старый
(признак проверки - report.file_owners.checked снимка).

ubuntu_vex - заявления Canonical OpenVEX (security-metadata.canonical.com/vex) по исходным
пакетам: выпуск, исходный пакет, CVE, статус (fixed, not_affected, affected,
under_investigation), версия сборки и обоснование. Только выпуски серверов и пакеты, которые на
них стоят (app/feeds/sources.py ubuntu_vex).

findings.basis - основание автоматического решения Ubuntu для находки (app/match/ubuntu.py):
какие копии компонента проверены, что сказала Canonical, ссылка на бюллетень. NULL - решения нет.

Откат: колонки и таблица удаляются.

Revision ID: 0053
Revises: 0052
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0053"
down_revision = "0052"
branch_labels = None
depends_on = None

_OWNER = ("owner", "owner_version", "owner_source", "owner_source_version")


def upgrade() -> None:
    for name in _OWNER:
        op.add_column("host_packages", sa.Column(name, sa.String(200), nullable=False, server_default=""))
    op.add_column("findings", sa.Column("basis", postgresql.JSONB(), nullable=True))
    op.create_table(
        "ubuntu_vex",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("release", sa.String(16), nullable=False),
        sa.Column("package", sa.String(200), nullable=False),
        sa.Column("cve", sa.String(32), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("version", sa.String(200), nullable=False, server_default=""),
        sa.Column("justification", sa.String(64), nullable=False, server_default=""),
        sa.Column("note", sa.String(300), nullable=False, server_default=""),
        sa.UniqueConstraint("release", "package", "cve", "status", name="uq_ubuntu_vex"),
    )
    op.create_index("ix_ubuntu_vex_lookup", "ubuntu_vex", ["release", "package", "cve"])


def downgrade() -> None:
    op.drop_index("ix_ubuntu_vex_lookup", table_name="ubuntu_vex")
    op.drop_table("ubuntu_vex")
    op.drop_column("findings", "basis")
    for name in reversed(_OWNER):
        op.drop_column("host_packages", name)
