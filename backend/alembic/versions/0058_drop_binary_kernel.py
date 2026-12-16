"""Находки по файлу ядра (linux-kernel) на серверах с ядром из пакетов дистрибутива.

Syft описывает /boot/vmlinuz-5.15.0-60-generic как пакет linux-kernel 5.15.0-60-generic, а Grype
сопоставляет его по CPE с NVD по версиям апстрима: тысячи CVE с «исправлением» 7.x на ядре Ubuntu,
где исправления бэкпортированы. Уязвимости такого ядра знает трекер дистрибутива (находки по пакету
linux, kernel...). Сопоставление (правила 8, app/match/kernels.distro_builds) такие совпадения больше
не заводит; здесь удаляются уже заведенные - открытые и «исправленные» (они закрывались при смене
ядра и попадали в «исправлено»), вместе с историей. Условие то же, что у сопоставления: работающее
ядро последнего снимка (host.kernel.release) - сборка из установленного пакета дистрибутива, и версия
находки - сборка ядра из пакета. Свое ядро (собранное, хостерское, mainline) рядом с оставшимся
linux-image или kernel-devel, сервер без данных о ядре и находки с решением человека (принятый риск,
ложное срабатывание, «исправлено поставщиком» - not_affected не от Ubuntu и не от VEX) не трогаются.

Первая редакция (правила 7) удаляла находки по файлу ядра на любом сервере с пакетом ядра; на уже
обновленных панелях она применена, удаленное не вернуть, а пропущенное по своему ядру сопоставление
заведет заново (правила 8 пересопоставляют все серверы).

Откат: удаление необратимо (находки были ложными), downgrade ничего не делает.

Revision ID: 0058
Revises: 0057
"""

import sqlalchemy as sa
from alembic import op

revision = "0058"
down_revision = "0057"
branch_labels = None
depends_on = None

# b - сборка ядра пакета, как app/match/kernels.package_build: deb linux-image-<сборка> (и unsigned),
# rpm kernel/kernel-core/kernel-uek... без -devel - версия пакета, apk linux-lts 6.6.31-r0 -> 6.6.31-0-lts;
# сравнение - как kernels.same_build: версия файла - сама сборка или сборка с архитектурой через точку
DROP = r"""
    WITH kfile AS (
        SELECT DISTINCT asset_id FROM findings
        WHERE source = 'pkg' AND split_part(location, ':', 1) IN ('linux-kernel', 'linux-kernel-module')
    ),
    b AS (
        SELECT asset_id, CASE
            WHEN type = 'deb' THEN regexp_replace(regexp_replace(substr(name, 13), '^unsigned-', ''), '-unsigned$', '')
            WHEN type = 'rpm' THEN version
            ELSE regexp_replace(version, '-r([0-9]+)$', '-\1') || '-' || substr(name, 7)
          END AS build
        FROM host_packages
        WHERE asset_id IN (SELECT asset_id FROM kfile)
          AND ((type = 'deb' AND name ~ '^linux-image-(unsigned-)?[0-9]+\.[0-9]+\.[0-9]+-[0-9]+')
            OR (type = 'rpm' AND name ~ '^kernel(-uek|-rt)?(-core|-modules(-core|-extra|-internal)?)?$' AND version <> '')
            OR (type = 'apk' AND name ~ '^linux-(lts|virt|edge|stable|rpi[0-9]*)$' AND version ~ '-r[0-9]+$'))
    ),
    -- работающее ядро - по последнему снимку объекта
    rel AS (
        SELECT asset_id, report #>> '{host,kernel,release}' AS release FROM host_snapshots
        WHERE id IN (SELECT max(id) FROM host_snapshots WHERE asset_id IN (SELECT asset_id FROM kfile) GROUP BY asset_id)
    ),
    distro AS (
        SELECT DISTINCT rel.asset_id FROM rel JOIN b ON b.asset_id = rel.asset_id
        WHERE rel.release <> '' AND (rel.release = b.build OR left(rel.release, length(b.build) + 1) = b.build || '.')
    )
    DELETE FROM findings f
    WHERE f.source = 'pkg'
      AND split_part(f.location, ':', 1) IN ('linux-kernel', 'linux-kernel-module')
      AND f.status NOT IN ('accepted', 'false_positive')
      AND NOT (f.status = 'not_affected' AND f.status_by NOT IN ('Ubuntu', 'VEX'))
      AND f.asset_id IN (SELECT asset_id FROM distro)
      AND EXISTS (SELECT 1 FROM b WHERE b.asset_id = f.asset_id AND f.package_version <> ''
                  AND (f.package_version = b.build OR left(f.package_version, length(b.build) + 1) = b.build || '.'))
"""


def drop(conn) -> int:
    """Удаляет находки, возвращает их число. Отдельно от upgrade - для теста."""
    return conn.execute(sa.text(DROP)).rowcount or 0


def upgrade() -> None:
    drop(op.get_bind())


def downgrade() -> None:
    pass
