"""Поверхность атаки кластера: имена приложений из маршрутов Kubernetes.

surface_names получает источник имени и сведения о маршруте:
- source - откуда имя: ct (журналы сертификатов сайта, все прежние строки) или k8s (Ingress и HTTPRoute
  из снимка кластера);
- namespace - первое по алфавиту пространство имен, где маршрут с этим именем (у ct пусто);
- routes - до 5 маршрутов вида "HTTPRoute ns/name" (у ct пусто);
- not_public - почему имя не предлагается объектом и не резолвится: пусто - публичное имя, wildcard,
  ip или internal (зарезервированная или внутренняя зона, имя без точки).

Откат: строки k8s удаляются (без источника они выглядели бы именами из журналов сертификатов), затем
колонки.

Revision ID: 0068
Revises: 0067
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0068"
down_revision = "0067"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("surface_names", sa.Column("source", sa.String(8), nullable=False, server_default="ct"))
    op.add_column("surface_names", sa.Column("namespace", sa.String(128), nullable=False, server_default=""))
    op.add_column("surface_names", sa.Column("routes", postgresql.ARRAY(sa.String(300)), nullable=False,
                                             server_default="{}"))
    op.add_column("surface_names", sa.Column("not_public", sa.String(16), nullable=False, server_default=""))


def downgrade() -> None:
    op.execute("DELETE FROM surface_names WHERE source = 'k8s'")
    for col in ("not_public", "routes", "namespace", "source"):
        op.drop_column("surface_names", col)
