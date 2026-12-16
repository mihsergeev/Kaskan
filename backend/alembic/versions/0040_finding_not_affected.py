"""Статус находки not_affected: заявление VEX о компоненте самой панели (app/selfcheck/vex.py).

Находку с этим статусом ставит matcher по файлу VEX: она видна в списке находок и в истории,
но не в задачах, счетчиках и оповещениях.

Откат: находки not_affected снова открыты, ограничение - как было.

Revision ID: 0040
Revises: 0038
"""

from alembic import op

revision = "0040"
down_revision = "0038"
branch_labels = None
depends_on = None

# имя из 0003: create_table применил соглашение об именах к уже полному имени
NAME = "ck_findings_ck_findings_status"


def upgrade() -> None:
    op.drop_constraint(op.f(NAME), "findings", type_="check")
    op.create_check_constraint(op.f(NAME), "findings",
                               "status IN ('open', 'fixed', 'accepted', 'false_positive', 'not_affected')")


def downgrade() -> None:
    op.execute("UPDATE findings SET status = 'open', status_by = '', status_note = '' WHERE status = 'not_affected'")
    op.drop_constraint(op.f(NAME), "findings", type_="check")
    op.create_check_constraint(op.f(NAME), "findings",
                               "status IN ('open', 'fixed', 'accepted', 'false_positive')")
