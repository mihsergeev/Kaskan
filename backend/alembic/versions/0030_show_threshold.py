"""Порог показа вместо заглушения: уровни, наследование от групп и общий порог.

assets.mute_* переименованы в show_*: show_level - свое значение объекта ("" - наследовать,
all/medium/high/critical - показывать не ниже уровня, pause - не показывать ничего), срок,
причина, кто и когда. Перенос: mute all -> pause, below critical -> critical, below high -> high
(срок, причина и автор сохраняются). Те же show_* появились у групп. show_eff* - действующий
уровень с учетом групп и общего порога (app/threshold.py, пересчет после каждого изменения).

Откат: pause -> all, critical и high -> below с порогом. Уровней all и medium у заглушения не было:
такие значения объектов при откате снимаются, значения групп и общий порог пропадают.

Revision ID: 0030
Revises: 0029
"""

import sqlalchemy as sa
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

LEVELS = "'all', 'medium', 'high', 'critical', 'pause'"
SETTINGS_KEY = "show_threshold"  # app/threshold.py


def upgrade() -> None:
    op.drop_constraint(op.f("ck_assets_mute_min"), "assets", type_="check")
    op.drop_constraint(op.f("ck_assets_mute_mode"), "assets", type_="check")
    for old, new in (("mute_mode", "show_level"), ("mute_until", "show_until"), ("mute_reason", "show_reason"),
                     ("mute_by", "show_by"), ("mute_at", "show_at")):
        op.alter_column("assets", old, new_column_name=new)
    op.execute("UPDATE assets SET show_level = CASE show_level WHEN 'all' THEN 'pause' "
               "WHEN 'below' THEN mute_min ELSE '' END")
    # below без порога быть не могло (API требовал порог), но на всякий случай - без значения
    op.execute("UPDATE assets SET show_level = '' WHERE show_level NOT IN ('pause', 'critical', 'high')")
    op.execute("UPDATE assets SET show_until = NULL, show_reason = '', show_by = '', show_at = NULL "
               "WHERE show_level = ''")
    op.drop_column("assets", "mute_min")
    op.create_check_constraint(op.f("ck_assets_show_level"), "assets", f"show_level IN ('', {LEVELS})")

    op.add_column("assets", sa.Column("show_eff", sa.String(8), nullable=False, server_default="all"))
    op.add_column("assets", sa.Column("show_eff_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("assets", sa.Column("show_eff_next", sa.String(8), nullable=False, server_default="all"))
    op.add_column("assets", sa.Column("show_kev", sa.Boolean(), nullable=False, server_default=sa.true()))
    # групповых значений и общего порога еще нет: действует свое значение объекта
    op.execute("UPDATE assets SET show_eff = show_level, show_eff_until = show_until WHERE show_level <> ''")
    op.create_check_constraint(op.f("ck_assets_show_eff"), "assets", f"show_eff IN ({LEVELS})")
    op.create_check_constraint(op.f("ck_assets_show_eff_next"), "assets", f"show_eff_next IN ({LEVELS})")

    op.add_column("asset_groups", sa.Column("show_level", sa.String(8), nullable=False, server_default=""))
    op.add_column("asset_groups", sa.Column("show_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("asset_groups", sa.Column("show_reason", sa.String(500), nullable=False, server_default=""))
    op.add_column("asset_groups", sa.Column("show_by", sa.String(64), nullable=False, server_default=""))
    op.add_column("asset_groups", sa.Column("show_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint(op.f("ck_asset_groups_show_level"), "asset_groups", f"show_level IN ('', {LEVELS})")


def downgrade() -> None:
    op.execute(sa.text("DELETE FROM app_settings WHERE key = :key").bindparams(key=SETTINGS_KEY))
    op.drop_constraint(op.f("ck_asset_groups_show_level"), "asset_groups", type_="check")
    for col in ("show_at", "show_by", "show_reason", "show_until", "show_level"):
        op.drop_column("asset_groups", col)

    op.drop_constraint(op.f("ck_assets_show_eff_next"), "assets", type_="check")
    op.drop_constraint(op.f("ck_assets_show_eff"), "assets", type_="check")
    for col in ("show_kev", "show_eff_next", "show_eff_until", "show_eff"):
        op.drop_column("assets", col)
    op.drop_constraint(op.f("ck_assets_show_level"), "assets", type_="check")
    op.add_column("assets", sa.Column("mute_min", sa.String(8), nullable=False, server_default=""))
    op.execute("UPDATE assets SET show_until = NULL, show_reason = '', show_by = '', show_at = NULL "
               "WHERE show_level NOT IN ('pause', 'critical', 'high')")
    op.execute("UPDATE assets SET mute_min = CASE WHEN show_level IN ('critical', 'high') THEN show_level ELSE '' END, "
               "show_level = CASE show_level WHEN 'pause' THEN 'all' WHEN 'critical' THEN 'below' "
               "WHEN 'high' THEN 'below' ELSE '' END")
    for old, new in (("mute_mode", "show_level"), ("mute_until", "show_until"), ("mute_reason", "show_reason"),
                     ("mute_by", "show_by"), ("mute_at", "show_at")):
        op.alter_column("assets", new, new_column_name=old)
    op.create_check_constraint(op.f("ck_assets_mute_mode"), "assets", "mute_mode IN ('', 'all', 'below')")
    op.create_check_constraint(op.f("ck_assets_mute_min"), "assets", "mute_min IN ('', 'critical', 'high')")
