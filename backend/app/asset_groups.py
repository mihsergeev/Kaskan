"""Поддеревья групп и согласованные изменения их состава."""

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.selectable import CTE

from app.models import AssetGroup

LOCK_ID = 7_301_002


async def lock_membership(db: AsyncSession) -> None:
    # Берем до чтения состава. Два переноса не могут одновременно пройти
    # проверку на цикл, а назначение актива не гоняется с удалением его группы.
    await db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": LOCK_ID})


def subtree(group_id: int) -> CTE:
    tree = select(AssetGroup.id).where(AssetGroup.id == group_id).cte(recursive=True)
    # UNION останавливает обход и при цикле в данных, импортированных вне API.
    return tree.union(select(AssetGroup.id).join(tree, AssetGroup.parent_id == tree.c.id))
