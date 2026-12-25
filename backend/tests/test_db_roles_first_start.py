"""Новая установка без паролей ролей сервисов не стартует (app/dbroles.py apply).

Иначе feeds, matcher и notifier молча работали бы учеткой владельца kaskan с полными правами. Работающая
установка (администратор уже есть) с пустыми паролями стартует, как раньше, с предупреждением. Отдельный
модуль: роли тестов test_db_roles.py (фикстура roles с паролями) здесь уже сняты.
"""

import secrets
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from app import dbroles
from app.bootstrap import ensure_admin
from app.config import get_settings
from tests.conftest import TEST_DB_URL


def _settings(**passwords: str) -> SimpleNamespace:
    return SimpleNamespace(db_url=TEST_DB_URL, **{f"db_password_{s}": passwords.get(s, "") for s in dbroles.SERVICES})


async def _no_users(factory) -> None:
    async with factory() as db:
        await db.execute(text("TRUNCATE users, sessions RESTART IDENTITY CASCADE"))
        await db.commit()


async def test_new_installation_requires_role_passwords(app, factory):
    engine = app.state.engine
    await _no_users(factory)
    try:
        assert await dbroles.first_start(engine)
        with pytest.raises(ValueError, match="^KASKAN_DB_PASSWORD_FEEDS, KASKAN_DB_PASSWORD_MATCHER, "
                                             "KASKAN_DB_PASSWORD_NOTIFIER: required for a new installation"):
            await dbroles.apply(engine, _settings())
        # не хватает одного пароля - отказ называет только его
        some = {s: secrets.token_hex(20) for s in ("feeds", "matcher")}
        with pytest.raises(ValueError, match="^KASKAN_DB_PASSWORD_NOTIFIER: required"):
            await dbroles.apply(engine, _settings(**some))
        # со всеми паролями новая установка стартует
        st = await dbroles.apply(engine, _settings(**some, notifier=secrets.token_hex(20)))
        assert st.applied and not st.missing
    finally:
        await ensure_admin(factory, get_settings())
        # работающая установка без паролей стартует, как раньше: роли без входа, «Система» предупреждает
        assert not await dbroles.first_start(engine)
        st = await dbroles.apply(engine, get_settings())
    assert st.applied and st.missing == dbroles.SERVICES
