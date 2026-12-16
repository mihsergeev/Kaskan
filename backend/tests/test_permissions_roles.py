"""Матрица прав по всем маршрутам (продолжение test_permissions.py): оператор не проходит в
маршруты админа, а без подтверждения пароля закрыты маршруты уровня elevated и admin+elevated.
Таблица уровней - tests/permission_policy.py, ее соответствие зависимостям проверяет
test_policy_table_matches_routes."""

from tests.conftest import elevate, login, make_client
from tests.permission_policy import POLICY
from tests.test_permissions import _hit

PW_OPERATOR = "Operator-pass-0001"


async def test_operator_and_unelevated_sessions_are_refused(app, admin):
    await elevate(admin)
    r = await admin.post("/api/users", json={"username": "oper", "role": "operator", "password": PW_OPERATOR})
    assert r.status_code == 201, r.text
    async with make_client(app) as op, make_client(app) as adm:
        assert (await login(op, "oper", PW_OPERATOR)).status_code == 200
        assert (await login(adm)).status_code == 200  # свежая сессия админа без подтверждения пароля
        problems = []
        for key, lvl in POLICY.items():
            if lvl.startswith("admin"):
                r = await _hit(op, key)
                if r.status_code != 403 or r.json().get("detail") != "forbidden":
                    problems.append(f"operator {key}: {r.status_code}")
            if lvl in ("admin+elevated", "elevated", "operator+elevated"):
                r = await _hit(adm, key)
                if r.status_code != 403 or r.json().get("detail") != "elevation_required":
                    problems.append(f"admin without elevation {key}: {r.status_code}")
        assert not problems, "\n".join(problems)
