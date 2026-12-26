"""Матрица прав по всем маршрутам API.

Уровень доступа каждого маршрута выводится из его зависимостей FastAPI и
сверяется с явной таблицей POLICY: новый маршрут без записи в таблице или
с ослабленной проверкой ломает тест. Затем каждый маршрут вызывается без
входа, от зрителя и с токеном на чтение: ожидаются 401/403 там, где прав нет.
"""

import re

from fastapi.routing import APIRoute

from app import tokens
from tests.conftest import PW_VIEWER, elevate, login, make_client


def _calls(dep, out: list[str]) -> list[str]:
    for d in dep.dependencies:
        c = d.call
        name = getattr(c, "__qualname__", repr(c))
        if getattr(c, "__closure__", None):
            for cell in c.__closure__:
                if isinstance(cell.cell_contents, tuple):
                    name += ":" + ",".join(cell.cell_contents)
        out.append(name)
        _calls(d, out)
    return out


def level(route) -> str:
    names = set(_calls(route.dependant, []))
    if "require_admin_elevated" in names:
        return "admin+elevated"
    if "require_role.<locals>.dep:admin" in names:
        return "admin"
    if "require_role.<locals>.dep:admin,operator" in names:
        return "operator+elevated" if "require_elevated" in names else "operator"
    if "require_elevated" in names:
        return "elevated"
    if "get_auth" in names:
        return "auth"
    own = sorted(n for n in names if n not in ("get_session",))
    return "custom:" + "+".join(own) if own else "public"


def _flat(items):
    """FastAPI 0.165 держит подключенные роутеры обертками: берем итоговые маршруты
    (полный путь и зависимости вместе с зависимостями include_router)."""
    for r in items:
        if isinstance(r, APIRoute):
            yield r
        elif hasattr(r, "effective_route_contexts"):
            yield from r.effective_route_contexts()
        elif hasattr(r, "routes"):
            yield from _flat(r.routes)


def routes(app) -> dict[str, tuple[str, object]]:
    out = {}
    for r in _flat(app.routes):
        if getattr(r, "dependant", None) is None or not r.methods:
            continue
        for m in sorted(set(r.methods) - {"HEAD"}):
            out[f"{m} {r.path}"] = (level(r), r)
    assert len(out) > 50, "маршруты не найдены: изменилось устройство роутера FastAPI"
    return out


async def test_policy_table_matches_routes(app):
    from tests.permission_policy import POLICY

    actual = {k: v[0] for k, v in routes(app).items()}
    missing = sorted(set(actual) - set(POLICY))
    stale = sorted(set(POLICY) - set(actual))
    differ = {k: (POLICY[k], actual[k]) for k in actual if k in POLICY and POLICY[k] != actual[k]}
    assert not missing and not stale and not differ, (
        "\n".join([f"missing {k!r}: {actual[k]!r}," for k in missing] + [f"stale {k}" for k in stale]
                  + [f"differ {k}: policy={p} actual={a}" for k, (p, a) in differ.items()]))


async def test_read_deny_entries_are_live(app):
    """Каждый пункт tokens.READ_DENY закрывает хотя бы один GET-маршрут, который READ_PREFIXES иначе открыли бы:
    мертвый пункт (был "/snapshots/") создает видимость защиты, которой нет. Снимки по-прежнему: список снимков
    актива читается токеном, SBOM снимка (/api/snapshots/...) - нет, он вне READ_PREFIXES."""
    gets = [k.split(" ", 1)[1] for k in routes(app) if k.startswith("GET ")]
    readable = [p for p in gets if p.startswith(tokens.READ_PREFIXES)]
    dead = [d for d in tokens.READ_DENY if not any(d in p for p in readable)]
    assert not dead, f"READ_DENY без маршрутов: {dead}"
    assert tokens.allowed(["read"], "GET", "/api/assets/1/snapshots")
    assert not tokens.allowed(["read"], "GET", "/api/snapshots/1/sbom")
    assert not tokens.allowed(["read"], "GET", "/api/assets/1/connections")
    assert not tokens.allowed(["read"], "GET", "/api/assets/1/cluster-access")


def _path(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "1", path)


async def _hit(c, key: str, headers=None):
    method, path = key.split(" ", 1)
    return await c.request(method, "/api" + _path(path) if not path.startswith("/api") else _path(path),
                           json={} if method in ("POST", "PUT", "PATCH") else None, headers=headers or {})


async def test_anonymous_viewer_and_read_token_are_refused(app, admin):
    from tests.permission_policy import POLICY

    assert len(POLICY) > 50
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        await elevate(v, PW_VIEWER)
        tok = (await v.post("/api/tokens", json={"name": "r", "scopes": ["read"]})).json()["token"]
        async with make_client(app) as anon:
            problems = []
            for key, lvl in POLICY.items():
                if lvl in ("public",) or lvl.startswith("custom:"):
                    continue
                r = await _hit(anon, key)
                if r.status_code != 401:
                    problems.append(f"anon {key}: {r.status_code}")
                if lvl.startswith(("operator", "admin")):
                    r = await _hit(v, key)
                    if r.status_code != 403:
                        problems.append(f"viewer {key}: {r.status_code}")
                method, path = key.split(" ", 1)
                # токен на чтение: только GET из разрешенного списка, без секретов подключений
                readable = method == "GET" and path.startswith(tokens.READ_PREFIXES) and not any(
                    d in path for d in tokens.READ_DENY)
                if not readable and not key.endswith(("/ci/sbom", "/ci/checks", "/ci/checks/{check_id}")):
                    r = await _hit(anon, key, {"authorization": f"Bearer {tok}"})
                    if r.status_code != 403:
                        problems.append(f"read-token {key}: {r.status_code}")
            assert not problems, "\n".join(problems)
