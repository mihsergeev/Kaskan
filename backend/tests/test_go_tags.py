"""Тег выпуска по ревизии основного модуля Go-бинарника (app/go_tags.py, proxy.golang.org).

Синтетические модули и ревизии, сеть - httpx.MockTransport. Проверяется:
- в очередь попадает только основной модуль бинарника с псевдоверсией, по которому есть находка;
- ответ прокси принимается, только если Origin.Hash - та же ревизия и ссылка - тег;
- карточка показывает тег и сверку с диапазонами того же бюллетеня, но находка остается открытой;
- повторные запросы: тег не перепроверяется, сбой - через 6 ч, «тега нет» - через неделю.
"""

import asyncio
from datetime import timedelta
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select, update

from app import go_tags
from app.feeds import sources
from app.models import GoRevision, OsvAdvisory, OsvAffected
from app.sessions import utcnow
from tests.conftest import make_asset
from tests.test_db_roles import roles  # noqa: F401 - фикстура
from tests.test_provenance import GO_CVE, GO_KEY, MODULE, PSEUDO, REV, engines_return, go_matches, go_report, rematch

TAG_DOC = {"Version": "v2.3.7", "Time": "2026-10-13T22:33:38Z",
           "Origin": {"VCS": "git", "URL": "https://github.com/example/app", "Hash": REV, "Ref": "refs/tags/v2.3.7"}}


# ---------------------------------------------------------------- чистые функции
def test_candidate_only_self_module_with_pseudo_version():
    view = {"self": True, "pseudo": True, "revision": REV, "version": PSEUDO}
    assert go_tags.candidate(view, MODULE) == (MODULE, REV)
    # модуль находки - зависимость, а не основной модуль: не спрашиваем
    assert go_tags.candidate(view | {"self": False}, MODULE) is None
    # версия - тег, а не псевдоверсия: спрашивать нечего
    assert go_tags.candidate(view | {"pseudo": False}, MODULE) is None
    # модуль без домена (локальный, приватный) наружу не уходит
    assert go_tags.candidate(view, "corp/internal/app") is None
    assert go_tags.candidate(view, "../etc/passwd") is None
    # без vcs.revision - хэш из псевдоверсии
    assert go_tags.candidate(view | {"revision": ""}, MODULE) == (MODULE, "0123456789ab")
    assert go_tags.candidate(view | {"revision": "", "version": "v1.2.3"}, MODULE) is None


def test_escape_path():
    assert go_tags.escape_path("github.com/BurntSushi/toml") == "github.com/!burnt!sushi/toml"


def test_parse_info():
    assert go_tags.parse_info(TAG_DOC, REV) == ("tag", "v2.3.7", "refs/tags/v2.3.7", "")
    assert go_tags.parse_info(TAG_DOC, REV[:12])[0] == "tag"
    # прокси ответил про другой коммит: тегу не верим
    other = TAG_DOC | {"Origin": TAG_DOC["Origin"] | {"Hash": "f" * 40}}
    assert go_tags.parse_info(other, REV)[0] == "error"
    assert go_tags.parse_info({"Version": "v2.3.7"}, REV)[0] == "error"
    # версия - тег, но ссылка не на тег (ветка): не тег
    branch = TAG_DOC | {"Origin": TAG_DOC["Origin"] | {"Ref": "refs/heads/main"}}
    assert go_tags.parse_info(branch, REV)[0] == "error"
    # коммит без тега: прокси отвечает псевдоверсией
    pseudo = {"Version": "v2.0.0-20261013223338-0123456789ab", "Origin": {"Hash": REV}}
    assert go_tags.parse_info(pseudo, REV)[0] == "untagged"
    # модуль в подкаталоге и +incompatible
    sub = {"Version": "v1.4.0", "Origin": {"Hash": REV, "Ref": "refs/tags/api/v1.4.0"}}
    assert go_tags.parse_info(sub, REV)[:2] == ("tag", "v1.4.0")
    inc = {"Version": "v3.1.0+incompatible", "Origin": {"Hash": REV, "Ref": "refs/tags/v3.1.0"}}
    assert go_tags.parse_info(inc, REV)[:2] == ("tag", "v3.1.0+incompatible")
    assert go_tags.parse_info([], REV)[0] == "error"


# ---------------------------------------------------------------- feeds: запросы к прокси
async def _add(factory, *pairs, **values):
    async with factory() as db:
        for module, revision in pairs:
            db.add(GoRevision(module=module, revision=revision, **values))
        await db.commit()


async def _rows(factory) -> dict[tuple[str, str], GoRevision]:
    async with factory() as db:
        return {(r.module, r.revision): r for r in (await db.scalars(select(GoRevision))).all()}


async def test_resolve_writes_answers(app, factory, monkeypatch):
    monkeypatch.setattr(go_tags.asyncio, "sleep", _no_sleep)
    seen: list[str] = []
    upper = "github.com/Example/Upper"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        path = request.url.path
        if path == f"/{MODULE}/@v/{REV}.info":
            return httpx.Response(200, json=TAG_DOC)
        if path.startswith("/github.com/!example/!upper/"):
            return httpx.Response(200, json={"Version": "v0.0.0-20260101000000-aaaaaaaaaaaa",
                                             "Origin": {"Hash": "a" * 40}})
        if path.startswith("/example.invalid/gone/"):
            return httpx.Response(404, text="not found")
        if path.startswith("/example.invalid/wrong/"):
            return httpx.Response(200, json=TAG_DOC)  # Origin.Hash - другой коммит
        return httpx.Response(502)

    await _add(factory, (MODULE, REV), (upper, "a" * 40), ("example.invalid/gone", "b" * 40),
               ("example.invalid/wrong", "c" * 40), ("example.invalid/down", "d" * 40))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        assert await go_tags.resolve(factory, http, "https://proxy.example.invalid/", {}) == 5
    rows = await _rows(factory)
    assert (rows[(MODULE, REV)].status, rows[(MODULE, REV)].version) == ("tag", "v2.3.7")
    assert rows[(upper, "a" * 40)].status == "untagged"
    assert rows[("example.invalid/gone", "b" * 40)].status == "unknown"
    assert rows[("example.invalid/wrong", "c" * 40)].status == "error"
    assert "another commit" in rows[("example.invalid/wrong", "c" * 40)].error
    assert rows[("example.invalid/down", "d" * 40)].error == "HTTP 502"
    assert all(r.checked_at for r in rows.values())

    # сразу после проверки спрашивать нечего; сбой - через 6 ч, «тега нет» - через неделю, тег - никогда
    async with factory() as db:
        assert await go_tags.due_count(db) == 0 and not await go_tags.wake(db)
        await db.execute(update(GoRevision).values(checked_at=utcnow() - timedelta(hours=7)))
        await db.commit()
        assert await go_tags.due_count(db) == 2  # только сбои: 502 и ответ про другой коммит
        await db.execute(update(GoRevision).values(checked_at=utcnow() - timedelta(days=8)))
        await db.commit()
        assert await go_tags.due_count(db) == 4  # все, кроме тега


async def _no_sleep(_):
    return None


async def test_feed_off_and_https_only(app, factory):
    await _add(factory, (MODULE, REV))
    calls = []
    transport = httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(500))
    async with httpx.AsyncClient(transport=transport) as http:
        ctx = SimpleNamespace(factory=factory, http=http, cursor="c0", settings=SimpleNamespace(goproxy="off"))
        assert await sources.go_tags_feed(ctx) == (0, "c0")
        ctx.settings.goproxy = "http://proxy.example.invalid"
        with pytest.raises(sources.FeedError):
            await sources.go_tags_feed(ctx)
    assert not calls and (await _rows(factory))[(MODULE, REV)].status == "pending"


# ---------------------------------------------------------------- карточка находки
async def _advisory(factory, ranges: dict):
    async with factory() as db:
        db.add(OsvAdvisory(id="GO-2099-0001", ecosystem="Go", aliases=[GO_CVE], packages=[MODULE], affected=[]))
        db.add(OsvAffected(advisory_id="GO-2099-0001", ecosystem="Go", package=MODULE, ranges=ranges))
        await db.commit()


async def test_card_queues_revision_and_shows_tag_check(app, admin, factory, monkeypatch):
    engines_return(monkeypatch, go_matches)
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], go_report())
    fid = rows[GO_KEY].id

    # первое открытие: ревизия в очереди, feeds разбудится
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"] == {"status": "pending", "revision": REV[:12]}
    async with factory() as db:
        assert await go_tags.wake(db)
    assert set(await _rows(factory)) == {(MODULE, REV)}

    # прокси ответил тегом; бюллетень: ветка 2.0 исправлена в 2.0.12, ветка 2.3 - в 2.3.5
    async with factory() as db:
        await db.execute(update(GoRevision).values(status="tag", version="v2.3.7", ref="refs/tags/v2.3.7",
                                                   checked_at=utcnow()))
        await db.commit()
    await _advisory(factory, {"r": [{"i": "0", "f": "2.0.12"}, {"i": "2.1.0", "f": "2.3.5"}]})
    card = (await admin.get(f"/api/findings/{fid}")).json()
    g = card["copies"][0]["go"]
    assert g["rev"]["status"] == "tag" and g["rev"]["version"] == "v2.3.7"
    assert g["rev"]["affected"] is False and g["rev"]["fixed"] == ["2.0.12", "2.3.5"]
    assert g["rev"]["advisories"] == ["GO-2099-0001"]
    # справка: находка открыта, версия сопоставления - псевдоверсия, dirty видно
    assert card["status"] == "open" and card["package_version"] == PSEUDO and g["dirty"] is True

    # тег внутри уязвимого диапазона - «тоже затронут»
    async with factory() as db:
        await db.execute(update(OsvAffected).values(ranges={"r": [{"i": "0", "f": "2.3.9"}]}))
        await db.commit()
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"]["affected"] is True


async def test_dependency_module_is_never_queued(app, admin, factory, monkeypatch):
    """Модуль находки - зависимость (основной модуль бинарника другой): имя наружу не уходит."""
    engines_return(monkeypatch, go_matches)
    a = await make_asset(admin)
    rep = go_report()
    rep["binaries"]["go"][0]["module"] = "example.invalid/private/main"
    rows = await rematch(admin, factory, a["id"], rep)
    g = (await admin.get(f"/api/findings/{rows[GO_KEY].id}")).json()["copies"][0]["go"]
    assert g["self"] is False and "rev" not in g
    assert await _rows(factory) == {}


async def test_resolve_under_feeds_role(app, factory, roles, monkeypatch):  # noqa: F811
    """Очередь пишет бэкенд, ответ - feeds под своей ролью (права только на go_revisions)."""
    monkeypatch.setattr(go_tags.asyncio, "sleep", _no_sleep)
    await _add(factory, (MODULE, REV))
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json=TAG_DOC))
    async with httpx.AsyncClient(transport=transport) as http:
        assert await go_tags.resolve(roles["feeds"], http, "https://proxy.example.invalid", {}) == 1
    async with roles["feeds"]() as db:
        assert await go_tags.due_count(db) == 0
    assert (await _rows(factory))[(MODULE, REV)].status == "tag"


# Регрессия (ревью): при KASKAN_GOPROXY=off бэкенд ставил ревизию в очередь, feeds будился каждые
# 5 минут и сразу выходил, а карточка навсегда обещала ответ «в течение нескольких минут».
async def test_card_when_queries_are_off(app, admin, factory, monkeypatch):
    from app.config import get_settings
    from app.models import FeedState

    engines_return(monkeypatch, go_matches)
    a = await make_asset(admin)
    rows = await rematch(admin, factory, a["id"], go_report())
    fid = rows[GO_KEY].id

    monkeypatch.setattr(get_settings(), "goproxy", "off")
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"] == {"status": "off", "revision": REV[:12]}
    assert await _rows(factory) == {}
    # ревизия в очереди от времени, когда запрос был включен: feeds не будится, карточка - off
    await _add(factory, (MODULE, REV))
    async with factory() as db:
        assert not await go_tags.wake(db)
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"]["status"] == "off"

    # прокси задан, но источник go_tags выключен в настройках - тоже off, готовый ответ виден
    monkeypatch.setattr(get_settings(), "goproxy", "https://proxy.example.invalid")
    async with factory() as db:
        db.add(FeedState(name="go_tags", enabled=False))
        await db.commit()
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"]["status"] == "off"
    async with factory() as db:
        await db.execute(update(GoRevision).values(status="tag", version="v2.3.7", ref="refs/tags/v2.3.7",
                                                   checked_at=utcnow()))
        await db.commit()
    g = (await admin.get(f"/api/findings/{fid}")).json()["copies"][0]["go"]
    assert g["rev"]["status"] == "tag" and g["rev"]["version"] == "v2.3.7"


# Регрессия (ревью): ответ читался r.json() без предела, а пачка 50 x 30 с таймаута - около 25 минут
# при timeout_minutes=15 источника.
async def test_resolve_limits_answer_size_and_time(app, factory, monkeypatch):
    monkeypatch.setattr(go_tags.asyncio, "sleep", _no_sleep)
    feed = sources.FEEDS_BY_NAME["go_tags"]
    assert go_tags.BATCH * (go_tags.REQUEST_TIMEOUT + 0.2) < feed.timeout_minutes * 60 * 0.8

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/example.invalid/big/"):
            return httpx.Response(200, content=b'{"Version": "' + b"v" * (go_tags.MAX_INFO_BYTES + 10) + b'"}')
        return httpx.Response(200, json=TAG_DOC)

    await _add(factory, (MODULE, REV), ("example.invalid/big", "e" * 40))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        assert await go_tags.resolve(factory, http, "https://proxy.example.invalid", {}) == 2
    rows = await _rows(factory)
    assert rows[(MODULE, REV)].status == "tag"
    big = rows[("example.invalid/big", "e" * 40)]
    assert big.status == "error" and "larger than" in big.error

    # медленный ответ обрывается общим пределом на запрос
    monkeypatch.setattr(go_tags, "REQUEST_TIMEOUT", 0.05)

    async def slow(*_a, **_k):
        await asyncio.Event().wait()

    monkeypatch.setattr(go_tags, "_get_info", slow)
    await _add(factory, ("example.invalid/slow", "f" * 40))
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        assert await go_tags.resolve(factory, http, "https://proxy.example.invalid", {}) == 1
    assert (await _rows(factory))[("example.invalid/slow", "f" * 40)].error.startswith("TimeoutError")
