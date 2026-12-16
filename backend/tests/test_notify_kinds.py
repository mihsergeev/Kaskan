"""Что присылать каналу: виды событий, порог важности и выбор KEV (kev_scope, миграция 0031).

Новая запись KEV про ПО, которого нет на объектах, по умолчанию не рассылается: такие события
приходили в чат десятками и не касались панели. Данные синтетические.
"""

import asyncio

from sqlalchemy import select, text

from app.models import Alert, NotifyChannel
from app.notify import deliver
from tests.conftest import elevate


def _ch(**over) -> NotifyChannel:
    base = dict(id=1, name="ops", type="webhook", enabled=True, config={}, min_severity="medium", kinds=[],
                kev_scope="mine", mode="instant")
    base.update(over)
    return NotifyChannel(**base)


def _kev(assets: int, severity: str = "high", **over) -> Alert:
    """Событие как у watch.radar: без объекта, число объектов с CVE - в details.assets."""
    return Alert(kind="kev_added", severity=severity, text_ru="kev", text_en="kev", muted=False,
                 details={"cve": "CVE-2099-0701", "assets": assets}, **over)


def _alert(kind: str, severity: str = "high", **over) -> Alert:
    return Alert(**{"kind": kind, "severity": severity, "text_ru": kind, "text_en": kind, "muted": False,
                    "details": {}, **over})


def test_kev_scope_mine_sends_only_kev_on_assets():
    mine = _ch()
    assert deliver.matches(mine, _kev(2, "critical"))
    assert not deliver.matches(mine, _kev(0, "high"))
    assert not deliver.matches(mine, _kev(0, "critical"))  # вымогатели в чужом ПО - тоже чужое
    # старое событие без details.assets считается чужим
    assert not deliver.matches(mine, Alert(kind="kev_added", severity="high", muted=False, details={}))
    # пустой kev_scope (объект собран без значения по умолчанию) - как mine
    assert not deliver.matches(_ch(kev_scope=None), _kev(0))


def test_kev_scope_all_and_off():
    every = _ch(kev_scope="all")
    assert deliver.matches(every, _kev(0)) and deliver.matches(every, _kev(3, "critical"))
    # «не присылать» - kev_added нет среди видов канала
    off = _ch(kinds=["finding_new", "hot_cve"], kev_scope="all")
    assert not deliver.matches(off, _kev(3, "critical")) and not deliver.matches(off, _kev(0))
    only_kev = _ch(kinds=["kev_added"])
    assert deliver.matches(only_kev, _kev(1)) and not deliver.matches(only_kev, _kev(0))
    assert not deliver.matches(only_kev, _alert("finding_new", "critical"))


def test_kinds_severity_and_threshold_still_apply():
    ch = _ch(kinds=["finding_new", "hot_cve", "kev_added"], min_severity="high")
    assert deliver.matches(ch, _alert("finding_new", "critical"))
    assert not deliver.matches(ch, _alert("finding_new", "medium"))  # ниже порога важности
    assert not deliver.matches(ch, _alert("port_opened", "critical"))  # вид не выбран
    assert not deliver.matches(ch, _kev(2, "medium"))
    assert not deliver.matches(ch, _alert("finding_new", "critical", muted=True))  # скрыто порогом показа
    # KEV на объекте (не только счетчиком) - тоже свое
    assert deliver.matches(ch, Alert(kind="kev_added", severity="critical", muted=False, details={}, asset_id=5))
    # остальные виды kev_scope не касается
    assert deliver.matches(_ch(), _alert("cve_radar", "high")) and deliver.matches(_ch(), _alert("hot_cve"))
    assert deliver.instant_for(_ch(mode="smart"), _kev(1, "critical"))
    assert not deliver.instant_for(_ch(mode="smart"), _kev(0, "critical"))
    assert not deliver.digest_for(_ch(mode="smart"), _kev(0, "high"))


async def test_channels_api_kev_scope(app, admin, factory):
    await elevate(admin)
    body = {"name": "ops", "type": "webhook", "config": {"url": "https://hooks.example.invalid/k"}}
    r = await admin.post("/api/notify/channels", json=body)
    assert r.status_code == 201, r.text
    ch = r.json()
    assert ch["kev_scope"] == "mine" and ch["kinds"] == []
    r = await admin.patch(f"/api/notify/channels/{ch['id']}", json={"kev_scope": "all"})
    assert r.status_code == 200 and r.json()["kev_scope"] == "all"
    assert (await admin.patch(f"/api/notify/channels/{ch['id']}", json={"kev_scope": "nope"})).status_code == 422
    r = await admin.patch(f"/api/notify/channels/{ch['id']}", json={"kinds": ["finding_new"]})
    assert r.json()["kev_scope"] == "all" and r.json()["kinds"] == ["finding_new"]  # меняется только присланное
    async with factory() as db:
        assert (await db.get(NotifyChannel, ch["id"])).kev_scope == "all"
    assert (await admin.delete(f"/api/notify/channels/{ch['id']}")).status_code == 204


# ---------------------------------------------------------------- миграция 0031
async def test_migration_sets_existing_channels_to_kev_on_assets_and_back(app, factory):
    from tests.test_retention import _alembic, _head

    await asyncio.to_thread(_alembic, "downgrade", "0030")
    try:
        async with factory() as db:
            # канал, созданный до обновления: пустой kinds - все виды, все записи KEV
            cid = await db.scalar(text(
                "INSERT INTO notify_channels (name, type, enabled, config, min_severity, kinds, mode, digest_hour, "
                "language, last_alert_id, fail_count, last_error, pending_action, discovered, created_by) "
                "VALUES ('old', 'webhook', true, '{}', 'medium', '{}', 'smart', 8, 'ru', 0, 0, '', '', '[]', '') "
                "RETURNING id"))
            await db.commit()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()  # у соединений пула могли остаться планы старой схемы
    try:
        async with factory() as db:
            assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
            ch = await db.get(NotifyChannel, cid)
            assert ch.kev_scope == "mine" and ch.kinds == []
            db.add_all([_kev(0, "high"), _kev(0, "critical"), _kev(2, "critical")])
            await db.flush()
            rows = (await db.scalars(select(Alert).where(Alert.kind == "kev_added").order_by(Alert.id))).all()
            assert [deliver.matches(ch, a) for a in rows] == [False, False, True]
            assert [deliver.instant_for(ch, a) for a in rows] == [False, False, True]
            await db.rollback()

        # откат: столбца нет, канал на месте
        await asyncio.to_thread(_alembic, "downgrade", "0030")
        try:
            async with factory() as db:
                cols = set((await db.scalars(text(
                    "SELECT column_name FROM information_schema.columns WHERE table_name = 'notify_channels'"))).all())
                assert "kev_scope" not in cols and "kinds" in cols
                assert await db.scalar(text("SELECT name FROM notify_channels WHERE id = :id"), {"id": cid}) == "old"
        finally:
            await asyncio.to_thread(_alembic, "upgrade", "head")
            await factory.kw["bind"].dispose()
        async with factory() as db:
            assert (await db.get(NotifyChannel, cid)).kev_scope == "mine"
    finally:
        async with factory() as db:
            await db.execute(text("DELETE FROM notify_channels WHERE id = :id"), {"id": cid})
            await db.commit()
