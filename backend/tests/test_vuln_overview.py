"""Общая картина уязвимостей: «к исправлению» в строке объекта, счетчики обзора и «что сделать»."""

import datetime as dt

from sqlalchemy import event, func, select, update

from app.models import Asset, Finding, HostPackage, HostSnapshot
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client


def _pkg(asset_id: int, fp: str, prio: str, *, loc: str = "deb:openssl@3.0.2-0ubuntu1", fix: str = "3.0.2-0ubuntu1.1",
         status: str = "open", review: bool = False, source: str = "pkg", **kw) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=fp, source=source, rule_id=f"CVE-2099-{fp}", title="t",
                   severity="high", priority=prio, status=status, location=loc, package=kw.pop("package", "openssl"),
                   package_version="1", fix_version=fix, needs_review=review, **kw)


def _scan(asset_id: int, fp: str, sev: str, status: str = "open", **kw) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=fp, source="tls", rule_id=f"tls.{fp}", title="t", severity=sev,
                   status=status, **kw)


async def test_fix_count_excludes_decided(app, admin, factory):
    """К исправлению - только открытые P1/P2 и критичные/высокие: принятые, ложные и закрытые Ubuntu или
    поставщиком не входят; на разборе входят в свой приоритет и считаются отдельно."""
    a = await make_asset(admin, target="192.0.2.50", name="srv-a.example.invalid")
    now = utcnow()
    async with factory() as db:
        # объект заведен 10 дней назад: есть с чем сравнить «7 дней назад»
        await db.execute(update(Asset).where(Asset.id == a["id"]).values(created_at=now - dt.timedelta(days=10)))
        db.add_all([
            _pkg(a["id"], "0001", "P1"),
            _pkg(a["id"], "0002", "P2", review=True),
            _pkg(a["id"], "0003", "P2", status="accepted"),
            _pkg(a["id"], "0004", "P1", status="false_positive"),
            _pkg(a["id"], "0005", "P2", status="not_affected", status_by="Ubuntu"),
            _pkg(a["id"], "0006", "P3"),
            _pkg(a["id"], "0007", "P4"),
            _scan(a["id"], "crit", "critical"),
            _scan(a["id"], "med", "medium"),
            # исправлена 2 дня назад, найдена 9 дней назад: неделю назад была к исправлению
            _pkg(a["id"], "0008", "P1", status="fixed", first_seen_at=now - dt.timedelta(days=9),
                 fixed_at=now - dt.timedelta(days=2)),
        ])
        await db.commit()
    row = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    fix = (row["packages"].get("P1", 0) + row["packages"].get("P2", 0) + row["findings"].get("critical", 0)
           + row["findings"].get("high", 0))
    assert fix == 3, row
    # задачи: пакеты ОС (P1 и P2 openssl) и правило сканов (критичная)
    assert row["vuln"] == {"review": 1, "vendor_closed": 1, "fix_prev": 1, "tasks": 2, "tasks_level": 0}

    r = await admin.get("/api/overview/vulns")
    assert r.status_code == 200, r.text
    v = r.json()
    assert v["counts"] == {"fix_now": 3, "urgent": 2, "important": 1, "fix_packages": 2, "plan": 2, "plan_packages": 1,
                           "low": 1, "low_packages": 1, "review": 1, "vendor_closed": 1}
    assert v["truncated"] is False and v["max_assets"] == 2000
    assert len(v["days"]) == 14 and v["days"][-1] == now.date().isoformat()
    # сегодня - три открытых, 4 дня назад - только исправленная позже, 13 дней назад - ничего
    assert v["fix"][-1] == 3 and v["fix"][-5] == 1 and v["fix"][0] == 0


async def test_new_asset_has_no_trend(app, admin, factory):
    a = await make_asset(admin, target="192.0.2.51")
    async with factory() as db:
        db.add(_pkg(a["id"], "0101", "P1"))
        await db.commit()
    row = next(x for x in (await admin.get("/api/assets")).json() if x["id"] == a["id"])
    assert row["vuln"]["fix_prev"] is None


async def _host_with_packages(admin, factory, n: int, *, k0s_p2: int = 3) -> int:
    """Сервер: openssl (P2 x2, один закрыт Ubuntu), zlib на первом (P1), бинарники k0s с модулем Go,
    образ, P2 без исправления и пакет только с P3."""
    a = await make_asset(admin, target=f"192.0.2.{60 + n}", name=f"node-{n}.example.invalid")
    aid = a["id"]
    now = utcnow()
    async with factory() as db:
        snap = HostSnapshot(asset_id=aid, mode="agent", collected_at=now, hostname=f"node-{n}.example.invalid",
                            report={})
        db.add(snap)
        await db.flush()
        db.add_all([
            HostPackage(asset_id=aid, snapshot_id=snap.id, origin="sbom", type="go-module", name="golang.org/x/net",
                        version="v0.23.0", location="/var/lib/k0s/bin/containerd"),
            _pkg(aid, f"{n}01", "P2"),
            _pkg(aid, f"{n}02", "P2"),
            _pkg(aid, f"{n}03", "P2", status="not_affected", status_by="Ubuntu"),
            _pkg(aid, f"{n}20", "P3", loc="deb:less@590-2", package="less", fix="590-2ubuntu1"),
            # без исправления: обновление не поможет, это задача «ограничить доступ»
            _pkg(aid, f"{n}21", "P2", loc="deb:bash@5.2", package="bash", fix=""),
            _pkg(aid, f"{n}30", "P2", source="image", loc="image:nginx:1.25|deb:zlib1g", package="zlib1g"),
            *[_pkg(aid, f"{n}4{i}", "P2", loc="go-module:golang.org/x/net@v0.23.0", package="golang.org/x/net",
                   fix="0.33.0") for i in range(k0s_p2)],
        ])
        if n == 1:
            db.add(_pkg(aid, f"{n}10", "P1", loc="deb:zlib@1.3", package="zlib1g", fix="1.3.1"))
        await db.commit()
    return aid


async def test_fix_actions_across_assets(app, admin, factory):
    """«Что сделать»: одна задача на несколько серверов, считаются только открытые находки к исправлению."""
    one = await _host_with_packages(admin, factory, 1)
    two = await _host_with_packages(admin, factory, 2)
    v = (await admin.get("/api/overview/vulns")).json()
    acts = {a["key"]: a for a in v["actions"]}
    # P2 без исправления - не обновление, а «ограничить доступ»; сначала срочные (P1 zlib на первом), в уровне -
    # на большем числе объектов, затем больше P1/P2
    assert [a["key"] for a in v["actions"]] == ["os", "app:k0s", "images", "mitigate"]
    assert (v["tasks"], v["task_assets"]) == (8, 2)
    k0s = acts["app:k0s"]
    assert (k0s["kind"], k0s["title"], k0s["p2"], k0s["hint"]) == ("app", "Обновить k0s", 6, "distro")
    assert k0s["items"] == ["containerd"]
    assert {x["id"] for x in k0s["assets"]} == {one, two}
    os_row = acts["os"]
    # openssl и zlib - одна задача на сервер; закрытая Ubuntu находка не в счет, P3 (less) - в задаче, но не в
    # «закроет»
    assert (os_row["title"], os_row["p1"], os_row["p2"], os_row["total"]) == ("Обновить пакеты ОС", 1, 4, 7)
    assert {x["id"]: x["closes"] for x in os_row["assets"]} == {one: 3, two: 2}
    assert acts["images"]["items"] == ["nginx:1.25"] and acts["images"]["p2"] == 2
    assert v["actions_more"] == 0
    assert len((await admin.get("/api/overview/vulns?limit=2")).json()["actions"]) == 2


async def test_by_asset_matrix(app, admin, factory):
    """«По объектам»: у каждого объекта с задачами к исправлению - число задач по видам и самая срочная,
    всего и срочных; больше срочных - первыми. Объект без задач к исправлению (только P3) не попадает."""
    one = await _host_with_packages(admin, factory, 1)
    two = await _host_with_packages(admin, factory, 2)
    site = await make_asset(admin, target="192.0.2.90", name="site.example.invalid")
    calm = await make_asset(admin, target="192.0.2.91", name="calm.example.invalid")
    async with factory() as db:
        # два правила сканов: критичное и высокое - две задачи одного вида, цвет - по критичной; уязвимая версия
        # службы из внешнего скана - свой вид svc
        db.add_all([_scan(site["id"], "crit", "critical"), _scan(site["id"], "hi", "high"),
                    Finding(asset_id=site["id"], fingerprint="svc1", source="ports", rule_id="svc.CVE-2099-0901",
                            title="t", severity="high", status="open", location="192.0.2.90:443"),
                    _pkg(calm["id"], "0901", "P3")])
        await db.commit()
    v = (await admin.get("/api/overview/vulns")).json()
    by = {a["id"]: a for a in v["by_asset"]}
    assert calm["id"] not in by
    assert by[one] == {"id": one, "name": "node-1.example.invalid", "total": 4, "urgent": 1,
                       "kinds": {"os": {"n": 1, "level": 0}, "app": {"n": 1, "level": 1},
                                 "images": {"n": 1, "level": 1}, "mitigate": {"n": 1, "level": 1}}}
    assert (by[two]["total"], by[two]["urgent"], by[two]["kinds"]["os"]) == (4, 0, {"n": 1, "level": 1})
    assert by[site["id"]]["kinds"] == {"rule": {"n": 2, "level": 0}, "svc": {"n": 1, "level": 1}}
    assert (by[site["id"]]["total"], by[site["id"]]["urgent"]) == (3, 1)
    # сумма задач по объектам - та же, что в плитке
    assert sum(a["total"] for a in v["by_asset"]) == v["tasks"] and len(v["by_asset"]) == v["task_assets"]
    # больше срочных первыми, при равных - больше задач (у первого сервера 4, у сайта 3)
    assert [a["id"] for a in v["by_asset"]] == [one, site["id"], two]


async def test_vulns_query_count_is_constant(app, admin, factory):
    """Без N+1: число запросов не растет с числом серверов."""
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith(("SELECT", "WITH")):
            statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    await _host_with_packages(admin, factory, 1)
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        assert (await admin.get("/api/overview/vulns")).status_code == 200
        n_one = len(statements)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    for n in range(2, 7):
        await _host_with_packages(admin, factory, n)
    statements.clear()
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        v = (await admin.get("/api/overview/vulns")).json()
        n_many = len(statements)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert len(next(a for a in v["actions"] if a["key"] == "app:k0s")["assets"]) == 6
    assert n_many == n_one, (n_one, n_many)


async def test_viewer_reads_and_changes_nothing(app, admin, factory):
    await _host_with_packages(admin, factory, 1)
    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    writes: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")):
            writes.append(statement)

    async with factory() as db:
        before = (await db.execute(select(Finding.status, func.count()).group_by(Finding.status)
                                   .order_by(Finding.status))).all()
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        sync_engine = factory.kw["bind"].sync_engine
        event.listen(sync_engine, "before_cursor_execute", listen)
        try:
            r = await v.get("/api/overview/vulns")
            rows = await v.get("/api/assets")
        finally:
            event.remove(sync_engine, "before_cursor_execute", listen)
    assert r.status_code == 200 and rows.status_code == 200
    assert r.json()["counts"]["fix_now"] > 0
    # обращение к API не пишет ничего, кроме служебного (сессия, журнал входа)
    assert not [w for w in writes if "findings" in w or "assets" in w], writes
    async with factory() as db:
        after = (await db.execute(select(Finding.status, func.count()).group_by(Finding.status)
                                  .order_by(Finding.status))).all()
    assert before == after
    async with make_client(app) as anon:
        assert (await anon.get("/api/overview/vulns")).status_code == 401


async def test_go_stdlib_finds_its_binary(app, admin, factory):
    """SBOM пишет Go stdlib как go1.23.1, сопоставление - место в том же виде (правила 5, миграция 0057 слила
    прежние «stdlib@1.23.1»): находки ведут к своему бинарнику (действие «обновить приложение», путь в
    «Что обновить» сервера), а не в общую корзину «без пути». Пути ищутся только равенством места."""
    a = await make_asset(admin, target="192.0.2.80", name="go-1.example.invalid")
    aid = a["id"]
    async with factory() as db:
        snap = HostSnapshot(asset_id=aid, mode="agent", collected_at=utcnow(), hostname="go-1.example.invalid",
                            report={})
        db.add(snap)
        await db.flush()
        db.add_all([
            HostPackage(asset_id=aid, snapshot_id=snap.id, origin="sbom", type="go-module", name="stdlib",
                        version="go1.23.1", location="/usr/local/bin/tool"),
            _pkg(aid, "s1", "P2", loc="go-module:stdlib@go1.23.1", package="stdlib", fix="1.23.5"),
            _pkg(aid, "s2", "P2", loc="go-module:stdlib@go1.23.1", package="stdlib", fix="1.23.5"),
            _pkg(aid, "s3", "P1", loc="go-module:stdlib@go1.23.1", package="stdlib", fix="1.23.5"),
        ])
        await db.commit()
    v = (await admin.get("/api/overview/vulns")).json()
    assert [(x["key"], x["kind"], x["p1"], x["p2"]) for x in v["actions"]] == [("app:/usr/local/bin/tool", "app", 1, 2)]
    up = (await admin.get(f"/api/assets/{aid}/updates")).json()
    std = [i for i in up["items"] if i["package"] == "stdlib"]
    assert std and all("/usr/local/bin/tool" in [w["path"] for w in i["where"]] for i in std), std


async def test_actions_skip_servers_without_p1_p2_and_split_unknown_paths(app, admin, factory):
    """В строке действия только серверы, где оно закроет P1/P2. Пакет без пути в SBOM - отдельно на каждом
    сервере: это разные приложения, одним действием через серверы их не обновить."""
    one = await make_asset(admin, target="192.0.2.81", name="p-1.example.invalid")
    two = await make_asset(admin, target="192.0.2.82", name="p-2.example.invalid")
    async with factory() as db:
        db.add_all([
            _pkg(one["id"], "o1", "P2"),
            # на втором сервере у openssl только P3: обновление там P1/P2 не закроет
            _pkg(two["id"], "o2", "P3"),
            _pkg(one["id"], "l1", "P2", loc="npm:left-pad@1.1.0", package="left-pad", fix="1.3.0"),
            _pkg(two["id"], "l2", "P1", loc="npm:left-pad@1.1.0", package="left-pad", fix="1.3.0"),
        ])
        await db.commit()
    acts = {x["key"]: x for x in (await admin.get("/api/overview/vulns")).json()["actions"]}
    # на втором сервере пакеты ОС только P3: задача там не к исправлению и в строку не входит
    os_row = acts["os"]
    assert [x["id"] for x in os_row["assets"]] == [one["id"]] and os_row["total"] == 1
    lp1, lp2 = acts[f"lang:{one['id']}"], acts[f"lang:{two['id']}"]
    assert [x["id"] for x in lp1["assets"]] == [one["id"]]
    assert (lp1["p1"], lp1["p2"], lp1["items"]) == (0, 1, ["left-pad"])
    assert [x["id"] for x in lp2["assets"]] == [two["id"]] and lp2["p1"] == 1
    assert lp1["title"] == "Обновить зависимости приложений"
    assert "lang" not in acts


async def test_image_without_fix_is_not_an_update(app, admin, factory):
    """Образ: находка без исправления не дает действия «обновить образ» ни в обзоре, ни в задачах - она в
    «ограничьте доступ» (P1/P2) или «Ждем исправления»; с исправлением - дает."""
    a = await make_asset(admin, target="192.0.2.83", name="img-1.example.invalid")
    aid = a["id"]
    async with factory() as db:
        db.add_all([
            _pkg(aid, "i1", "P2", source="image", loc="image:nginx:1.25|deb:zlib1g", package="zlib1g"),
            _pkg(aid, "i2", "P2", source="image", loc="image:redis:7|deb:libc6", package="libc6", fix=""),
            _pkg(aid, "i3", "P3", source="image", loc="image:redis:7|deb:libssl3", package="libssl3", fix=""),
        ])
        await db.commit()
    acts = {x["key"]: x for x in (await admin.get("/api/overview/vulns")).json()["actions"]}
    assert acts["images"]["items"] == ["nginx:1.25"] and "mitigate" in acts
    body = (await admin.get(f"/api/assets/{aid}/tasks", params={"lang": "ru"})).json()
    tasks = {t["key"]: t for t in body["tasks"]}
    assert "image:nginx:1.25" in tasks and "image:redis:7" not in tasks
    assert tasks["image:nginx:1.25"]["cves"] == 1
    mitigate = next(t for t in body["tasks"] if t["kind"] == "mitigate")
    assert [i["package"] for i in mitigate["items"]] == ["libc6 (redis:7)"]
    assert [i["package"] for i in body["waiting"]["items"]] == ["libssl3 (redis:7)"]


async def test_overview_flags_truncated_assets(app, admin, factory, monkeypatch):
    """Объектов больше предела: обзор считает первые и говорит об этом (truncated), а не молчит."""
    from app import vuln_overview

    await make_asset(admin, target="192.0.2.84", name="t-1.example.invalid")
    await make_asset(admin, target="192.0.2.85", name="t-2.example.invalid")
    monkeypatch.setattr(vuln_overview, "MAX_ASSETS", 1)
    v = (await admin.get("/api/overview/vulns")).json()
    assert v["truncated"] is True and v["max_assets"] == 1
