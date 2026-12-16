"""Задачи к исправлению (app/fix_tasks.py): классификация групп, строка списка объектов, обзор и вкладка
«Задачи».

Данные синтетические: адреса 192.0.2.0/24, имена example.invalid, CVE-2099-*, пути выдуманы.
"""

import datetime as dt

from sqlalchemy import event, select

from app import fix_tasks as ft
from app import pkg_where as pw
from app import tasks as tk
from app.models import Finding, HostPackage, HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset


def _g(key: str, kind: str, level: int, *, place: tk.Place | None = None, image: str = "", count: int = 1,
       **kw) -> tk.Group:
    return tk.Group(asset_id=1, key=key, kind=kind, level=level, place=place, image=image, count=count, **kw)


def _app(key: str, hint: str, paths: list[str], app: str = "") -> tk.Group:
    place = tk.Place(kind="binary", key=key, app=app or key, hint=hint, paths=paths)
    return _g(tk.APP_PREFIX + key, "lang", 1, place=place)


# ---------------------------------------------------------------- классификация
def test_os_task_takes_kernel_packages_and_os_owned_apps():
    """Ядро, пакеты ОС и приложения из пакетов ОС (ospkg, syspy, snap) - одна задача на сервер."""
    groups = [
        _g("pkg:kernel", "kernel", 0, os_type="deb", count=300, cves=300),
        _g("pkg:os", "os", 1, os_type="deb", packages=12, count=40),
        _app("docker", "ospkg", ["/usr/bin/dockerd"], "Docker"),
        _app("/usr/lib/python3/dist-packages", "syspy", ["/usr/lib/python3/dist-packages"]),
        _app("snap:lxd", "snap", ["/snap/lxd/1/bin/lxd"], "lxd"),
    ]
    tasks = ft.classify(groups)
    assert [(t.key, t.kind, t.level, t.counted) for t in tasks] == [("os", "os", 0, True)]
    os_task = tasks[0]
    assert os_task.kernel and len(os_task.groups) == 5 and os_task.section == "updates"
    assert ft.items(os_task, "ru") == ["ядро Linux", "пакеты ОС: 12", "Docker", "/usr/lib/python3/dist-packages", "lxd"]
    d = ft.describe(os_task, "ru")
    assert d["title"] == "Обновить пакеты ОС и перезагрузить"
    assert d["code"] == "sudo apt update && sudo apt full-upgrade\nsudo reboot"
    assert ft.describe(os_task, "en")["title"] == "Update OS packages and reboot"
    # без ядра - без перезагрузки; RPM и Alpine - своим менеджером пакетов
    plain = ft.classify([_g("pkg:os", "os", 1, os_type="rpm")])[0]
    d = ft.describe(plain, "ru")
    assert d["title"] == "Обновить пакеты ОС" and d["code"] == "sudo dnf upgrade --refresh"
    assert ft.describe(ft.classify([_g("pkg:kernel", "kernel", 0)])[0], "ru", "apk")["code"] == (
        "sudo apk update && sudo apk upgrade\nsudo reboot")


def test_images_apps_rules_and_mitigate():
    groups = [
        _g("image:nginx:1.25", "image", 1, image="nginx:1.25"),
        _g("image:redis:7@sha256:" + "a" * 64, "image", 0, image="redis:7@sha256:" + "a" * 64),
        _g("image:Kaskan/backend", "image", 1, image="Kaskan/backend"),
        _app("k0s", "distro", ["/var/lib/k0s/bin/containerd"]),
        _app("/opt/tool", "app", ["/opt/tool/bin/tool"], "tool"),
        _g(tk.LANG_KEY, "lang", 1, count=3),
        _g("docker.port_bypass_firewall", "rule", 1, count=4),
        _g("tls.cert_expired", "rule", 0),
        _g("pkg:mitigate", tk.MITIGATE, 1),
        _g("pkg:nofix", tk.WAITING, 3),
    ]
    tasks = ft.classify(groups)
    assert [t.key for t in tasks] == ["panel", "images", "app:/opt/tool", "app:k0s", "lang", "rule:tls.cert_expired",
                                      "rule:docker.port_bypass_firewall", "mitigate"]
    by = {t.key: t for t in tasks}
    # образы - одна задача со списком, дайджест не показывается
    assert ft.items(by["images"], "ru") == ["nginx:1.25", "redis:7"] and by["images"].level == 0
    assert "docker compose pull && docker compose up -d" in ft.describe(by["images"], "ru")["code"]
    assert ft.items(by["panel"], "ru") == ["backend"]
    assert {t.section for t in tasks if t.kind == "rule"} == {"settings"}
    assert by["mitigate"].section == "nofix"
    # «Ждем исправления» - не задача
    assert all(g.kind != tk.WAITING for t in tasks for g in t.groups)
    # у задачи из одной группы название - как у группы
    assert ft.describe(by["app:k0s"], "ru")["title"].startswith("Обновить k0s")


def test_service_versions_are_an_update_not_a_setting():
    """Уязвимые версии служб из внешнего скана (svc.*) - обновление службы, а не настройка: одна задача
    на группу, сразу после образов, с портами внутри."""
    groups = [
        _g("svc.update", "rule", 0, count=26, where=["192.0.2.10:8080", "192.0.2.10:8443"]),
        _g("svc.likely", "rule", 1, count=1, where=["192.0.2.10:443"]),
        _g("image:nginx:1.25", "image", 1, image="nginx:1.25"),
        _g("tls.cert_expired", "rule", 0),
    ]
    tasks = ft.classify(groups)
    assert [(t.key, t.kind, t.section) for t in tasks] == [
        ("images", "images", "updates"), ("svc:svc.update", "svc", "updates"), ("svc:svc.likely", "svc", "updates"),
        ("rule:tls.cert_expired", "rule", "settings")]
    assert ft.items(tasks[1], "ru") == ["192.0.2.10:8080", "192.0.2.10:8443"]
    assert ft.row_title("svc", tasks[1].groups[0], "ru", False) == ft.describe(tasks[1], "ru")["title"]


def test_below_fix_level_joins_existing_task_or_stays_out():
    """Группа ниже «к исправлению» входит в задачу того же действия, иначе - задача вне счета."""
    groups = [
        _g("pkg:kernel", "kernel", 1),
        _g("pkg:os", "os", 2),  # P3 пакетов ОС закроет то же обновление
        _g("pkg:oldkernel", "oldkernel", 3),  # старые ядра P4 - не к исправлению
        _g("http.hsts_missing", "rule", 2),
    ]
    tasks = ft.classify(groups)
    # вне счета: сначала «запланировать» (P3, средние), потом «низкий приоритет»
    assert [(t.key, t.counted, len(t.groups)) for t in tasks] == [
        ("os", True, 2), ("rule:http.hsts_missing", False, 1), ("oldkernel", False, 1)]
    assert [t.key for t in ft.fix_now(tasks)] == ["os"]
    # старые ядра P2 - задача «удалить старые ядра», раздел уборки
    old = ft.classify([_g("pkg:oldkernel", "oldkernel", 1)])[0]
    assert (old.key, old.counted, old.section) == ("oldkernel", True, "cleanup")


def test_stale_copies_pattern():
    stale = [
        "/root/before/usr/bin/dockerd", "/before-upgrade/opt/app/bin/app", "/old-root/usr/sbin/sshd",
        "/srv/oldroot/usr/bin/x", "/usr/local/bin/tool.bak", "/usr/local/bin/tool.bak.1", "/usr/local/bin/tool.orig",
        "/opt/app.old/bin/app", "/usr/local/bin/tool.old-2", "/var/backups/bin/tool", "/backup/usr/bin/x",
        "/srv/backup-20251101/bin/app", "/opt/upgrade-2025-11/bin/app", "/root/pre-upgrade_2026/x",
        "/opt/app/rollback/bin/app", "/opt/rollback-20251101/bin/app", "/srv/k8s-rollback/bin/kubelet",
    ]
    live = [
        "/usr/bin/dockerd", "/usr/local/bin/backup-agent", "/opt/backup-agent/bin/agent", "/opt/backupd/bin/x",
        "/opt/bakery/bin/oven", "/usr/local/bin/oldroot-tool", "/usr/lib/python3/dist-packages/rollback_lib/x.py",
        "/usr/bin/rollback", "/opt/beforehand/bin/x", "/opt/app/bin/app.bakery", "/srv/upgrade-tool/bin/x",
        "/home/user/backup.sh", "/opt/original/bin/x", "/var/lib/k0s/bin/containerd", "/opt/app/old/bin/x",
    ]
    assert [p for p in stale if not ft.is_stale(p)] == []
    assert [p for p in live if ft.is_stale(p)] == []


def test_stale_task_only_when_all_paths_are_copies():
    copy = _app("/root/before/usr/bin/dockerd", "path", ["/root/before/usr/bin/dockerd"])
    bak = _app("/usr/local/bin/tool.bak", "app", ["/usr/local/bin/tool.bak"], "tool.bak")
    mixed = _app("/opt/app", "app", ["/opt/app/bin/app", "/opt/app/bin/app.bak"], "app")
    tasks = ft.classify([copy, bak, mixed])
    assert [t.key for t in tasks] == ["app:/opt/app", "stale"]
    stale = tasks[1]
    assert stale.section == "cleanup" and len(stale.groups) == 2
    assert ft.items(stale, "ru") == ["/root/before/usr/bin/dockerd", "/usr/local/bin/tool.bak"]
    assert ft.describe(stale, "ru")["title"] == "Удалить старые копии бинарников"
    assert "уязвимости уйдут вместе с файлами" in ft.describe(stale, "ru")["fix"]


def test_system_binary_owner_with_dash_only_when_installed():
    """/usr/sbin/zabbix_agent2 - пакет zabbix-agent2, только если он стоит на сервере."""
    w = pw.locate("/usr/sbin/zabbix_agent2", {"zabbix-agent2"})
    assert (w.hint, w.os_packages, w.app) == ("ospkg", ("zabbix-agent2",), "zabbix_agent2")
    assert pw.locate("/usr/sbin/zabbix_agent2", {"curl"}).hint == "app"
    assert pw.locate("/sbin/zabbix_agent2", {"zabbix-agent2"}).hint == "ospkg"
    # вне системных каталогов владелец не выдумывается
    assert pw.locate("/usr/local/sbin/zabbix_agent2", {"zabbix-agent2"}).hint == "app"
    assert pw.locate("/opt/zabbix/bin/zabbix_agent2", {"zabbix-agent2"}).hint == "app"
    assert pw.sys_bin_packages("zabbix_agent2") == ("zabbix_agent2", "zabbix-agent2")
    assert pw.sys_bin_packages("curl") == ("curl",)


def test_rows_merge_one_action_across_assets():
    def asset(aid: int, image: str) -> list[ft.FixTask]:
        gs = [tk.Group(asset_id=aid, key="pkg:kernel", kind="kernel", level=0, count=5, p1=2, p2=3),
              tk.Group(asset_id=aid, key=f"image:{image}", kind="image", level=1, image=image, count=2, p2=2),
              tk.Group(asset_id=aid, key=tk.LANG_KEY, kind="lang", level=1, count=1, p2=1, names=["left-pad"]),
              tk.Group(asset_id=aid, key="host.ssh_password_auth", kind="rule", level=1, count=1, p2=1)]
        return ft.fix_now(ft.classify(gs))
    rows = {r.key: r for r in ft.rows({1: asset(1, "nginx:1.25"), 2: asset(2, "redis:7")}, "ru")}
    assert set(rows) == {"os", "images", "lang:1", "lang:2", "rule:host.ssh_password_auth"}
    assert rows["os"].assets == {1: 5, 2: 5} and (rows["os"].p1, rows["os"].p2) == (4, 6) and rows["os"].kernel
    assert rows["images"].items == ["nginx:1.25", "redis:7"] and rows["images"].assets == {1: 2, 2: 2}
    assert rows["lang:1"].items == ["left-pad"] and list(rows["lang:1"].assets) == [1]
    assert list(ft.rows({1: asset(1, "a:1")}, "ru"))[0].key == "os"
    assert ft.row_title("os", rows["os"].lead, "ru", True) == "Обновить пакеты ОС и перезагрузить"
    assert ft.row_title("images", rows["images"].lead, "en", False) == "Update container images"


# ---------------------------------------------------------------- API
def _pkg(asset_id: int, fp: str, prio: str, *, loc: str = "deb:openssl@3.0.2-0ubuntu1", fix: str = "3.0.2-0ubuntu1.1",
         source: str = "pkg", package: str = "openssl") -> Finding:
    return Finding(asset_id=asset_id, fingerprint=fp, source=source, rule_id=f"CVE-2099-{fp}", title="t",
                   severity="high", priority=prio, status="open", location=loc, package=package,
                   package_version="1", fix_version=fix)


def _scan(asset_id: int, fp: str, rule: str, sev: str) -> Finding:
    return Finding(asset_id=asset_id, fingerprint=fp, source="host", rule_id=rule, title=f"{rule} title",
                   severity=sev, status="open", location="host")


async def _host(admin, factory, n: int, *, zabbix_pkg: bool = True) -> int:
    """Сервер: ядро P1, openssl P2 и P3, zabbix_agent2 со вшитым модулем Go (пакет ОС), старая копия dockerd,
    образы, правило, P2 без исправления (ограничить доступ), P3 без исправления (ждем) и правило только P3."""
    a = await make_asset(admin, target=f"192.0.2.{100 + n}", name=f"fx-{n}.example.invalid")
    aid = a["id"]
    async with factory() as db:
        snap = HostSnapshot(asset_id=aid, mode="agent", collected_at=utcnow(), hostname=f"fx-{n}.example.invalid",
                            report={})
        db.add(snap)
        await db.flush()
        db.add_all([
            HostPackage(asset_id=aid, snapshot_id=snap.id, origin="sbom", type="go-module", name="golang.org/x/net",
                        version="v0.23.0", location="/usr/sbin/zabbix_agent2"),
            HostPackage(asset_id=aid, snapshot_id=snap.id, origin="sbom", type="go-module", name="golang.org/x/crypto",
                        version="v0.1.0", location="/root/before/usr/bin/dockerd"),
            HostPackage(asset_id=aid, snapshot_id=snap.id, origin="os", type="deb", name="openssl", version="1"),
            _pkg(aid, f"{n}k1", "P1", loc="deb:linux@6.8.0-49.49", package="linux", fix="6.8.0-51.52"),
            _pkg(aid, f"{n}o1", "P2"),
            _pkg(aid, f"{n}o2", "P3"),
            _pkg(aid, f"{n}z1", "P2", loc="go-module:golang.org/x/net@v0.23.0", package="golang.org/x/net",
                 fix="0.33.0"),
            _pkg(aid, f"{n}d1", "P1", loc="go-module:golang.org/x/crypto@v0.1.0", package="golang.org/x/crypto",
                 fix="0.31.0"),
            _pkg(aid, f"{n}i1", "P2", source="image", loc=f"image:nginx:1.{n}|deb:zlib1g", package="zlib1g"),
            _pkg(aid, f"{n}i2", "P2", source="image", loc="image:redis:7|deb:libc6", package="libc6"),
            _pkg(aid, f"{n}m1", "P2", loc="deb:bash@5.2", package="bash", fix=""),
            _pkg(aid, f"{n}w1", "P3", loc="deb:libxml2@2.9", package="libxml2", fix=""),
            _scan(aid, f"{n}s1", "host.ssh_password_auth", "high"),
            _scan(aid, f"{n}s2", "host.reboot_required", "medium"),
        ])
        if zabbix_pkg:
            db.add(HostPackage(asset_id=aid, snapshot_id=snap.id, origin="os", type="deb", name="zabbix-agent2",
                               version="1"))
        await db.commit()
    return aid


# os (ядро, openssl, zabbix), образы, старые копии, правило ssh, ограничить доступ
EXPECTED = ["os", "images", "stale", "rule:host.ssh_password_auth", "mitigate"]


async def test_asset_list_counts_tasks(app, admin, factory):
    aid = await _host(admin, factory, 1)
    other = await _host(admin, factory, 2, zabbix_pkg=False)
    rows = {r["id"]: r for r in (await admin.get("/api/assets")).json()}
    v = rows[aid]["vuln"]
    assert (v["tasks"], v["tasks_level"]) == (len(EXPECTED), 0), v
    # 8 уязвимостей к исправлению: ядро, openssl P2, модули Go x2, образы x2, bash P2, правило ssh
    fix = sum(rows[aid]["packages"].get(p, 0) for p in ("P1", "P2")) + rows[aid]["findings"].get("high", 0)
    assert fix == 8
    # без пакета zabbix-agent2 бинарник - отдельное приложение: еще одна задача
    assert rows[other]["vuln"]["tasks"] == len(EXPECTED) + 1
    clean = await make_asset(admin, target="192.0.2.140", name="fx-clean.example.invalid")
    assert next(r for r in (await admin.get("/api/assets")).json() if r["id"] == clean["id"])["vuln"]["tasks"] == 0


async def test_asset_list_task_count_has_no_n_plus_one(app, admin, factory):
    """Задачи списка считаются пакетом запросов на страницу: число запросов не растет с числом серверов."""
    await _host(admin, factory, 1)
    statements: list[str] = []

    def listen(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith(("SELECT", "WITH")):
            statements.append(statement)

    sync_engine = factory.kw["bind"].sync_engine
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        assert (await admin.get("/api/assets")).status_code == 200
        n_one = len(statements)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    for n in range(2, 7):
        await _host(admin, factory, n, zabbix_pkg=n % 2 == 0)
    statements.clear()
    event.listen(sync_engine, "before_cursor_execute", listen)
    try:
        rows = (await admin.get("/api/assets")).json()
        n_many = len(statements)
    finally:
        event.remove(sync_engine, "before_cursor_execute", listen)
    assert all(r["vuln"]["tasks"] >= len(EXPECTED) for r in rows)
    assert n_many == n_one, (n_one, n_many)


async def test_overview_tile_and_rows(app, admin, factory):
    one = await _host(admin, factory, 1)
    two = await _host(admin, factory, 2)
    v = (await admin.get("/api/overview/vulns")).json()
    assert (v["tasks"], v["task_assets"]) == (2 * len(EXPECTED), 2)
    assert v["counts"]["fix_now"] == 16
    rows = {r["key"]: r for r in v["actions"]}
    assert set(rows) == set(EXPECTED)
    os_row = rows["os"]
    # ядро P1, openssl P2 и модуль zabbix P2 на каждом сервере
    assert (os_row["title"], os_row["kernel"], os_row["p1"], os_row["p2"]) == (
        "Обновить пакеты ОС и перезагрузить", True, 2, 4)
    assert {a["id"]: a["closes"] for a in os_row["assets"]} == {one: 3, two: 3}
    assert os_row["section"] == "updates" and "zabbix_agent2" in os_row["items"]
    img = rows["images"]
    assert img["items"] == ["nginx:1.1", "redis:7", "nginx:1.2"] and img["p2"] == 4
    assert rows["stale"]["items"] == ["/root/before/usr/bin/dockerd"] and rows["stale"]["section"] == "cleanup"
    assert rows["rule:host.ssh_password_auth"]["section"] == "settings"
    assert rows["mitigate"]["title"] == "Исправления нет: ограничить доступ"
    # сортировка: срочные первыми (ядро P1, старая копия dockerd с P1), в уровне - на большем числе объектов,
    # затем сколько P1/P2 закроет
    assert [r["key"] for r in v["actions"]] == ["os", "stale", "images", "mitigate", "rule:host.ssh_password_auth"]
    # «По объектам»: на каждом сервере по задаче каждого вида
    assert [a["id"] for a in v["by_asset"]] == sorted([one, two])
    kinds = {"os": {"n": 1, "level": 0}, "images": {"n": 1, "level": 1}, "stale": {"n": 1, "level": 0},
             "rule": {"n": 1, "level": 1}, "mitigate": {"n": 1, "level": 1}}
    assert all((a["kinds"], a["total"], a["urgent"]) == (kinds, len(EXPECTED), 2) for a in v["by_asset"])
    en = (await admin.get("/api/overview/vulns", params={"lang": "en", "limit": 2})).json()
    assert [r["title"] for r in en["actions"]][0] == "Update OS packages and reboot"
    assert len(en["actions"]) == 2 and en["actions_more"] == len(EXPECTED) - 2
    assert (await admin.get("/api/overview/vulns", params={"lang": "de"})).status_code == 422


async def test_asset_tab_numbers_groups_and_keeps_details(app, admin, factory):
    aid = await _host(admin, factory, 1)
    body = (await admin.get(f"/api/assets/{aid}/tasks", params={"lang": "ru"})).json()
    fts = body["fix_tasks"]
    counted = [t for t in fts if t["counted"]]
    assert [t["key"] for t in counted] == EXPECTED
    assert [t["number"] for t in counted] == list(range(1, len(EXPECTED) + 1))
    assert [t["section"] for t in counted] == ["updates", "updates", "cleanup", "settings", "nofix"]
    # ниже «к исправлению»: правило только средней важности - без номера, после
    rest = [t for t in fts if not t["counted"]]
    assert [(t["key"], t["number"]) for t in rest] == [("rule:host.reboot_required", None)]
    os_task = counted[0]
    assert os_task["title"] == "Обновить пакеты ОС и перезагрузить" and os_task["kernel"] is True
    assert os_task["code"] == "sudo apt update && sudo apt full-upgrade\nsudo reboot"
    assert os_task["items"] == ["ядро Linux", "пакеты ОС: 1", "zabbix_agent2"]
    assert set(os_task["groups"]) == {"pkg:kernel", "pkg:os", "app:/usr/sbin/zabbix_agent2"}
    assert counted[1]["items"] == ["nginx:1.1", "redis:7"] and len(counted[1]["groups"]) == 2
    # подробные группы - на месте: у каждой задачи ее группы есть в tasks со своими находками и командами
    groups = {t["key"]: t for t in body["tasks"]}
    assert all(k in groups for t in fts for k in t["groups"])
    assert "reboot" in groups["pkg:kernel"]["code"] and groups["pkg:kernel"]["finding_ids"]
    assert groups["image:redis:7"]["finding_ids"] and groups["pkg:mitigate"]["items"]
    # «Ждем исправления» - не задача, блок на месте
    assert body["waiting"]["packages"] == 1
    assert all(k != "pkg:nofix" for t in fts for k in t["groups"])
    en = (await admin.get(f"/api/assets/{aid}/tasks", params={"lang": "en"})).json()
    assert en["fix_tasks"][0]["title"] == "Update OS packages and reboot"
    # принять риск по группе внутри задачи - как раньше
    g = groups["host.ssh_password_auth"]
    r = await admin.post(f"/api/assets/{aid}/tasks/status",
                         json={"key": g["key"], "finding_ids": g["finding_ids"], "status": "accepted"})
    assert r.status_code == 200 and r.json()["changed"] == 1
    after = (await admin.get(f"/api/assets/{aid}/tasks")).json()
    assert "rule:host.ssh_password_auth" not in [t["key"] for t in after["fix_tasks"]]
    row = next(r for r in (await admin.get("/api/assets")).json() if r["id"] == aid)
    assert row["vuln"]["tasks"] == len(EXPECTED) - 1


# ---------------------------------------------------------------- отчеты
def test_report_rows_texts_and_os_commands():
    """Строки «Что сделать» отчета: один объект - как задача на вкладке, несколько - общее действие; команда
    пакетов ОС - по менеджеру пакетов каждого объекта (без групп с ним - по пакетам ОС снимка)."""
    due = utcnow()

    def g(aid: int, key: str, kind: str, level: int, **kw) -> tk.Group:
        return tk.Group(asset_id=aid, key=key, kind=kind, level=level, count=1, **kw)
    snap_app = tk.Place(kind="binary", key="snap:lxd", app="lxd", hint=pw.SNAP, paths=["/snap/lxd/1/bin/lxd"])
    groups = [g(1, "pkg:kernel", "kernel", 0, os_type="deb", due=due), g(1, "ssh.x", "rule", 1, title="SSH thing"),
              g(2, "pkg:os", "os", 1, os_type="rpm", packages=2), g(3, "app:snap:lxd", "lang", 1, place=snap_app)]
    by = {aid: ft.fix_now(ft.classify([x for x in groups if x.asset_id == aid])) for aid in (1, 2, 3)}
    rows = ft.report_rows(by, "ru")
    assert [r.kind for r in rows] == ["os", "rule"]
    os_row = rows[0]
    assert sorted(os_row.assets) == [1, 2, 3] and os_row.kernel and os_row.due == due
    d = ft.row_text(os_row, "ru", {3: "apk"})
    assert d["title"] == "Обновить пакеты ОС и перезагрузить"
    assert d["code"] == ("# Alpine\nsudo apk update && sudo apk upgrade\nsudo reboot\n"
                         "# Debian, Ubuntu\nsudo apt update && sudo apt full-upgrade\nsudo reboot\n"
                         "# RHEL, Fedora\nsudo dnf upgrade --refresh\nsudo reboot")
    # менеджер пакетов неизвестен - команды для этого объекта нет, остальные - на месте
    assert "apk" not in ft.row_text(os_row, "ru")["code"]
    # один объект: название, «как» и команда - как у задачи на вкладке; у правила - от группы
    one = ft.report_rows({1: by[1]}, "en")
    assert ft.row_text(one[0], "en")["code"] == "sudo apt update && sudo apt full-upgrade\nsudo reboot"
    assert ft.row_text(one[1], "en")["title"] == "SSH thing"
    assert ft.say(1, "fix", "ru") == "1 задача к исправлению" and ft.say(3, "fix", "ru") == "3 задачи к исправлению"
    assert ft.say(5, "vulns", "ru") == "5 уязвимостей P1/P2" and ft.say(1, "fix", "en") == "1 task to fix"
    assert ft.say(2, "findings", "ru") == "2 критичные или высокие находки"
    assert (ft.vulns_word("site"), ft.vulns_word("host")) == ("findings", "vulns")


async def test_html_report_by_fix_tasks(app, admin, factory):
    """HTML-отчет по объекту: «Что сделать», паспорт и приложение - задачами к исправлению с номерами вкладки,
    команда пакетов ОС, группы внутри задач и ни одна группа не потеряна."""
    import html

    from sqlalchemy import select

    from app.hardening.catalog import VERSION as HVERSION
    from app.models import HardeningResult

    aid = await _host(admin, factory, 1)
    async with factory() as db:
        # оценка уже посчитана по снимку: отчет не пересчитывает ее из синтетического отчета
        snap = await db.scalar(select(HostSnapshot.id).where(HostSnapshot.asset_id == aid))
        db.add(HardeningResult(asset_id=aid, snapshot_id=snap, kind="host", version=HVERSION, checks=[]))
        await db.commit()
    tab = (await admin.get(f"/api/assets/{aid}/tasks", params={"lang": "ru"})).json()
    counted = [t for t in tab["fix_tasks"] if t["counted"]]
    body = (await admin.get(f"/api/reports/html?scope=asset&id={aid}&lang=ru")).text
    first = body.split('class="paper page passport"')[0]
    top = first.split("<h2>Что сделать и до какого срока</h2>")[1].split("</section>")[0]
    for t in counted:
        assert f"<b>{t['number']}. {html.escape(t['title'])}</b>" in top, t["title"]
    assert "sudo apt update &amp;&amp; sudo apt full-upgrade\nsudo reboot" in top
    assert "<span>ядро Linux</span><span>пакеты ОС: 1</span><span>zabbix_agent2</span>" in top
    main = first.split('<ol class="main">')[1].split("</ol>")[0]
    assert ("<li><b>5 задач к исправлению</b>: обновить пакеты ОС и перезагрузить, обновить образы контейнеров, "
            "удалить старые копии бинарников и еще 2. Срочных и важных находок в них: 8.</li>") in main
    # строка объекта: задачи главной цифрой, уязвимости - мелко
    assert ('<span class="num nw t-crit">5 задач</span><div class="small muted">8 уязвимостей P1/P2</div>'
            in first)
    pp = body.split(f'id="a{aid}"')[1].split("</article>")[0]
    assert "· 5 задач к исправлению · 8 уязвимостей P1/P2</span></h3>" in pp
    assert "<strong>1. Обновить пакеты ОС и перезагрузить</strong>" in pp
    assert "<strong>5. Исправления нет: ограничьте доступ к bash</strong>" in pp
    os_parts = pp.split("<strong>1. Обновить пакеты ОС и перезагрузить</strong>")[1].split("<strong>2. ")[0]
    assert '<div class="sub">' in os_parts and "Обновить ядро Linux и перезагрузить" in os_parts
    assert "<h4>Запланировать: P3 и средние, в счет не входят</h4>" in pp
    assert "Низкий приоритет" not in pp
    # приложение: те же номера, все группы вкладки - каждая внутри своей задачи
    appendix = body.split('id="tasks"')[1].split('id="evidence"')[0]
    # 11 открытых находок, одна без исправления - «Ждем исправления», не задача
    assert "<h1>10 находок - это 5 задач к исправлению и еще 1 - запланировать (P3 и средние)</h1>" in appendix
    for g in tab["tasks"]:
        assert html.escape(g["title"]) in appendix, g["title"]
    assert html.escape(tab["waiting"]["title"]) in appendix
    # для руководства: задачи без команд и без групп внутри
    ex = (await admin.get(f"/api/reports/html?scope=asset&id={aid}&lang=ru&audience=exec")).text
    assert "<strong>1. Обновить пакеты ОС и перезагрузить</strong>" in ex
    assert '<pre class="code">' not in ex and 'class="sub"' not in ex
    en = (await admin.get(f"/api/reports/html?scope=asset&id={aid}&lang=en")).text
    assert "<b>1. Update OS packages and reboot</b>" in en and "<b>5 tasks to fix</b>" in en


async def test_site_and_cluster_rows_count_rule_tasks(app, admin, factory):
    """Сайт и кластер: находки сканов - задачи по правилам, как у сервера (строка списка объектов)."""
    site = await make_asset(admin, "site", "shop.example.invalid")
    cluster = await make_asset(admin, "cluster", "k8s.example.invalid:6443", "lab-k8s")
    async with factory() as db:
        db.add_all([
            Finding(asset_id=site["id"], fingerprint="s1", source="http", rule_id="http.hsts_missing", title="hsts",
                    severity="high", status="open", location="https://shop.example.invalid/"),
            Finding(asset_id=site["id"], fingerprint="s2", source="http", rule_id="http.hsts_missing", title="hsts",
                    severity="high", status="open", location="https://shop.example.invalid/a"),
            Finding(asset_id=site["id"], fingerprint="s3", source="tls_cert", rule_id="tls.expired", title="tls",
                    severity="critical", status="open", location="shop.example.invalid:443"),
            Finding(asset_id=site["id"], fingerprint="s4", source="http", rule_id="http.clickjacking", title="cj",
                    severity="medium", status="open", location="https://shop.example.invalid/"),
            Finding(asset_id=cluster["id"], fingerprint="c1", source="k8s", rule_id="k8s.privileged", title="priv",
                    severity="high", status="open", location="pod:default/web"),
            _pkg(cluster["id"], "c2", "P1", source="image", loc="image:nginx:1.9|deb:zlib1g", package="zlib1g"),
        ])
        await db.commit()
    rows = {r["id"]: r for r in (await admin.get("/api/assets")).json()}
    # два правила к исправлению (одно на двух страницах), средняя важность - вне счета
    assert (rows[site["id"]]["vuln"]["tasks"], rows[site["id"]]["vuln"]["tasks_level"]) == (2, 0)
    # кластер: образ (P1) и правило Kubernetes
    assert (rows[cluster["id"]]["vuln"]["tasks"], rows[cluster["id"]]["vuln"]["tasks_level"]) == (2, 0)


# ---------------------------------------------------------------- «Запланировать» и «Низкий приоритет»
def test_tiers_and_order_below_fix_level():
    """Вне счета: уровень 2 (P3, средние) - «запланировать», ниже (P4, низкие, информационные) - «низкий
    приоритет»; P3 пакетов ОС при задаче к исправлению входит в нее. Порядок: к исправлению, plan, low."""
    groups = [
        _g("host.info_rule", "rule", 4),
        _g("pkg:oldkernel", "oldkernel", 3),
        _g("http.csp_missing", "rule", 3),
        _g("pkg:os", "os", 2),
        _g("pkg:kernel", "kernel", 1),
        _g("http.hsts_missing", "rule", 2),
        _app("/opt/tool/bin/tool", "", ["/opt/tool/bin/tool"]),
    ]
    groups[-1].level = 2
    tasks = ft.classify(groups)
    assert [(t.key, t.tier) for t in tasks] == [
        ("os", "fix"),
        ("app:/opt/tool/bin/tool", "plan"), ("rule:http.hsts_missing", "plan"),
        ("oldkernel", "low"), ("rule:http.csp_missing", "low"), ("rule:host.info_rule", "low")]
    # без задачи к исправлению P3 пакетов ОС - сама задача «запланировать»
    assert [(t.key, t.tier) for t in ft.classify([_g("pkg:os", "os", 2)])] == [("os", "plan")]


async def _below(admin, factory) -> tuple[int, int]:
    """Сервер _host (P3 openssl внутри «Обновить пакеты ОС», правило только средней важности) плюс средняя
    находка правила к исправлению, низкая и информационная находки; второй сервер - только P3 пакетов ОС и
    низкая находка."""
    one = await _host(admin, factory, 1)
    b = await make_asset(admin, target="192.0.2.150", name="fx-plan.example.invalid")
    two = b["id"]
    async with factory() as db:
        db.add_all([
            Finding(asset_id=one, fingerprint="b1", source="host", rule_id="host.ssh_password_auth",
                    title="ssh", severity="medium", status="open", location="host:sshd_config.d"),
            _scan(one, "b2", "host.motd_banner", "low"),
            _scan(one, "b3", "host.info_only", "info"),
            _pkg(two, "b4", "P3"),
            _pkg(two, "b5", "P3", loc="deb:curl@8.0", package="curl"),
            _scan(two, "b6", "host.motd_banner", "low"),
        ])
        await db.commit()
    return one, two


async def test_overview_plan_and_low_tiles_count_tasks(app, admin, factory):
    """Плитки «Запланировать» и «Низкий приоритет» - задачи вне счета, как раздел ниже «к исправлению» на
    вкладке «Задачи» объектов: задача, вошедшая в «к исправлению», второй раз не считается."""
    one, two = await _below(admin, factory)
    v = (await admin.get("/api/overview/vulns")).json()
    # «к исправлению» не изменилось: задачи только у первого сервера
    assert (v["tasks"], v["task_assets"]) == (len(EXPECTED), 1)
    # plan: правило host.reboot_required (средняя) у первого и «Обновить пакеты ОС» (только P3) у второго;
    # P3 openssl и средняя находка ssh первого - внутри задач к исправлению
    assert (v["plan_tasks"], v["plan_task_assets"], v["plan_task_findings"]) == (2, 2, 3)
    # low: низкая и информационная у первого, низкая у второго
    assert (v["low_tasks"], v["low_task_assets"], v["low_task_findings"]) == (3, 2, 3)
    # сходится с вкладкой «Задачи»: сумма по объектам, разбивка по tier
    tiers: dict[str, int] = {}
    for aid in (one, two):
        for t in (await admin.get(f"/api/assets/{aid}/tasks")).json()["fix_tasks"]:
            tiers[t["tier"]] = tiers.get(t["tier"], 0) + 1
            assert t["counted"] == (t["tier"] == "fix")
    assert tiers == {"fix": v["tasks"], "plan": v["plan_tasks"], "low": v["low_tasks"]}
    card = (await admin.get(f"/api/assets/{one}/tasks")).json()["fix_tasks"]
    assert [(t["key"], t["tier"]) for t in card if not t["counted"]] == [
        ("rule:host.reboot_required", "plan"), ("rule:host.motd_banner", "low"), ("rule:host.info_only", "low")]
    ssh = next(t for t in card if t["key"] == "rule:host.ssh_password_auth")
    assert (ssh["tier"], ssh["count"]) == ("fix", 2)


async def test_fix_now_unchanged_by_reading_all_levels(app, admin, factory):
    """all_by_asset читает находки сканов всех уровней, но задачи к исправлению - те же, что у
    fix_now_by_asset (строка списка объектов): ключи, уровни и сколько P1/P2 закроют."""
    one, two = await _below(admin, factory)
    async with factory() as db:
        now = utcnow()
        fix = await ft.fix_now_by_asset(db, [one, two], now)
        every = await ft.all_by_asset(db, [one, two], now)

    def brief(ts):
        return [(t.key, t.level, t.p1, t.p2) for t in ts]
    assert brief(fix[one]) == brief(ft.fix_now(every[one])) and [t.key for t in fix[one]] == EXPECTED
    assert fix[two] == [] and ft.fix_now(every[two]) == []
    assert {t.tier for t in every[two]} == {"plan", "low"}


async def test_overview_overdue_tile_counts_tasks(app, admin, factory):
    """«Просрочено»: число уязвимостей пакетов с вышедшим сроком прежнее, а overdue_tasks - в скольких задачах
    они лежат (любого уровня): openssl P2 и P3 первого сервера - одна задача «Обновить пакеты ОС», образ -
    своя задача, P3 второго сервера - задача «запланировать»."""
    one, two = await _below(admin, factory)
    past, future = utcnow() - dt.timedelta(days=3), utcnow() + dt.timedelta(days=3)
    async with factory() as db:
        due = {(one, "1o1"): past, (one, "1o2"): past, (one, "1i1"): past, (one, "1k1"): future, (two, "b5"): past}
        for f in (await db.scalars(select(Finding).where(Finding.asset_id.in_((one, two))))).all():
            if (f.asset_id, f.fingerprint) in due:
                f.due_at = due[(f.asset_id, f.fingerprint)]
        await db.commit()
    v = (await admin.get("/api/overview/vulns")).json()
    assert (v["overdue_tasks"], v["overdue_task_assets"]) == (3, 2)
    s = (await admin.get("/api/findings/summary")).json()
    assert s["packages_overdue"] == 4
    async with factory() as db:
        every = await ft.all_by_asset(db, [one, two], utcnow())
    late = {(aid, t.key): t.overdue for aid, ts in every.items() for t in ts if t.overdue}
    assert late == {(one, "os"): 2, (one, "images"): 1, (two, "os"): 1}
