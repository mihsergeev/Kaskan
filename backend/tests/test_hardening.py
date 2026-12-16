"""Этап 7: оценка защищенности - проверки, балл, исключения, API.

Отчеты синтетические: «усиленный» сервер и тот же сервер, намеренно ослабленный.
"""

import copy
import datetime as dt

from app.collector.report import ReportIn
from app.hardening import cluster, host
from app.hardening.catalog import CATEGORIES, CHECKS
from app.hardening.score import grade, summarize
from tests.conftest import login, make_asset, make_client
from tests.test_collector import PW_VIEWER, _agent, gz, make_report
from tests.test_k8s import CLUSTER

TODAY = dt.date(2026, 11, 23)

HARD_FILES = [
    {"path": "/etc/passwd", "exists": True, "mode": "0644", "uid": 0, "gid": 0, "group": "root"},
    {"path": "/etc/group", "exists": True, "mode": "0644", "uid": 0, "gid": 0, "group": "root"},
    {"path": "/etc/shadow", "exists": True, "mode": "0640", "uid": 0, "gid": 42, "group": "shadow"},
    {"path": "/etc/gshadow", "exists": True, "mode": "0640", "uid": 0, "gid": 42, "group": "shadow"},
    {"path": "/etc/ssh/sshd_config", "exists": True, "mode": "0600", "uid": 0, "gid": 0, "group": "root"},
    {"path": "/etc/crontab", "exists": True, "mode": "0600", "uid": 0, "gid": 0, "group": "root"},
    {"path": "/etc/cron.d", "exists": True, "mode": "0700", "uid": 0, "gid": 0, "group": "root", "dir": True},
    {"path": "/boot/grub/grub.cfg", "exists": True, "mode": "0600", "uid": 0, "gid": 0, "group": "root"},
    {"path": "/root", "exists": True, "mode": "0700", "uid": 0, "gid": 0, "group": "root", "dir": True},
]
GOOD_SYSCTL = {
    "kernel.randomize_va_space": "2", "kernel.kptr_restrict": "1", "kernel.dmesg_restrict": "1",
    "kernel.yama.ptrace_scope": "1", "kernel.unprivileged_bpf_disabled": "2", "fs.protected_hardlinks": "1",
    "fs.protected_symlinks": "1", "fs.suid_dumpable": "0", "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.accept_redirects": "0", "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.all.log_martians": "1", "net.ipv4.ip_forward": "0",
}
GOOD_SSH = {
    "permitrootlogin": "no", "passwordauthentication": "no", "kbdinteractiveauthentication": "no", "usepam": "yes",
    "permitemptypasswords": "no", "maxauthtries": "4", "x11forwarding": "no", "allowtcpforwarding": "no",
    "clientaliveinterval": "300", "clientalivecountmax": "3", "logingracetime": "60", "loglevel": "VERBOSE",
    "ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr",
    "macs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
    "kexalgorithms": "sntrup761x25519-sha512@openssh.com,curve25519-sha256",
    "allowgroups": "sshusers", "banner": "/etc/issue.net", "maxsessions": "10", "maxstartups": "10:30:60",
    "hostbasedauthentication": "no", "ignorerhosts": "yes", "permituserenvironment": "no",
}


def hardened() -> dict:
    rep = make_report()
    rep["agent"]["version"] = "0.8.0"
    h = rep["host"]
    h["os"] = {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu 26.04 LTS"}
    h["kernel"] = {"release": "7.0.0-43-generic", "installed": ["7.0.0-43-generic"]}
    h["sysctl"], h["auto_updates"], h["apparmor"] = dict(GOOD_SYSCTL), "unattended-upgrades", "Y"
    h["mounts"] = [{"path": "/", "fstype": "ext4", "options": "rw,relatime"},
                   {"path": "/tmp", "fstype": "tmpfs", "options": "rw,nosuid,nodev,noexec"},
                   {"path": "/dev/shm", "fstype": "tmpfs", "options": "rw,nosuid,nodev,noexec"}]
    rep["services"] = ["ssh.service", "auditd.service", "systemd-timesyncd.service", "cron.service"]
    rep["ssh"]["config"] = dict(GOOD_SSH)
    rep["users"] = {"accounts": [{"name": "root", "uid": 0, "shell": "/bin/bash", "login": True, "password": "set"},
                                 {"name": "daemon", "uid": 1, "shell": "/usr/sbin/nologin", "login": False,
                                  "password": "locked"}],
                    "uid0": ["root"], "empty_password": [], "sudo_nopasswd": [], "privileged_groups": {},
                    "authorized_keys": []}
    rep["firewall"] = {"active": True, "backend": "nftables", "input_policy": "drop", "rules": 12, "ufw": "active"}
    rep["packages"] = [p for p in rep["packages"]]
    rep["hardening"] = {
        "files": copy.deepcopy(HARD_FILES),
        "login_defs": {"PASS_MAX_DAYS": "365", "PASS_MIN_DAYS": "1", "PASS_WARN_AGE": "7", "UMASK": "027"},
        "useradd_inactive": "30", "pwquality": {"minlen": "14"}, "pam_pwquality": True, "pam_faillock": True,
        "disabled_modules": ["cramfs", "freevxfs", "hfs", "hfsplus", "jffs2", "udf", "usb_storage", "dccp",
                             "sctp", "rds", "tipc"],
        "loaded_modules": [], "audit_rules": 40, "core_hard_zero": True, "coredump_storage": "none", "tmout": 900,
        "sudo_use_pty": True, "sudo_logfile": True, "grub_password": "set", "issue_os_info": False,
        "cron_allow": True, "at_allow": True,
    }
    rep["docker"] = {"present": False}
    return rep


def weakened() -> dict:
    """Тот же сервер с типичными ослаблениями."""
    rep = hardened()
    rep["ssh"]["config"].update({"permitrootlogin": "yes", "passwordauthentication": "yes", "x11forwarding": "yes",
                                 "maxauthtries": "10"})
    rep["host"]["sysctl"].update({"kernel.randomize_va_space": "0", "net.ipv4.conf.all.accept_redirects": "1",
                                  "kernel.dmesg_restrict": "0"})
    for f in rep["hardening"]["files"]:
        if f["path"] == "/etc/shadow":
            f["mode"] = "0644"
        if f["path"] == "/etc/crontab":
            f["mode"] = "0666"
    rep["firewall"]["active"] = False
    return rep


def results(rep: dict, **ctx) -> dict[str, tuple[str, str]]:
    report = ReportIn.model_validate(rep)
    c = host.HostContext(report=report, today=TODAY, os_eol=dt.date(2031, 5, 31),
                         packages={p["name"] for p in rep["packages"]}, **ctx)
    return {r["id"]: (r["status"], r["evidence"]) for r in host.evaluate(c)}


def test_catalog_and_evaluators_match():
    ids = set(host.EVALUATORS) | set(cluster.EVALUATORS)
    assert ids == set(CHECKS), (ids - set(CHECKS), set(CHECKS) - ids)
    for c in CHECKS.values():
        assert c.category in CATEGORIES and c.weight in (1, 2, 3)
        assert all(c.title) and all(c.why) and all(c.fix)
        assert c.id.startswith("k8s.") == (c.category == "k8s")


def test_hardened_host_passes():
    res = results(hardened())
    failed = {k: v for k, v in res.items() if v[0] == "fail"}
    assert not failed, failed
    assert res["docker.privileged"][0] == "na" and res["sys.os_supported"][0] == "pass"
    s = summarize([{"id": k, "status": v[0]} for k, v in res.items()], set())
    assert s["score"] == 100 and s["grade"] == "A"


def test_weakened_host_fails_expected_checks():
    good = results(hardened())
    bad = results(weakened())
    changed = {k for k in bad if good[k][0] == "pass" and bad[k][0] == "fail"}
    assert changed == {"ssh.root_login", "ssh.password_auth", "ssh.x11", "ssh.max_auth_tries", "sys.aslr",
                       "sys.redirects", "sys.dmesg", "files.shadow", "files.cron", "sys.firewall"}
    assert "/etc/shadow 0644" in bad["files.shadow"][1]
    s_good = summarize([{"id": k, "status": v[0]} for k, v in good.items()], set())
    s_bad = summarize([{"id": k, "status": v[0]} for k, v in bad.items()], set())
    assert s_good["score"] - s_bad["score"] >= 15
    # принятое отклонение не входит в балл
    s_waived = summarize([{"id": k, "status": v[0]} for k, v in bad.items()], {"sys.firewall"})
    assert s_waived["score"] > s_bad["score"] and s_waived["counts"]["waived"] == 1


def test_old_collector_is_unknown_not_failed():
    rep = hardened()
    rep.pop("hardening")
    res = results(rep)
    assert res["files.shadow"][0] == "unknown" and res["accounts.tmout"][0] == "unknown"
    assert res["ssh.root_login"][0] == "pass"


def test_docker_checks():
    rep = hardened()
    rep["host"]["sysctl"]["net.ipv4.ip_forward"] = "1"
    rep["docker"] = {
        "present": True, "version": "29.10.0",
        "daemon": {"icc": False, "live_restore": True, "userns_remap": True, "no_new_privileges": True,
                   "iptables": True},
        "containers": [
            {"name": "app", "image": "app:1", "state": "running", "network_mode": "app_default", "user": "1000",
             "readonly_rootfs": True, "memory_limit": 268435456, "pids_limit": 200, "cpu_limited": True,
             "healthcheck": True, "ports": [{"host_ip": "127.0.0.1", "host_port": 8080, "container_port": 80,
                                             "proto": "tcp"}]},
            {"name": "old", "image": "debian:10", "state": "exited", "privileged": True},
        ],
    }
    res = results(rep, images_os=[("app:1", "alpine 3.22", dt.date(2027, 5, 1))])
    dk = {k: v[0] for k, v in res.items() if k.startswith("docker.")}
    assert set(dk.values()) == {"pass"}, dk  # остановленный привилегированный контейнер не в счет
    assert res["sys.ip_forward"][0] == "na"
    rep["docker"]["containers"][0].update({"privileged": True, "memory_limit": 0, "user": "",
                                           "ports": [{"host_ip": "0.0.0.0", "host_port": 8080,  # noqa: S104
                                                      "container_port": 80, "proto": "tcp"}]})
    res = results(rep, images_os=[("debian:10", "debian 10", dt.date(2024, 6, 30))])
    for cid in ("docker.privileged", "docker.memory", "docker.non_root", "docker.ports_firewall", "docker.image_os"):
        assert res[cid][0] == "fail", (cid, res[cid])
    assert "debian 10" in res["docker.image_os"][1]


def test_cluster_checks():
    res = {r["id"]: r for r in cluster.evaluate(CLUSTER, [{"name": "1.36", "eolFrom": "2099-01-01"}], TODAY)}
    assert res["k8s.version"]["status"] == "pass"
    for cid in ("k8s.privileged", "k8s.hostpath", "k8s.network_policy", "k8s.anonymous", "k8s.cluster_admin",
                "k8s.wildcard_roles", "k8s.default_namespace", "k8s.image_pinned"):
        assert res[cid]["status"] == "fail", (cid, res[cid])
    assert "ci-deployer" in res["k8s.cluster_admin"]["evidence"] and "helm" not in res["k8s.cluster_admin"]["evidence"]
    # старый снимок сканера без лимитов и меток PSA: «нет данных», а не провал
    assert res["k8s.limits"]["status"] == "unknown" and res["k8s.pod_security"]["status"] == "unknown"
    empty = {r["id"]: r["status"] for r in cluster.evaluate({"pods": [], "version": {}}, None, TODAY)}
    assert empty["k8s.privileged"] == "na" and empty["k8s.version"] == "unknown"


def test_grades():
    assert [grade(x) for x in (100, 90, 89, 75, 60, 40, 39, None)] == ["A", "A", "B", "B", "C", "D", "E", ""]


async def test_api_flow(app, admin, factory):
    from sqlalchemy import update

    from app.models import HostConnection
    from app.sessions import utcnow

    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        assert (await c.post("/api/collector/report", content=gz(weakened()), headers=hdr)).status_code == 200
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as viewer:
        await login(viewer, "view", PW_VIEWER)
        cat = (await viewer.get("/api/hardening/catalog")).json()
        assert len(cat["checks"]) == len(CHECKS) and cat["checks"][0]["title"]["en"]
        out = (await viewer.get(f"/api/assets/{a['id']}/hardening")).json()
        by = {c["id"]: c for c in out["checks"]}
        assert by["files.shadow"]["status"] == "fail" and out["grade"] in "ABCDE" and out["score"] < 100
        assert len(out["history"]) == 1
        path = f"/api/assets/{a['id']}/hardening/waivers/sys.firewall"
        assert (await viewer.put(path, json={"note": "edge firewall"})).status_code == 403

    # исключение: оператор и выше, с причиной; балл растет
    path = f"/api/assets/{a['id']}/hardening/waivers/sys.firewall"
    assert (await admin.put(path, json={"note": "x"})).status_code == 422
    unknown = f"/api/assets/{a['id']}/hardening/waivers/no.such"
    assert (await admin.put(unknown, json={"note": "abc"})).status_code == 404
    assert (await admin.put(path, json={"note": "filtered by the edge firewall"})).status_code == 200
    waived = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    assert waived["score"] > out["score"] and waived["counts"]["waived"] == 1
    assert next(c for c in waived["checks"] if c["id"] == "sys.firewall")["waiver"]["note"].startswith("filtered")
    assert any(e["action"] == "hardening_waiver_set" for e in (await admin.get("/api/audit")).json())

    # сервер исправили: новый снимок, балл выше, история из двух точек
    async with factory() as db:
        await db.execute(update(HostConnection).values(collect_requested_at=utcnow()))
        await db.commit()
    async with make_client(app) as c:
        await c.post("/api/collector/agent/poll", json={}, headers=hdr)
        assert (await c.post("/api/collector/report", content=gz(hardened()), headers=hdr)).status_code == 200
    fixed = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    assert fixed["score"] == 100 and fixed["history"][-1]["score"] == 100 and len(fixed["history"]) == 2
    summary = (await admin.get("/api/hardening/summary")).json()
    assert summary[0]["asset_id"] == a["id"] and summary[0]["grade"] == "A"
    assert (await admin.delete(path)).status_code == 204


async def test_image_os_eol_finding(app, admin, factory):
    from app.models import EolProduct
    from tests.test_docker import IMAGE_SBOM, docker_report

    async with factory() as db:
        db.add(EolProduct(name="debian", label="Debian", releases=[{"name": "10", "eolFrom": "2024-06-30"}]))
        await db.commit()
    rep = docker_report()
    sbom = copy.deepcopy(IMAGE_SBOM)
    sbom["components"].append({"type": "operating-system", "name": "debian", "version": "10"})
    rep["docker"]["images"][0]["sbom"] = sbom
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=gz(rep), headers={"authorization": f"Bearer {token}"})
        assert r.status_code == 200, r.text
    rows = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "docker.image_os_eol"]
    assert len(rows) == 1 and rows[0]["location"] == "image:nginx:1.18"
    hard = (await admin.get(f"/api/assets/{a['id']}/hardening")).json()
    img = next(c for c in hard["checks"] if c["id"] == "docker.image_os")
    assert img["status"] == "fail" and "debian 10" in img["evidence"]


async def test_prune_keeps_daily_history(app, admin, factory):
    """Старше последних KEEP результатов остается по одному в день за DAILY_DAYS: изменение
    оценки за месяц в отчетах не теряется при сборе дважды в сутки."""
    from sqlalchemy import select

    from app.hardening import service
    from app.hardening.catalog import VERSION
    from app.models import HardeningResult
    from app.sessions import utcnow

    a = await make_asset(admin)
    now = utcnow()
    old = [now - dt.timedelta(days=d, hours=h) for d in range(1, 200) for h in (3, 15)]
    async with factory() as db:
        for when in sorted(old):
            db.add(HardeningResult(asset_id=a["id"], kind="host", version=VERSION, computed_at=when,
                                   collected_at=when, checks=[]))
        await db.flush()
        for i in range(service.KEEP):
            when = now - dt.timedelta(minutes=service.KEEP - i)
            db.add(HardeningResult(asset_id=a["id"], kind="host", version=VERSION, computed_at=when,
                                   collected_at=when, checks=[]))
        await db.flush()
        await service._prune(db, a["id"])
        await db.commit()
        kept = (await db.scalars(select(HardeningResult.collected_at)
                                 .where(HardeningResult.asset_id == a["id"]))).all()

    recent_edge = now - dt.timedelta(minutes=service.KEEP + 1)
    assert sum(1 for w in kept if w > recent_edge) == service.KEEP
    older = sorted(w for w in kept if w <= recent_edge)
    cutoff = now - dt.timedelta(days=service.DAILY_DAYS)
    by_day: dict = {}
    for w in old:
        if w >= cutoff:
            by_day[w.date()] = max(by_day.get(w.date(), w), w)
    assert older == sorted(by_day.values())
    assert all(w >= cutoff for w in older)


def test_docker_socket_proxy_read_only_passes():
    """Прокси сокета только на чтение - не нарушение docker.socket_mount; на запись или без фильтра - нарушение."""
    from tests.test_docker import LIFECYCLE, WOLLO_ARGS, proxy

    def socket_status(*containers) -> str:
        rep = hardened()
        rep["docker"] = {"present": True, "version": "29.10.0", "containers": list(containers)}
        return results(rep)["docker.socket_mount"][0]

    assert socket_status(proxy("ro", "wollomatic/socket-proxy:1.13.1")) == "pass"
    rw = proxy("rw", "wollomatic/socket-proxy:1.13.1",
               socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, "allowPOST=/containers/create"], "env": []})
    assert socket_status(rw) == "fail"
    # только start/stop/restart - средняя находка, но пункт защищенности не выполнен
    lifecycle = proxy("lc", "wollomatic/socket-proxy:1.13.2",
                      socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, LIFECYCLE], "env": []})
    assert socket_status(lifecycle) == "fail"
    old_agent = {"name": "old", "image": "wollomatic/socket-proxy:1.13.1", "state": "running",
                 "mounts": [{"type": "bind", "source": "/var/run/docker.sock", "destination": "/var/run/docker.sock"}]}
    assert socket_status(old_agent) == "fail"
