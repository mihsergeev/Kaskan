"""Файл ядра (linux-kernel) не сопоставляется по версиям апстрима, если ядро стоит пакетом дистрибутива."""

import asyncio
from dataclasses import dataclass

import pytest
from sqlalchemy import select, text

from app.match import kernels
from app.match.osv_engine import Match
from app.models import Finding, HostPackage, HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset


@dataclass
class P:
    type: str
    name: str
    version: str = ""


def _rep(release: str) -> dict:
    return {"host": {"kernel": {"release": release}}}


@pytest.mark.parametrize(("release", "pkgs", "want"), [
    # работающее ядро - из пакета: все сборки ядер из пакетов (и оставшиеся старые)
    ("5.15.0-171-generic", [P("deb", "linux-image-5.15.0-171-generic"), P("deb", "linux-image-5.15.0-60-generic"),
                            P("deb", "linux-image-generic"), P("deb", "openssl")],
     {"5.15.0-171-generic", "5.15.0-60-generic"}),
    ("6.8.0-49-generic", [P("deb", "linux-image-unsigned-6.8.0-49-generic")], {"6.8.0-49-generic"}),
    ("6.1.0-28-amd64", [P("deb", "linux-image-6.1.0-28-amd64-unsigned")], {"6.1.0-28-amd64"}),
    ("5.14.0-427.13.1.el9_4.x86_64", [P("rpm", "kernel-core", "5.14.0-427.13.1.el9_4")], {"5.14.0-427.13.1.el9_4"}),
    ("5.15.0-200.131.27.el9uek.x86_64", [P("rpm", "kernel-uek", "5.15.0-200.131.27.el9uek")],
     {"5.15.0-200.131.27.el9uek"}),
    ("6.6.31-0-lts", [P("apk", "linux-lts", "6.6.31-r0")], {"6.6.31-0-lts"}),
    # свое ядро (собранное, хостерское, mainline), а пакет дистрибутива остался - не отбрасываем ничего
    ("6.12.7-custom", [P("deb", "linux-image-5.15.0-171-generic")], set()),
    ("5.14.0-500.el9.x86_64", [P("rpm", "kernel-core", "5.14.0-427.13.1.el9_4")], set()),
    # только kernel-devel той же версии, заголовки и утилиты - не ядро из пакета
    ("5.14.0-427.13.1.el9_4.x86_64", [P("rpm", "kernel-devel", "5.14.0-427.13.1.el9_4")], set()),
    ("5.15.0-171-generic", [P("deb", "linux-libc-dev"), P("deb", "linux-headers-5.15.0-171-generic"),
                            P("rpm", "kernel-tools", "5.15.0-171")], set()),
    # нет данных о работающем ядре
    ("", [P("deb", "linux-image-5.15.0-171-generic")], set()),
])
def test_distro_builds(release, pkgs, want):
    assert kernels.distro_builds(_rep(release), pkgs) == want


def test_drop_binary_kernel_only_package_builds():
    def m(ptype, name, version="5.15.0-60-generic"):
        return Match(engine="grype", vuln_id="CVE-2099-9001", pkg_key=f"{ptype}:{name}@{version}", name=name,
                     version=version, type=ptype, fix="7.3.5")
    found = [m("linux-kernel", "linux-kernel"), m("linux-kernel", "linux-kernel", "6.12.7-custom"),
             m("linux-kernel-module", "nvidia", "535.129.03"), m("linux-kernel-module", "e1000e"),
             m("deb", "linux"), m("go-module", "golang.org/x/net")]
    got = kernels.drop_binary_kernel(found, {"5.15.0-60-generic"})
    assert [(x.type, x.version) for x in got] == [
        ("linux-kernel", "6.12.7-custom"), ("linux-kernel-module", "535.129.03"), ("deb", "5.15.0-60-generic"),
        ("go-module", "5.15.0-60-generic")]
    rpm = m("linux-kernel", "linux-kernel", "5.14.0-427.13.1.el9_4.x86_64")
    assert kernels.drop_binary_kernel([rpm], {"5.14.0-427.13.1.el9_4"}) == []
    # нет сборок из пакетов (свое ядро или нет данных) - ничего не отбрасывается
    assert kernels.drop_binary_kernel(found, set()) == found


def _f(aid, fp, loc, status="open", rule="CVE-2099-9001", version="5.15.0-60-generic", status_by=""):
    return Finding(asset_id=aid, fingerprint=fp, source="pkg", rule_id=rule, title="t", severity="high",
                   priority="P3", status=status, location=loc, package="linux-kernel",
                   package_version=version, fix_version="7.3.5", status_by=status_by)


def _snap(aid, release):
    return HostSnapshot(asset_id=aid, mode="agent", collected_at=utcnow(), report=_rep(release))


async def test_migration_drops_binary_kernel_findings(app, admin, factory):
    """0058: находки по файлу ядра удаляются, только если работающее ядро из пакета и версия находки -
    сборка из пакета; решения человека, свое ядро и сервер без данных о ядре не трогаются."""
    from tests.test_retention import _alembic, _head

    distro = (await make_asset(admin, target="192.0.2.95", name="ub-1.example.invalid"))["id"]
    custom = (await make_asset(admin, target="192.0.2.96", name="own-kernel.example.invalid"))["id"]
    left_pkg = (await make_asset(admin, target="192.0.2.94", name="own-left.example.invalid"))["id"]
    unknown = (await make_asset(admin, target="192.0.2.93", name="no-uname.example.invalid"))["id"]
    loc = "linux-kernel:linux-kernel@5.15.0-60-generic"
    own = "linux-kernel:linux-kernel@6.12.7-custom"
    await asyncio.to_thread(_alembic, "downgrade", "0057")
    try:
        async with factory() as db:
            # у distro был снимок со своим ядром, последний - с пакетным: считается последний
            snaps = [_snap(distro, "6.12.7-custom"), _snap(distro, "5.15.0-60-generic"), _snap(custom, ""),
                     _snap(left_pkg, "6.12.7-custom"), _snap(unknown, "")]
            for snap in snaps:
                db.add(snap)
                await db.flush()
            for aid, snap in ((distro, snaps[1]), (left_pkg, snaps[3]), (unknown, snaps[4])):
                db.add(HostPackage(asset_id=aid, snapshot_id=snap.id, origin="os", type="deb",
                                   name="linux-image-5.15.0-60-generic", version="5.15.0-60.66"))
            db.add_all([
                _f(distro, "k1", loc),
                _f(distro, "k2", loc, status="fixed", rule="CVE-2099-9002"),
                _f(distro, "k3", "deb:linux", rule="CVE-2099-9003"),
                _f(distro, "k5", loc, status="not_affected", rule="CVE-2099-9004", status_by="Ubuntu"),
                # решение человека остается
                _f(distro, "k6", loc, status="accepted", rule="CVE-2099-9005"),
                _f(distro, "k7", loc, status="false_positive", rule="CVE-2099-9006"),
                _f(distro, "k8", loc, status="not_affected", rule="CVE-2099-9007", status_by="admin"),
                # своя сборка рядом с пакетным ядром - не из пакета
                _f(distro, "k9", own, rule="CVE-2099-9008", version="6.12.7-custom"),
                # свое ядро без пакета: сопоставление по файлу - единственное, что есть
                _f(custom, "k4", loc),
                # свое ядро работает, linux-image остался; нет данных о работающем ядре
                _f(left_pkg, "k10", own, version="6.12.7-custom"),
                _f(left_pkg, "k11", loc, rule="CVE-2099-9010"),
                _f(unknown, "k12", loc),
            ])
            await db.commit()
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()
    async with factory() as db:
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
        left = sorted((r.asset_id, r.fingerprint) for r in (await db.execute(
            select(Finding.asset_id, Finding.fingerprint).where(
                Finding.asset_id.in_([distro, custom, left_pkg, unknown])))).all())
    assert left == sorted([(distro, "k3"), (distro, "k6"), (distro, "k7"), (distro, "k8"), (distro, "k9"),
                           (custom, "k4"), (left_pkg, "k10"), (left_pkg, "k11"), (unknown, "k12")])


async def test_matcher_skips_binary_kernel_only_with_distro_kernel(app, admin, factory, monkeypatch):
    """Сквозь сопоставление: файл ядра от Grype отбрасывается только у сервера, где работает ядро из пакета;
    свое ядро рядом с оставшимся linux-image и сервер без данных о ядре - находка видна."""
    import gzip
    import json

    from app.match import engines, service
    from tests.test_collector import make_report

    assert int(service.RULES) >= 8

    def kernel_match(version):
        return Match(engine="grype", vuln_id="CVE-2099-9010", pkg_key=f"linux-kernel:linux-kernel@{version}",
                     name="linux-kernel", version=version, type="linux-kernel", fix="7.3.5",
                     fix_state="fixed", severity="high")

    async def fake_external(sbom, b2s):
        return {"grype": [kernel_match("5.15.0-60-generic"), kernel_match("6.12.7-custom")], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")

    def report(release, with_pkg=True):
        r = make_report()
        r["host"]["kernel"]["release"] = release
        if with_pkg:
            r["packages"].append({"name": "linux-image-5.15.0-60-generic", "version": "5.15.0-60.66",
                                  "arch": "amd64", "type": "deb", "source": "linux-signed",
                                  "source_version": "5.15.0-60.66"})
        return r

    hosts = {
        "packaged": report("5.15.0-60-generic"),
        "own-left": report("6.12.7-custom"),
        "no-uname": report(""),
        "own": report("6.12.7-custom", with_pkg=False),
    }
    ids = {}
    for i, (name, rep) in enumerate(hosts.items()):
        asset = await make_asset(admin, target=f"192.0.2.{97 + i}", name=f"{name}.example.invalid")
        ids[asset["id"]] = name
        r = await admin.post(f"/api/assets/{asset['id']}/report", content=gzip.compress(json.dumps(rep).encode()))
        assert r.status_code == 200, r.text
    assert await service.tick(factory) == len(hosts)
    rows = (await admin.get("/api/findings?source=pkg&status=all")).json()
    got = sorted((ids[f["asset_id"]], f["package_version"]) for f in rows
                 if f["asset_id"] in ids and f["location"].startswith("linux-kernel:"))
    assert got == sorted([
        # пакетное ядро работает: сборка из пакета отброшена, своя сборка рядом видна
        ("packaged", "6.12.7-custom"),
        ("own-left", "5.15.0-60-generic"), ("own-left", "6.12.7-custom"),
        ("no-uname", "5.15.0-60-generic"), ("no-uname", "6.12.7-custom"),
        ("own", "5.15.0-60-generic"), ("own", "6.12.7-custom"),
    ])
