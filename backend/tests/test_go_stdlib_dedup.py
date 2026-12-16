"""Go stdlib: одна находка на CVE, хотя движки пишут версию тулчейна по-разному (go1.23.1, 1.23.1, v1.23.1)."""

import asyncio
import datetime as dt
import hashlib

import pytest
from sqlalchemy import select, text

from app.match import merge, names
from app.match.osv_engine import Match
from app.models import Finding, FindingEvent
from app.sessions import utcnow
from tests.conftest import make_asset


@pytest.mark.parametrize(("key", "want"), [
    ("go-module:stdlib@1.23.1", "go-module:stdlib@go1.23.1"),
    ("go-module:stdlib@v1.23.1", "go-module:stdlib@go1.23.1"),
    ("go-module:stdlib@go1.23.1", "go-module:stdlib@go1.23.1"),
    ("image:app:1|go-module:stdlib@v1.27.3", "image:app:1|go-module:stdlib@go1.27.3"),
    # не версия тулчейна и не stdlib - как есть
    ("go-module:stdlib@devel", "go-module:stdlib@devel"),
    ("go-module:golang.org/x/net@v0.23.0", "go-module:golang.org/x/net@v0.23.0"),
    ("deb:openssl", "deb:openssl"),
])
def test_canonical_pkg_key(key, want):
    assert names.canonical_pkg_key(key) == want


def test_engines_merge_into_one_stdlib_finding():
    def m(engine, ver, vid="CVE-2099-7001"):
        return Match(engine=engine, vuln_id=vid, pkg_key=f"go-module:stdlib@{ver}", name="stdlib", version=ver,
                     type="go-module", fix="1.23.5", fix_state="fixed")
    net = Match(engine="grype", vuln_id="CVE-2099-7002", pkg_key="go-module:golang.org/x/net@v0.23.0",
                name="golang.org/x/net", version="v0.23.0", type="go-module", fix="0.33.0")
    out = merge.merge({"osv": [m("osv", "go1.23.1")], "grype": [m("grype", "1.23.1"), net],
                       "trivy": [m("trivy", "v1.23.1")]}, {"osv", "grype", "trivy"})
    std = [x for x in out if x.vuln_id == "CVE-2099-7001"]
    assert len(std) == 1, std
    assert std[0].pkg_key == "go-module:stdlib@go1.23.1" and std[0].engines == ["osv", "grype", "trivy"]
    assert not std[0].needs_review
    assert [x.pkg_key for x in out if x.vuln_id == "CVE-2099-7002"] == ["go-module:golang.org/x/net@v0.23.0"]


def _f(aid, loc, status="open", source="pkg", rule="CVE-2099-7001", **kw):
    fp = hashlib.sha256(f"{source}|{rule}|{loc}".encode()).hexdigest()
    return Finding(asset_id=aid, fingerprint=fp, source=source, rule_id=rule, title="t", severity="high",
                   priority="P2", status=status, location=loc, package="stdlib", package_version="1",
                   fix_version="1.23.5", **kw)


async def test_migration_merges_existing_duplicates(app, admin, factory):
    """0057: дубли сливаются в одну находку на месте как в SBOM, с решением человека, самой ранней датой
    обнаружения и общей историей; не «исправлены», а удалены. Другие находки не трогаются."""
    from tests.test_retention import _alembic, _head

    aid = (await make_asset(admin, target="192.0.2.90", name="go-2.example.invalid"))["id"]
    now = utcnow()
    early, until = now - dt.timedelta(days=5), now + dt.timedelta(days=30)
    await asyncio.to_thread(_alembic, "downgrade", "0056")
    try:
        async with factory() as db:
            keep = _f(aid, "go-module:stdlib@go1.23.1", first_seen_at=now - dt.timedelta(days=1))
            acc = _f(aid, "go-module:stdlib@1.23.1", status="accepted", status_by="admin", status_note="lab only",
                     accepted_until=until)
            old = _f(aid, "go-module:stdlib@v1.23.1", first_seen_at=early)
            # без находки на нужном месте: открытая и исправленная копии становятся одной открытой
            b1 = _f(aid, "go-module:stdlib@1.22.2", status="fixed", rule="CVE-2099-7003", fixed_at=now)
            b2 = _f(aid, "go-module:stdlib@v1.22.2", rule="CVE-2099-7003")
            img = _f(aid, "image:app:1|go-module:stdlib@v1.27.3", source="image", rule="CVE-2099-7004")
            net = _f(aid, "go-module:golang.org/x/net@v0.23.0", rule="CVE-2099-7005")
            db.add_all([keep, acc, old, b1, b2, img, net])
            await db.flush()
            db.add_all([FindingEvent(finding_id=acc.id, kind="status", username="admin", note="accepted"),
                        FindingEvent(finding_id=old.id, kind="opened")])
            await db.commit()
            keep_id, net_id = keep.id, net.id
    finally:
        await asyncio.to_thread(_alembic, "upgrade", "head")
        await factory.kw["bind"].dispose()
    async with factory() as db:
        assert await db.scalar(text("SELECT version_num FROM alembic_version")) == _head()
        rows = {(f.rule_id, f.location): f for f in (await db.scalars(
            select(Finding).where(Finding.asset_id == aid))).all()}
        events = (await db.scalars(select(FindingEvent.finding_id).where(
            FindingEvent.finding_id.in_([f.id for f in rows.values()])))).all()
    assert sorted(rows) == [
        ("CVE-2099-7001", "go-module:stdlib@go1.23.1"),
        ("CVE-2099-7003", "go-module:stdlib@go1.22.2"),
        ("CVE-2099-7004", "image:app:1|go-module:stdlib@go1.27.3"),
        ("CVE-2099-7005", "go-module:golang.org/x/net@v0.23.0"),
    ]
    a = rows[("CVE-2099-7001", "go-module:stdlib@go1.23.1")]
    assert a.id == keep_id and (a.status, a.status_by, a.status_note) == ("accepted", "admin", "lab only")
    assert a.accepted_until == until and a.first_seen_at == early
    assert sorted(events) == [keep_id, keep_id]
    b = rows[("CVE-2099-7003", "go-module:stdlib@go1.22.2")]
    assert b.status == "open" and b.fixed_at is None
    assert b.fingerprint == hashlib.sha256(b"pkg|CVE-2099-7003|go-module:stdlib@go1.22.2").hexdigest()
    img2 = rows[("CVE-2099-7004", "image:app:1|go-module:stdlib@go1.27.3")]
    want = hashlib.sha256(b"image|CVE-2099-7004|image:app:1|go-module:stdlib@go1.27.3").hexdigest()
    assert img2.fingerprint == want
    assert rows[("CVE-2099-7005", "go-module:golang.org/x/net@v0.23.0")].id == net_id
