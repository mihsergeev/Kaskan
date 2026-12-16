from datetime import timedelta

from app.api import vulns
from app.models import Finding, Vuln
from app.sessions import utcnow
from tests.conftest import make_asset


async def test_vuln_stats_counts_published_and_distinct_referenced_cves(admin, factory, monkeypatch):
    now = utcnow()
    monkeypatch.setattr(vulns, "utcnow", lambda: now)
    cutoff = now - timedelta(days=1)
    asset = await make_asset(admin)
    async with factory() as db:
        db.add_all([
            Vuln(id="CVE-2099-0001", published=now, severity="critical", kev=True, exploits=[{"id": "demo"}]),
            Vuln(id="CVE-2099-0002", published=cutoff, severity="high"),
            Vuln(id="CVE-2099-0003", published=cutoff - timedelta(microseconds=1), severity="critical"),
            Vuln(id="CVE-2099-0004"),
            Vuln(id="CVE-2099-0005", state="REJECTED", published=now, severity="critical", kev=True,
                 exploits=[{"id": "demo"}]),
        ])
        db.add_all([
            Finding(asset_id=asset["id"], fingerprint=f"test-{status}", source="pkg", rule_id="test", title="Test",
                    severity="high", status=status, cves=cves)
            for status, cves in (
                ("open", ["CVE-2099-0001", "CVE-2099-0001", "CVE-2099-0005", "CVE-2099-9999"]),
                ("accepted", ["CVE-2099-0001", "CVE-2099-0002"]),
                ("fixed", ["CVE-2099-0003"]),
                ("false_positive", ["CVE-2099-0004"]),
            )
        ])
        await db.commit()

    response = await admin.get("/api/vulns/stats")
    assert response.status_code == 200, response.text
    assert response.json() == {"total": 4, "kev": 1, "with_exploits": 1, "critical": 2, "new_24h": 2, "in_use": 4}
