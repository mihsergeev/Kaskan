from datetime import UTC, datetime, timedelta

from app.models import Vuln


async def test_published_order_with_ties_null_dates_and_pagination(admin, factory):
    published = datetime(2026, 1, 1, tzinfo=UTC)
    async with factory() as db:
        db.add_all([
            Vuln(id="CVE-2099-0001", published=published),
            Vuln(id="CVE-2099-0002", published=published),
            Vuln(id="CVE-2099-0003", published=published + timedelta(days=1), title="Example CVE",
                 description="Example description", exploits=[{"id": "1"}, {"id": "2"}]),
            Vuln(id="CVE-2099-0004"),
            Vuln(id="CVE-2099-0005"),
            Vuln(id="CVE-2099-0006", published=published + timedelta(days=2), state="REJECTED"),
        ])
        await db.commit()

    response = await admin.get("/api/vulns", params={"limit": 2})
    assert response.status_code == 200
    first_page = response.json()
    assert [row["id"] for row in first_page] == ["CVE-2099-0003", "CVE-2099-0002"]
    assert first_page[0]["title"] == "Example CVE"
    assert first_page[0]["description"] == "Example description"
    assert first_page[0]["exploit_count"] == 2

    response = await admin.get("/api/vulns", params={"sort": "published", "limit": 2, "offset": 2})
    assert response.status_code == 200
    second_page = response.json()
    assert [row["id"] for row in second_page] == ["CVE-2099-0001", "CVE-2099-0005"]
    assert second_page[1]["published"] is None

    response = await admin.get("/api/vulns", params={"limit": 2, "offset": 4})
    assert response.status_code == 200
    assert [row["id"] for row in response.json()] == ["CVE-2099-0004"]

    response = await admin.get("/api/vulns", params={"limit": 2, "offset": 5})
    assert response.status_code == 200
    assert response.json() == []
