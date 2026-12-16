"""«Срочно» везде одно и то же: герой и плитка обзора (первая страница отчета) и сумма плиток
«Срочно» карточек объектов, в находках и в задачах.

Срочно - открытые видимые находки: критичные находки сканов и уязвимости пакетов P1, без скрытого
порогом показа или паузой, принятых рисков и ложных; P4 без исправления (nofix) - нет, P1 без
исправления «ограничьте доступ» (mitigate) - да. Задачи - задачи к исправлению уровня 0 из тех же находок
(app/fix_tasks.py): ядро P1 и пакеты ОС P1 - одна задача «Обновить пакеты ОС», хотя групп две.

Данные синтетические: адреса 192.0.2.0/24, CVE-2099-*.
"""

import datetime as dt

from app.models import Finding
from app.sessions import utcnow
from tests.conftest import make_asset


def _pkg(asset_id: int, n: int, package: str, priority: str, *, fix: str = "", state: str = "",
         status: str = "open", exposed: bool = False) -> Finding:
    rule = f"CVE-2099-{7000 + n}"
    return Finding(asset_id=asset_id, fingerprint=f"urg-{asset_id}-{n}", source="pkg", rule_id=rule,
                   title=f"{rule} in {package}", severity="high", priority=priority, status=status,
                   location=f"deb:{package}", package=package, package_version="1.0-1", fix_version=fix,
                   fix_state=state, exposed=exposed, cves=[rule],
                   due_at=utcnow() + dt.timedelta(days=2) if fix or priority in ("P1", "P2") else None)


async def _cards(admin, ids: list[int]) -> tuple[int, int, int]:
    """Сумма плиток «Срочно» карточек, число срочных задач к исправлению на их вкладках «Задачи» и групп
    уровня 0 (раньше «задач» в герое считались по группам)."""
    urgent = tasks = groups = 0
    for i in ids:
        r = await admin.get(f"/api/assets/{i}/tasks")
        assert r.status_code == 200, r.text
        body = r.json()
        urgent += body["stats"]["urgent"]
        tasks += sum(1 for t in body["fix_tasks"] if t["counted"] and t["level"] == 0)
        groups += sum(1 for t in body["tasks"] if t["level"] == 0)
    return urgent, tasks, groups


async def test_overview_urgent_matches_asset_cards(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.61", "srv-61")
    b = await make_asset(admin, "host", "192.0.2.62", "srv-62")  # на паузе: его P1 скрыта
    c = await make_asset(admin, "host", "192.0.2.63", "srv-63")  # срочного нет
    async with factory() as db:
        db.add_all([
            # P1 с исправлением: срочно, задача «обновить пакеты ОС»
            _pkg(a["id"], 1, "openssl", "P1", fix="1.0-2"),
            _pkg(a["id"], 2, "openssl", "P2", fix="1.0-2"),
            # ядро P1: своя группа «Обновить ядро», но та же задача «Обновить пакеты ОС и перезагрузить»
            _pkg(a["id"], 9, "linux-image-6.8.0-31-generic", "P1", fix="1.0-2"),
            # P1 без исправления, KEV или эксплойт при открытой службе: задача «ограничьте доступ», срочно
            _pkg(a["id"], 3, "redis-server", "P1", state="affected", exposed=True),
            # без исправления и не опасно сейчас: P4, «Ждем исправления», не срочно
            _pkg(a["id"], 4, "busybox", "P4", state="affected"),
            # принятый риск и ложное: не срочно
            _pkg(a["id"], 5, "curl", "P1", fix="1.0-3", status="accepted"),
            _pkg(a["id"], 6, "wget", "P1", fix="1.0-3", status="false_positive"),
            # критичная находка скана: срочно (в старой плитке «P1 срочно» ее не было)
            Finding(asset_id=a["id"], fingerprint="urg-scan-1", source="service", rule_id="service.redis_noauth",
                    title="Redis without a password", severity="critical", location="192.0.2.61:6379/tcp"),
            Finding(asset_id=a["id"], fingerprint="urg-scan-2", source="tls", rule_id="tls.weak",
                    title="Weak TLS", severity="high", location="192.0.2.61:443/tcp"),
            # P1 на объекте на паузе: скрыта
            _pkg(b["id"], 7, "openssl", "P1", fix="1.0-2"),
            _pkg(c["id"], 8, "zlib1g", "P3", fix="1.0-2"),
        ])
        await db.commit()
    r = await admin.put(f"/api/assets/{b['id']}/show", json={"level": "pause", "reason": "synthetic maintenance"})
    assert r.status_code == 200, r.text

    ids = [a["id"], b["id"], c["id"]]
    card_urgent, card_tasks, card_groups = await _cards(admin, ids)
    # P1 openssl и ядра с исправлением, P1 «ограничьте доступ» и критичная находка скана
    assert card_urgent == 4
    # «обновить пакеты ОС» (с ядром), «ограничьте доступ к redis-server», «Redis без пароля»; групп на одну больше
    assert card_tasks == 3 and card_groups == 4

    p = (await admin.get("/api/reports/preview?scope=all")).json()
    assert p["urgent"] == card_urgent and p["urgent_tasks"] == card_tasks
    by_asset = {r["id"]: r["urgent"] for r in p["risk"]}
    assert by_asset == {a["id"]: 4}

    # ряд плитки «Срочно» по дням - то же определение: сегодня появились все четыре срочные находки
    # видимые сейчас (скрытая паузой P1 не считается, как и в плитке)
    t = (await admin.get("/api/overview/trends?days=7")).json()
    assert t["new_urgent"][-1] == 4

    # в сводке находок P1 пакетов меньше: критичная находка скана - не пакет (старая плитка «P1 срочно»)
    s = (await admin.get("/api/findings/summary")).json()
    assert s["packages"]["P1"] == 3 and s["open"]["critical"] == 1
    assert s["packages"]["P1"] + s["open"]["critical"] == p["urgent"]

    # снятие паузы: скрытая P1 появляется везде одинаково
    r = await admin.put(f"/api/assets/{b['id']}/show", json={"level": "all"})
    assert r.status_code == 200, r.text
    card_urgent, card_tasks, _ = await _cards(admin, ids)
    p = (await admin.get("/api/reports/preview?scope=all")).json()
    assert card_urgent == p["urgent"] == 5 and card_tasks == p["urgent_tasks"] == 4
