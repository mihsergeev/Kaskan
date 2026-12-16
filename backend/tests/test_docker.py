"""Этап 6: Docker - проверки контейнеров и демона, SBOM образов, уязвимости образов.

Данные синтетические.
"""

import copy
import gzip
import json

from sqlalchemy import select

from app import guides
from app.collector import checks
from app.collector.report import ReportIn
from app.match import engines, service
from app.models import ImageSbom
from tests.conftest import make_asset
from tests.test_collector import make_report

IMAGE_SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "library", "name": "libssl3", "version": "3.0.2-0ubuntu1",
     "properties": [{"name": "syft:package:type", "value": "deb"}]}]}


def docker_report(*, ufw: str = "active") -> dict:
    rep = make_report()
    rep["firewall"] = {"active": ufw == "active", "backend": "nftables", "input_policy": "drop", "rules": 10,
                       "ufw": ufw}
    rep["docker"] = {
        "present": True, "version": "29.10.0",
        "daemon": {"storage_driver": "overlayfs", "tcp_hosts": ["tcp://0.0.0.0:2375"], "tls_verify": False,
                   "insecure_registries": ["registry.example.invalid:5000"], "iptables": True},
        "containers": [
            {"id": "aaaaaaaaaaaa", "name": "ops-agent", "image": "example.invalid/ops-agent:1.0",
             "image_id": "sha256:1",
             "state": "running", "privileged": True, "network_mode": "bridge",
             "mounts": [{"type": "bind", "source": "/var/run/docker.sock", "destination": "/var/run/docker.sock",
                         "rw": True},
                        {"type": "bind", "source": "/", "destination": "/host", "rw": False}],
             "ports": [{"host_ip": "0.0.0.0", "host_port": 18080, "container_port": 8080, "proto": "tcp"}]},  # noqa: S104
            {"id": "bbbbbbbbbbbb", "name": "vpn", "image": "vpn:local", "image_id": "sha256:2", "state": "running",
             "network_mode": "host", "cap_add": ["NET_ADMIN"],
             "ports": []},
            {"id": "cccccccccccc", "name": "web", "image": "nginx:1.18", "image_id": "sha256:3", "state": "running",
             "network_mode": "web_default", "cap_add": ["SYS_ADMIN"], "pid_mode": "host",
             "security_opt": ["seccomp=unconfined"],
             "ports": [{"host_ip": "127.0.0.1", "host_port": 8081, "container_port": 80, "proto": "tcp"}]},
        ],
        "images": [
            {"image_id": "sha256:3", "image": "nginx:1.18", "containers": ["web"],
             "stats": {"format": "CycloneDX", "components": 1}, "sbom": IMAGE_SBOM},
        ],
    }
    return rep


def gz(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode())


def _rules(rows, prefix="docker."):
    return {(f["rule_id"], f["location"]) for f in rows if f["rule_id"].startswith(prefix)}


async def test_docker_findings(app, admin, factory):
    a = await make_asset(admin)
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(docker_report()))
    assert r.status_code == 200, r.text
    rules = _rules((await admin.get("/api/findings?kind=findings&limit=500")).json())
    assert rules == {
        ("docker.tcp_api", "docker:daemon"), ("docker.insecure_registry", "docker:daemon"),
        ("docker.privileged", "container:ops-agent"), ("docker.socket_mount", "container:ops-agent"),
        ("docker.sensitive_mount", "container:ops-agent"),
        ("docker.port_bypass_firewall", "container:ops-agent"),  # опубликован на 0.0.0.0 при активном ufw
        ("docker.host_network", "container:vpn"), ("docker.net_caps", "container:vpn"),
        ("docker.dangerous_caps", "container:web"), ("docker.host_pid", "container:web"),
        ("docker.unconfined", "container:web"),
    }
    # порт web опубликован только на 127.0.0.1 - фаервол не обходит
    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert len(state["report"]["docker"]["containers"]) == 3
    assert "sbom" not in json.dumps(state["report"]["docker"]["images"])
    async with factory() as db:
        img = (await db.scalars(select(ImageSbom))).one()
        assert img.image == "nginx:1.18" and json.loads(gzip.decompress(img.sbom))["bomFormat"] == "CycloneDX"

    # ufw выключен: опубликованный порт - не обход, находка закрывается сама
    rep = docker_report(ufw="inactive")
    rep["firewall"]["input_policy"] = "accept"
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))
    rules = _rules((await admin.get("/api/findings?kind=findings&limit=500")).json())
    assert ("docker.port_bypass_firewall", "container:ops-agent") not in rules
    async with factory() as db:
        assert len((await db.scalars(select(ImageSbom))).all()) == 1  # только последнего снимка


GRYPE_IMG = {"matches": [
    {"vulnerability": {"id": "CVE-2099-7007", "severity": "Critical", "fix": {"versions": ["3.0.2-0ubuntu1.10"],
                                                                             "state": "fixed"}},
     "artifact": {"name": "libssl3", "version": "3.0.2-0ubuntu1", "type": "deb", "upstreams": [{"name": "openssl"}]}},
]}


async def test_image_vulnerabilities(app, admin, factory, monkeypatch):
    calls = []

    async def fake_external(sbom, binary_to_source):
        doc = json.loads(gzip.decompress(sbom))
        calls.append(doc.get("components", [{}])[0].get("name"))
        if doc is not None and doc["components"][0]["name"] == "libssl3":
            return {"grype": engines.parse_grype(GRYPE_IMG), "trivy": []}, {}
        return {"grype": [], "trivy": []}, {}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(docker_report()))
    assert await service.tick(factory) == 1
    rows = (await admin.get("/api/findings?source=image")).json()
    assert len(rows) == 1
    f = rows[0]
    assert f["location"] == "image:nginx:1.18|deb:openssl" and f["fix_version"] == "3.0.2-0ubuntu1.10"
    detail = (await admin.get(f"/api/findings/{f['id']}")).json()
    assert "nginx:1.18" in detail["remediation"] and "web" in detail["remediation"]
    # уязвимости образов считаются вместе с пакетами, а не в находках
    summ = (await admin.get("/api/findings/summary")).json()
    assert sum(summ["packages"].values()) >= 1
    assert all(x["source"] != "image" for x in (await admin.get("/api/findings?kind=findings&limit=500")).json())
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()
    img = next(i for i in up["items"] if i["type"] == "image")
    assert img["package"] == "nginx:1.18" and img["binaries"] == ["web"] and img["vulns"] == 1

    # ретро-сопоставление по OSV не перезапускает сканирование образов
    n = len(calls)
    async with factory() as db:
        from app.feeds import store

        await store.bump_generation(db, store.OSV_GENERATION)
        await db.commit()
    assert await service.tick(factory) == 1 and len(calls) == n
    assert len((await admin.get("/api/findings?source=image")).json()) == 1

    # образ обновили (уязвимости нет) - находка закрылась
    rep = docker_report()
    fixed_sbom = copy.deepcopy(IMAGE_SBOM)
    fixed_sbom["components"][0]["name"] = "libssl3-fixed"
    rep["docker"]["images"][0].update(image_id="sha256:4", sbom=fixed_sbom)
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))
    assert await service.tick(factory) == 1
    assert (await admin.get("/api/findings?source=image")).json() == []


def _grype_img(*vulns: tuple[str, str]) -> dict:
    return {"matches": [
        {"vulnerability": {"id": cve, "severity": sev, "fix": {"versions": ["3.0.2-0ubuntu1.10"], "state": "fixed"}},
         "artifact": {"name": "libssl3", "version": "3.0.2-0ubuntu1", "type": "deb",
                      "upstreams": [{"name": "openssl"}]}}
        for cve, sev in vulns]}


async def test_image_findings_over_limit_are_kept_and_gone_ones_close(app, admin, factory, monkeypatch):
    """Регрессия 11.12 (рабочая панель, 100 образов k0s): находок образов больше предела - отброшенные (самые
    несрочные) не закрываются, а исчезнувшие закрываются. Раньше предел выключал закрытие целиком: ни одна
    находка образов сервера не закрывалась, даже образов, которых в кластере уже нет. Предел образов свой."""
    vulns = [("CVE-2099-7007", "Critical"), ("CVE-2099-7008", "Low"), ("CVE-2099-7009", "Medium")]

    async def fake_external(sbom, binary_to_source):
        doc = json.loads(gzip.decompress(sbom))
        if doc["components"][0]["name"] == "libssl3":
            return {"grype": engines.parse_grype(_grype_img(*vulns)), "trivy": []}, {}
        return {"grype": [], "trivy": []}, {}

    async def state() -> dict[str, str]:
        rows = (await admin.get("/api/findings?source=image&status=all")).json()
        return {f["rule_id"]: f["status"] for f in rows}

    monkeypatch.setattr(service, "_run_external", fake_external)
    monkeypatch.setattr(service, "_images_external", service.images_one_by_one)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v1")
    a = await make_asset(admin)
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(docker_report()))
    assert await service.tick(factory) == 1
    assert await state() == {"CVE-2099-7007": "open", "CVE-2099-7008": "open", "CVE-2099-7009": "open"}

    # CVE-2099-7009 исправили в образе, а предел образов - одна находка: low отброшена, но не «исправлена»
    vulns.pop()
    monkeypatch.setattr(service, "MAX_IMAGE_FINDINGS", 1)
    monkeypatch.setattr(engines, "db_version", lambda engine: "v2")  # перезапуск движков
    await admin.post(f"/api/assets/{a['id']}/report", content=gz(docker_report()))
    assert await service.tick(factory) == 1
    assert await state() == {"CVE-2099-7007": "open", "CVE-2099-7008": "open", "CVE-2099-7009": "fixed"}
    up = (await admin.get(f"/api/assets/{a['id']}/updates")).json()["match"]
    assert (up["image_dropped"], up["image_limit"], up["dropped"]) == (1, 1, 0)


# --- прокси сокета Docker (socket-proxy): важность docker.socket_mount по фильтру прокси

SOCK = [{"type": "bind", "source": "/var/run/docker.sock", "destination": "/var/run/docker.sock", "rw": False}]
WOLLO_ARGS = ["listenip=0.0.0.0", "allowfrom=caddy", "allowHEAD=/_ping",
              r"allowGET=/(v[0-9]+\.[0-9]+/)?(_ping|version|info|events|containers/json)"]


LIFECYCLE = r"allowPOST=^/(v[0-9.]+/)?containers/[a-zA-Z0-9_.-]+/(restart|stop|start)$"


def proxy(name: str, image: str, **over) -> dict:
    """Контейнер прокси как в compose владельца: read_only, cap_drop ALL, внутренняя сеть."""
    c = {"id": "dddddddddddd", "name": name, "image": image, "image_id": "sha256:9", "state": "running",
         "user": "65534:988", "readonly_rootfs": True, "cap_drop": ["ALL"],
         "security_opt": ["no-new-privileges:true"], "network_mode": "docker-api", "mounts": SOCK, "ports": [],
         "networks": [{"name": "docker-api", "internal": True}],
         "socket_proxy": {"kind": "wollomatic", "args": WOLLO_ARGS, "env": []}}
    c.update(over)
    return c


def socket_findings(*containers) -> dict[str, dict]:
    rep = make_report()
    rep["docker"] = {"present": True, "containers": list(containers)}
    out = checks.docker_findings(ReportIn.model_validate(rep))
    return {f["location"].removeprefix("container:"): f for f in out if f["rule_id"] == "docker.socket_mount"}


def test_socket_proxy_severity():
    tec = "tecnativa/docker-socket-proxy:0.3.0@sha256:" + "0" * 64
    got = socket_findings(
        # 1. обычное приложение с сокетом - как раньше
        {"name": "app", "image": "example.invalid/app:1", "state": "running", "mounts": SOCK},
        # 2. прокси только на чтение, без портов, cap_drop ALL - рекомендуемая защита
        proxy("ro", "wollomatic/socket-proxy:1.13.1"),
        proxy("tec-ro", tec, cap_drop=[],
              ports=[{"host_ip": "127.0.0.1", "host_port": 2375, "container_port": 2375, "proto": "tcp"}],
              socket_proxy={"kind": "tecnativa", "args": [], "env": ["CONTAINERS=1", "POST=0", "EXEC=0"]}),
        # 3. прокси разрешает запись или опубликован наружу
        proxy("post", "ghcr.io/wollomatic/socket-proxy:1",
              socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, "allowPOST=/containers/create"], "env": []}),
        proxy("tec-exec", tec, socket_proxy={"kind": "tecnativa", "args": [], "env": ["CONTAINERS=1", "EXEC=1"]}),
        proxy("env-delete", "wollomatic/socket-proxy:1.13.1",
              socket_proxy={"kind": "wollomatic", "args": [], "env": ["SP_ALLOW_DELETE=/containers/.*"]}),
        proxy("exposed", "wollomatic/socket-proxy:1.13.1",
              ports=[{"host_ip": "0.0.0.0", "host_port": 2375, "container_port": 2375, "proto": "tcp"}]),  # noqa: S104
        proxy("caps", "lscr.io/linuxserver/socket-proxy:latest", cap_drop=[], cap_add=["SYS_ADMIN"],
              socket_proxy={"kind": "linuxserver", "args": [], "env": ["CONTAINERS=1"]}),
        # 4. запись только start/stop/restart существующих контейнеров - не root, но отказ в обслуживании
        proxy("restart", "wollomatic/socket-proxy:1.13.2",
              socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, LIFECYCLE], "env": []}),
        proxy("tec-restart", tec, socket_proxy={"kind": "tecnativa", "args": [],
                                                "env": ["CONTAINERS=1", "ALLOW_RESTARTS=1", "ALLOW_STOP=1"]}),
        proxy("restart-exposed", "wollomatic/socket-proxy:1.13.2",
              ports=[{"host_ip": "0.0.0.0", "host_port": 2375, "container_port": 2375, "proto": "tcp"}],  # noqa: S104
              socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, LIFECYCLE], "env": []}),
        proxy("wide-start", "wollomatic/socket-proxy:1.13.2",
              socket_proxy={"kind": "wollomatic", "args": [*WOLLO_ARGS, "allowPOST=^/containers/.*/start$"],
                            "env": []}),
        # 5. образ прокси, а фильтра нет: старый агент без новых полей
        {"name": "old-agent", "image": "wollomatic/socket-proxy:1.13.1", "state": "running", "mounts": SOCK},
        # чужая копия с тем же именем в другом реестре - не известный прокси
        proxy("foreign", "example.invalid/wollomatic/socket-proxy:1.13.1"),
    )
    sev = {k: f["severity"] for k, f in got.items()}
    assert sev == {"app": "critical", "ro": "low", "tec-ro": "low", "post": "high", "tec-exec": "high",
                   "env-delete": "high", "exposed": "high", "caps": "high", "old-agent": "medium",
                   "foreign": "critical", "restart": "medium", "tec-restart": "medium",
                   "restart-exposed": "high", "wide-start": "high"}
    assert got["restart"]["title"] == checks.PROXY_LIFECYCLE_TITLE == got["tec-restart"]["title"]
    assert "can start/stop existing containers, allows POST ^/(v[0-9.]+/)?containers" in got["restart"]["evidence"]
    assert "ALLOW_STOP=1, ALLOW_RESTARTS=1" in got["tec-restart"]["evidence"]
    assert got["restart-exposed"]["title"] == checks.PROXY_RW_TITLE
    assert got["app"]["title"] == checks.SOCKET_TITLE == got["foreign"]["title"]
    ro = got["ro"]
    assert ro["title"] == checks.PROXY_RO_TITLE
    assert ro["evidence"] == (
        "ro (wollomatic/socket-proxy:1.13.1): /var/run/docker.sock; socket-proxy wollomatic, read-only: "
        r"listenip=0.0.0.0, allowfrom=caddy, HEAD /_ping, GET /(v[0-9]+\.[0-9]+/)?(_ping|version|info|events|"
        "containers/json); no published ports; networks: docker-api (internal); cap_drop ALL")
    assert "CONTAINERS=1" in got["tec-ro"]["evidence"] and "default capabilities" in got["tec-ro"]["evidence"]
    assert got["post"]["title"] == checks.PROXY_RW_TITLE
    assert "allows POST /containers/create" in got["post"]["evidence"]
    assert "allows EXEC=1" in got["tec-exec"]["evidence"]
    assert "allows DELETE /containers/.*" in got["env-delete"]["evidence"]
    assert "published on 0.0.0.0:2375/tcp" in got["exposed"]["evidence"]
    assert "cap_add SYS_ADMIN" in got["caps"]["evidence"]
    assert got["old-agent"]["title"] == checks.PROXY_UNKNOWN_TITLE
    assert "did not report its filter" in got["old-agent"]["evidence"]
    # у каждого варианта - свои тексты в отчете и задачах, у обычной находки - прежние
    for title in (checks.PROXY_RO_TITLE, checks.PROXY_RW_TITLE, checks.PROXY_UNKNOWN_TITLE):
        variant = guides.VARIANTS[("docker.socket_mount", title)]
        assert guides.text("docker.socket_mount", "ru", title) == (variant[0][0], variant[1][0])
        assert guides.why("docker.socket_mount", "en", title) == variant[2][1]
    assert guides.text("docker.socket_mount", "ru", checks.SOCKET_TITLE)[0] == "В контейнер смонтирован сокет Docker"


async def test_socket_proxy_same_finding(app, admin):
    """Та же находка (идентификатор, место) меняет важность при следующем снимке, без дубля."""
    a = await make_asset(admin)

    async def post(container) -> list[dict]:
        rep = make_report()
        rep["docker"] = {"present": True, "containers": [container]}
        r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(rep))
        assert r.status_code == 200, r.text
        rows = (await admin.get("/api/findings?kind=findings&limit=500")).json()
        return [f for f in rows if f["rule_id"] == "docker.socket_mount"]

    # прежняя панель считала любой сокет критичным
    old = await post({"name": "docker-api", "image": "example.invalid/api:1", "state": "running", "mounts": SOCK})
    assert [f["severity"] for f in old] == ["critical"]
    # старый агент с образом прокси: фильтр не виден
    mid = await post({"name": "docker-api", "image": "wollomatic/socket-proxy:1.13.1", "state": "running",
                      "mounts": SOCK})
    assert [(f["id"], f["severity"]) for f in mid] == [(old[0]["id"], "medium")]
    # новый агент прислал фильтр только на чтение
    low = await post(proxy("docker-api", "wollomatic/socket-proxy:1.13.1"))
    assert [(f["id"], f["severity"], f["status"]) for f in low] == [(old[0]["id"], "low", "open")]
    detail = (await admin.get(f"/api/findings/{old[0]['id']}")).json()
    assert detail["title"] == checks.PROXY_RO_TITLE and "allowfrom=caddy" in detail["evidence"]
