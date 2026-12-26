"""Коллектор: подпись сборок, установка, токены, прием отчетов, сбор по SSH.

Все данные синтетические, адреса документационные (192.0.2.0/24).
"""

import base64
import gzip
import json
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, update

from app.collector import dist as dist_mod
from app.collector import report as report_mod
from app.collector import service
from app.config import get_settings
from app.models import HostConnection, Job
from app.sessions import utcnow
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client, scanner_client

PANEL = "https://kaskan.example.invalid"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx"
AUDIT_RULE = "kaskan-audit ALL=(root) NOPASSWD: /usr/local/libexec/kaskan/kaskan-agent collect --stdout --mode ssh"


# ---------------------------------------------------------------- сборки
def _raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@pytest.fixture
def signed_dist(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    binary = b"\x7fELF synthetic kaskan-agent"
    import hashlib

    sha = hashlib.sha256(binary).hexdigest()
    manifest = (f"kaskan-agent-manifest 1\nversion 0.5.0\nreleased 2026-11-23T10:00:00Z\n"
                f"linux-amd64 {sha} {len(binary)}\n").encode()
    (tmp_path / "manifest.txt").write_bytes(manifest)
    (tmp_path / "manifest.sig").write_text(base64.b64encode(key.sign(manifest)).decode() + "\n")
    (tmp_path / "kaskan-agent-linux-amd64.gz").write_bytes(gzip.compress(binary))
    settings = get_settings()
    monkeypatch.setattr(settings, "collector_dist", str(tmp_path))
    monkeypatch.setattr(settings, "collector_pubkey", base64.b64encode(_raw(key.public_key())).decode())
    return tmp_path, key


def test_manifest_signature(signed_dist):
    path, key = signed_dist
    d = dist_mod.load(str(path), get_settings().collector_pubkey)
    assert d.ok and d.version == "0.5.0" and set(d.artifacts) == {"amd64"}
    assert d.fingerprint.startswith("SHA256:")
    # чужой ключ
    other = base64.b64encode(_raw(Ed25519PrivateKey.generate().public_key())).decode()
    assert dist_mod.load(str(path), other).error == "bad_signature"
    # подмененный манифест
    text = (path / "manifest.txt").read_text().replace("0.5.0", "0.5.1")
    (path / "manifest.txt").write_text(text)
    assert dist_mod.load(str(path), get_settings().collector_pubkey).error == "bad_signature"
    assert dist_mod.load(str(path), "").error in ("no_pubkey", "bad_signature")
    with pytest.raises(dist_mod.DistError):
        dist_mod.parse_manifest("kaskan-agent-manifest 1\nversion 1\nlinux-amd64 xyz 1\n")


async def test_public_distribution(app, client, signed_dist):
    r = await client.get("/api/collector/install.sh")
    assert r.status_code == 200
    # ключ панели вшит в установщик (быстрый способ), плейсхолдеров не осталось
    assert f"PANEL_KEYS='{get_settings().collector_pubkey}'" in r.text
    assert not any(p in r.text for p in ("@@TRUSTED_KEYS@@", "@@PANEL_KEYS@@", "@@MIN_VERSION@@", "@@BUILD@@"))
    assert "openssl pkeyutl -verify" in r.text
    assert (await client.get("/api/collector/manifest.txt")).text.startswith("kaskan-agent-manifest 1")
    assert len(base64.b64decode((await client.get("/api/collector/manifest.sig")).text)) == 64
    r = await client.get("/api/collector/download/amd64")
    assert r.status_code == 200 and gzip.decompress(r.content).startswith(b"\x7fELF")
    assert (await client.get("/api/collector/download/arm64")).status_code == 404
    assert (await client.get("/api/collector/download/..%2f..%2fetc")).status_code == 404


async def test_no_distribution_without_key(app, client, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "collector_dist", str(tmp_path))
    r = await client.get("/api/collector/install.sh")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "collector_unavailable"


# ---------------------------------------------------------------- отчет
def make_report(**over) -> dict:
    rep = {
        "schema": 1,
        "agent": {"version": "0.5.0", "mode": "agent", "euid": 0},
        "collected_at": utcnow().isoformat(),
        "duration_ms": 1234,
        "host": {
            "hostname": "web-1", "machine_id": "ab" * 16,
            "os": {"id": "debian", "version_id": "11", "pretty_name": "Debian GNU/Linux 11 (bullseye)"},
            "kernel": {"release": "5.10.0-28-amd64", "installed": ["5.10.0-28-amd64", "5.10.0-30-amd64"]},
            "arch": "amd64", "cpu_vulnerabilities": {"meltdown": "Not affected",
                                                     "spec_rstack_overflow": "Vulnerable: Safe RET, no microcode"},
            "reboot_required": False, "sysctl": {"kernel.randomize_va_space": "2"}, "auto_updates": "off",
        },
        "packages": [
            {"name": "openssh-server", "version": "1:8.4p1-5+deb11u1", "arch": "amd64", "type": "deb",
             "source": "openssh", "source_version": "1:8.4p1-5+deb11u1"},
            {"name": "libc6", "version": "2.31-13+deb11u5", "arch": "amd64", "type": "deb", "source": "glibc"},
        ],
        "listening": [{"proto": "tcp", "address": "0.0.0.0", "port": 22, "pid": 1, "process": "sshd"},  # noqa: S104
                      {"proto": "tcp", "address": "127.0.0.1", "port": 5432, "process": "postgres"}],
        "services": ["ssh.service"],
        "ssh": {"present": True, "version": "OpenSSH_8.4p1",
                "config": {"permitrootlogin": "yes", "passwordauthentication": "yes", "port": "22"}},
        "users": {
            "accounts": [{"name": "root", "uid": 0, "shell": "/bin/bash", "login": True, "password": "set"},
                         {"name": "toor", "uid": 0, "shell": "/bin/sh", "login": True, "password": "empty"}],
            "uid0": ["root", "toor"], "empty_password": ["toor"],
            "sudo_nopasswd": [{"file": "/etc/sudoers.d/root", "rule": "root ALL=(ALL) NOPASSWD:ALL"},
                              {"file": "/etc/sudoers.d/kaskan-audit", "rule": AUDIT_RULE},
                              {"file": "/etc/sudoers.d/deploy", "rule": "deploy ALL=(ALL) NOPASSWD: ALL"}],
            "privileged_groups": {"docker": ["deploy"]},
            "authorized_keys": [{"user": "root", "file": "/root/.ssh/authorized_keys", "type": "ssh-ed25519",
                                 "fingerprint": "SHA256:synthetic", "comment": "ops@example.invalid",
                                 "options": []}],
        },
        "firewall": {"active": False, "backend": "nftables", "input_policy": "accept", "rules": 3},
        "docker": {"present": False},
        "sbom_stats": {"format": "CycloneDX", "components": 2, "by_type": {"python": 1, "deb": 1}},
        "errors": [],
        "sbom": {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [
                {"type": "library", "name": "requests", "version": "2.25.1", "purl": "pkg:pypi/requests@2.25.1",
                 "properties": [{"name": "syft:package:type", "value": "python"},
                                {"name": "syft:location:0:path", "value": "/usr/lib/python3/dist-packages/x"}]},
                {"type": "library", "name": "libc6", "version": "2.31",
                 "properties": [{"name": "syft:package:type", "value": "deb"}]},
            ],
        },
    }
    for k, v in over.items():
        rep[k] = v
    return rep


def gz(doc) -> bytes:
    return gzip.compress(json.dumps(doc).encode())


async def _connection(admin, asset_id, mode, **extra):
    await elevate(admin)
    r = await admin.post(f"/api/assets/{asset_id}/connections", json={"mode": mode, "panel_url": PANEL, **extra})
    assert r.status_code == 201, r.text
    return r.json()


async def _enroll(app, token, mode, host_keys=(HOST_KEY,)):
    async with make_client(app) as c:
        return await c.post("/api/collector/enroll", headers={"authorization": f"Bearer {token}"},
                            json={"mode": mode, "hostname": "web-1", "host_keys": list(host_keys)})


def _kv(text: str) -> dict:
    return dict(line.split("=", 1) for line in text.strip().splitlines())


async def test_connection_permissions(app, admin):
    a = await make_asset(admin)
    site = await make_asset(admin, kind="site", target="https://example.invalid")
    body = {"mode": "ssh", "panel_url": PANEL}
    # подключение - рабочая операция админа, пароль повторно не спрашивается
    assert (await admin.post(f"/api/assets/{site['id']}/connections", json=body)).json()["detail"] == "not_a_host"
    r = await admin.post(f"/api/assets/{a['id']}/connections", json={**body, "panel_url": "http://192.0.2.1"})
    assert r.json()["detail"] == "bad_panel_url"
    r = await admin.post(f"/api/assets/{a['id']}/connections", json={**body, "ssh_from": "not-an-ip"})
    assert r.json()["detail"] == "bad_from"
    r = await admin.post(f"/api/assets/{a['id']}/connections", json={**body, "ttl_minutes": 1})
    assert r.status_code == 422
    created = (await admin.post(f"/api/assets/{a['id']}/connections", json=body)).json()
    assert created["token"].startswith("kse_")
    # пробел в начале: bash с HISTCONTROL=ignorespace не пишет команду с токеном в историю
    # адрес панели - в одинарных кавычках: в нем бывают [ ] (IPv6), а без кавычек shell раскрыл бы их как маску
    assert created["command"] == (f" d=$(mktemp -d) && curl -fsSL --proto =https '{PANEL}/api/collector/install.sh' "
                                  '-o "$d/kaskan-install.sh" && { head -c2 "$d/kaskan-install.sh" | grep -q \'^#!\' || '
                                  f'{{ echo {service._sq(service._NOT_SCRIPT)} >&2; false; }}; }} && '
                                  f'printf \'%s\\n\' {created["token"]} | '
                                  f'sudo sh "$d/kaskan-install.sh" ssh --panel \'{PANEL}\'; '
                                  'rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')
    await elevate(admin)  # управление пользователями по-прежнему с подтверждением пароля
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.get(f"/api/assets/{a['id']}/connections")).status_code == 200
        assert (await v.post(f"/api/assets/{a['id']}/connections", json=body)).status_code == 403
        assert (await v.post(f"/api/connections/{created['connection']['id']}/collect")).status_code == 403
    audit = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "connection_create" for e in audit)


async def test_ssh_enroll_single_use(app, admin, factory):
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "ssh", ssh_from="192.0.2.5, 198.51.100.0/24", ttl_minutes=60)
    token = created["token"]
    assert (await _enroll(app, "kse_wrong", "ssh")).status_code == 401
    assert (await _enroll(app, token, "agent")).json()["detail"] == "wrong_mode"
    assert (await _enroll(app, token, "ssh", host_keys=["garbage"])).json()["detail"] == "no_host_keys"
    r = await _enroll(app, token, "ssh")
    assert r.status_code == 200, r.text
    kv = _kv(r.text)
    assert kv["ssh_key"].startswith("ssh-ed25519 ") and kv["ssh_key"].endswith(" kaskan-panel")
    assert kv["ssh_from"] == "192.0.2.5,198.51.100.0/24" and kv["ttl_minutes"] == "60"
    # токен одноразовый
    assert (await _enroll(app, token, "ssh")).status_code == 401
    conns = (await admin.get(f"/api/assets/{a['id']}/connections")).json()
    assert conns[0]["status"] == "active" and conns[0]["expires_at"]
    assert conns[0]["host_keys"][0].startswith("ssh-ed25519 SHA256:")
    assert conns[0]["uninstall_command"] == "sudo sh /usr/local/libexec/kaskan/kaskan-install.sh uninstall ssh"


async def test_enroll_token_expires(app, admin, factory):
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "agent")
    async with factory() as db:
        await db.execute(update(HostConnection).values(enroll_expires_at=utcnow() - timedelta(seconds=1)))
        await db.commit()
    assert (await _enroll(app, created["token"], "agent")).status_code == 401
    # новый токен для того же подключения
    r = await admin.post(f"/api/connections/{created['connection']['id']}/token", json={"panel_url": PANEL})
    assert r.status_code == 200
    assert (await _enroll(app, r.json()["token"], "agent")).status_code == 200


async def test_failed_tokens_are_rate_limited(app, client):
    for _ in range(10):
        r = await client.post("/api/collector/report", content=b"x", headers={"authorization": "Bearer ksa_bad"})
        assert r.status_code == 401
    r = await client.post("/api/collector/agent/poll", json={}, headers={"authorization": "Bearer ksa_bad"})
    assert r.status_code == 429


async def _agent(app, admin, asset_id) -> str:
    created = await _connection(admin, asset_id, "agent")
    r = await _enroll(app, created["token"], "agent")
    assert r.status_code == 200, r.text
    kv = _kv(r.text)
    assert kv["agent_token"].startswith("ksa_")
    return kv["agent_token"]


async def test_agent_hostname_and_version_are_sanitized(app, admin):
    """Имя сервера при установке и опросе - без управляющих и bidi-символов, версия агента -
    только формата сборок (иначе остается прежняя). Опрос старого агента проходит как раньше."""
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "agent")
    async with make_client(app) as c:
        r = await c.post("/api/collector/enroll", headers={"authorization": f"Bearer {created['token']}"},
                         json={"mode": "agent", "hostname": "web\x1b[2J-1\u202egnp.exe\r\n", "host_keys": []})
        assert r.status_code == 200, r.text
        hdr = {"authorization": f"Bearer {_kv(r.text)['agent_token']}"}

        async def conn() -> dict:
            return (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]

        assert (await conn())["hostname"] == "web[2J-1gnp.exe"
        # старый агент: только version и hostname
        r = await c.post("/api/collector/agent/poll", json={"version": "0.5.0", "hostname": "web-1"}, headers=hdr)
        assert r.status_code == 200, r.text
        got = await conn()
        assert got["hostname"] == "web-1" and got["agent_version"] == "0.5.0"
        r = await c.post("/api/collector/agent/poll", headers=hdr,
                         json={"version": "0.6<b>\u202e", "hostname": "db\u202e-2\x00\t"})
        assert r.status_code == 200, r.text
        got = await conn()
        assert got["hostname"] == "db-2" and got["agent_version"] == "0.5.0"
        # имя только из управляющих символов - прежнее, а не пустое
        r = await c.post("/api/collector/agent/poll", json={"version": "dev", "hostname": "\u202e\x1b"}, headers=hdr)
        assert r.status_code == 200, r.text
        got = await conn()
        assert got["hostname"] == "db-2" and got["agent_version"] == "dev"


async def test_agent_report_and_findings(app, admin, factory):
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        poll = (await c.post("/api/collector/agent/poll", json={"version": "0.5.0"}, headers=hdr)).json()
        assert poll["collect"] is True and poll["poll_seconds"] > 0
        # отчета пока нет: повторный вопрос не запускает сбор снова
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is False
        r = await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)
        assert r.status_code == 200, r.text
        assert r.json()["packages"] == 3  # 2 пакета ОС + requests из SBOM (deb из SBOM не дублируется)
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is False

    state = (await admin.get(f"/api/assets/{a['id']}/host")).json()
    assert state["snapshot"]["hostname"] == "web-1" and state["snapshot"]["has_sbom"]
    assert "packages" not in state["report"] and "sbom" not in state["report"]
    assert state["report"]["users"]["uid0"] == ["root", "toor"]
    rules = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert rules == {
        "host.reboot_required", "host.ssh_root_password", "host.ssh_password_auth", "host.uid0_extra",
        "host.empty_password", "host.sudo_nopasswd", "host.docker_group", "host.firewall_inactive",
        "host.cpu_vulnerable", "host.auto_updates_off",
    }
    sudo = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "host.sudo_nopasswd"]
    assert len(sudo) == 1 and "deploy" in sudo[0]["location"]  # root и правило коллектора не в счет
    pkgs = (await admin.get(f"/api/assets/{a['id']}/packages?q=open")).json()
    assert pkgs["total"] == 1 and pkgs["items"][0]["source"] == "openssh"
    assert pkgs["types"] == {"deb": 2, "python": 1}
    assert (await admin.get(f"/api/assets/{a['id']}/packages?type=python")).json()["items"][0]["name"] == "requests"
    sbom = await admin.get(f"/api/snapshots/{state['snapshot']['id']}/sbom")
    assert sbom.status_code == 200 and sbom.json()["bomFormat"] == "CycloneDX"
    assert "attachment" in sbom.headers["content-disposition"]
    jobs = (await admin.get("/api/jobs")).json()
    assert jobs[0]["kind"] == "collect" and jobs[0]["status"] == "succeeded"

    # сервер исправили: находки закрываются сами
    fixed = make_report()
    fixed["ssh"]["config"] = {"permitrootlogin": "prohibit-password", "passwordauthentication": "no"}
    fixed["users"]["uid0"], fixed["users"]["empty_password"] = ["root"], []
    fixed["host"]["kernel"]["installed"] = ["5.10.0-28-amd64"]
    async with factory() as db:
        await db.execute(update(HostConnection).values(collect_requested_at=utcnow()))
        await db.commit()
    async with make_client(app) as c:
        assert (await c.post("/api/collector/agent/poll", json={}, headers=hdr)).json()["collect"] is True
        assert (await c.post("/api/collector/report", content=gz(fixed), headers=hdr)).status_code == 200
    rules = {f["rule_id"] for f in (await admin.get("/api/findings")).json()}
    assert "host.ssh_root_password" not in rules and "host.uid0_extra" not in rules
    assert "host.reboot_required" not in rules and "host.sudo_nopasswd" in rules
    assert len((await admin.get(f"/api/assets/{a['id']}/snapshots")).json()) == 2

    # отозванный агент больше не принимается
    conn_id = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]["id"]
    assert (await admin.delete(f"/api/connections/{conn_id}")).json()["status"] == "revoked"
    async with make_client(app) as c:
        assert (await c.post("/api/collector/report", content=gz(fixed), headers=hdr)).status_code == 401


async def test_os_eol_finding(app, admin, factory):
    from app.models import EolProduct

    async with factory() as db:
        db.add(EolProduct(name="debian", label="Debian", releases=[
            {"name": "11", "eolFrom": "2024-08-14"}, {"name": "12", "eolFrom": "2099-06-10"}]))
        await db.commit()
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    async with make_client(app) as c:
        await c.post("/api/collector/report", content=gz(make_report()), headers={"authorization": f"Bearer {token}"})
    eol = [f for f in (await admin.get("/api/findings")).json() if f["rule_id"] == "host.os_eol"]
    assert len(eol) == 1 and eol[0]["severity"] == "high"
    detail = (await admin.get(f"/api/findings/{eol[0]['id']}")).json()
    assert "2024-08-14" in detail["evidence"] and detail["references"] == ["https://endoflife.date/debian"]


async def test_once_token_single_use(app, admin):
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "once")
    assert created["command"].endswith(f"&& printf '%s\\n' {created['token']} | "
                                       f'sh "$d/kaskan-install.sh" once --panel \'{PANEL}\'; '
                                       'rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')
    hdr = {"authorization": f"Bearer {created['token']}"}
    async with make_client(app) as c:
        # разовый токен не годится для регистрации службы
        assert (await c.post("/api/collector/enroll", json={"mode": "agent"}, headers=hdr)).status_code == 401
        assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 200
        assert (await c.post("/api/collector/report", content=gz(make_report()), headers=hdr)).status_code == 401
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["status"] == "done" and conn["enroll_expires_at"] is None


async def test_report_limits(app, admin, monkeypatch):
    monkeypatch.setattr(report_mod, "MAX_RAW", 8 * 1024 * 1024)
    monkeypatch.setattr(service, "MIN_REPORT_MINUTES", 0)  # отчеты подряд без команды собирать
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    async with make_client(app) as c:
        r = await c.post("/api/collector/report", content=b"{}", headers=hdr)
        assert r.json()["detail"] == {"code": "bad_report", "reason": "not_gzip"}
        bomb = gzip.compress(b"0" * (report_mod.MAX_RAW + 10))
        r = await c.post("/api/collector/report", content=bomb, headers=hdr)
        assert r.json()["detail"]["reason"] == "too_large_raw"
        r = await c.post("/api/collector/report", content=gz({"schema": 2, "collected_at": utcnow().isoformat()}),
                         headers=hdr)
        assert r.json()["detail"]["reason"] == "unsupported_schema"
        r = await c.post("/api/collector/report", content=gz(make_report(listening=[{"port": 70000}])), headers=hdr)
        assert r.json()["detail"]["reason"].startswith("bad_report:listening")
        # пустые срезы Go приходят как null - отчет все равно принимается
        nulls = make_report()
        nulls["users"]["authorized_keys"][0]["options"] = None
        nulls["host"]["reboot_packages"] = None
        nulls["users"]["privileged_groups"] = None
        nulls["sbom_stats"] = None
        assert (await c.post("/api/collector/report", content=gz(nulls), headers=hdr)).status_code == 200
        # длинные строки обрезаются, а не роняют отчет
        long = make_report()
        long["host"]["hostname"] = "h" * 5000
        assert (await c.post("/api/collector/report", content=gz(long), headers=hdr)).status_code == 200
        # тело больше 1 МБ проходит мимо общего предела
        big = make_report(services=[f"svc-{i:06d}-" + "x" * 100 + ".service" for i in range(1000)])
        big["sbom"]["components"] += [{"type": "library", "name": f"p{i}", "version": "1",
                                       "properties": [{"name": "syft:package:type", "value": "npm"}]}
                                      for i in range(20000)]
        body = gzip.compress(json.dumps(big).encode(), compresslevel=0)
        assert len(body) > 1024 * 1024
        assert (await c.post("/api/collector/report", content=body, headers=hdr)).status_code == 200
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["hostname"].startswith("web-1") or conn["hostname"].startswith("h")


async def test_ssh_collect_through_scanner(app, admin, factory):
    a = await make_asset(admin, target="192.0.2.10")
    created = await _connection(admin, a["id"], "ssh", ssh_port=2221)
    assert (await _enroll(app, created["token"], "ssh")).status_code == 200
    conn_id = created["connection"]["id"]
    r = await admin.post(f"/api/connections/{conn_id}/collect")
    assert r.status_code == 200
    assert (await admin.post(f"/api/connections/{conn_id}/collect")).json()["detail"] == "already_active"
    async with scanner_client(app) as s:
        spec = (await s.post("/internal/jobs/claim", json={"runner": "s1"})).json()
        assert spec["kind"] == "collect" and spec["targets"]["ips"] == ["192.0.2.10"]
        col = spec["collect"]
        assert col["user"] == "kaskan-audit" and col["port"] == 2221
        assert col["private_key"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
        assert col["known_hosts"] == [f"[192.0.2.10]:2221 {HOST_KEY}"]
        body = gz(make_report())
        r = await s.post(f"/internal/jobs/{spec['id']}/report", content=body, headers={"x-kaskan-runner": "s2"})
        assert r.status_code == 409
        r = await s.post(f"/internal/jobs/{spec['id']}/report", content=body, headers={"x-kaskan-runner": "s1"})
        assert r.status_code == 200, r.text
        r = await s.post(f"/internal/jobs/{spec['id']}/finish",
                         json={"runner": "s1", "status": "succeeded", "result": {"ip": "192.0.2.10"}, "error": ""})
        assert r.json()["accepted"]
    job = (await admin.get(f"/api/jobs/{spec['id']}")).json()
    assert job["status"] == "succeeded" and job["result"]["ip"] == "192.0.2.10"
    assert job["result"]["snapshot_id"] and job["result"]["findings_stats"]["new"] > 0
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["last_report_at"] and conn["collect_requested_at"] is None
    # закрытый ключ панели наружу не отдается
    info = (await admin.get("/api/collector/info")).json()
    assert info["ssh_public_key"].endswith("kaskan-panel") and "PRIVATE" not in json.dumps(info)
    assert "PRIVATE" not in (await admin.get(f"/api/assets/{a['id']}/connections")).text


async def test_ssh_collect_refuses_forbidden_address(app, admin, factory, fake_dns):
    fake_dns["loop.example.invalid"] = ["127.0.0.1"]
    a = await make_asset(admin, target="loop.example.invalid")
    created = await _connection(admin, a["id"], "ssh")
    await _enroll(app, created["token"], "ssh")
    await admin.post(f"/api/connections/{created['connection']['id']}/collect")
    async with scanner_client(app) as s:
        assert (await s.post("/internal/jobs/claim", json={"runner": "s1"})).status_code == 204
    async with factory() as db:
        job = await db.scalar(select(Job).where(Job.kind == "collect"))
        assert job.status == "failed" and job.error == "no_address"


async def test_maintenance_schedules_and_expires(app, admin, factory):
    from app import jobs

    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "ssh", ttl_minutes=30)
    await _enroll(app, created["token"], "ssh")
    async with factory() as db:
        done = await jobs.maintenance(db)
    assert done["queued"] == 1  # еще не было ни одного отчета
    async with factory() as db:
        job = await db.scalar(select(Job).where(Job.kind == "collect"))
        job.status, job.finished_at, job.error = "failed", utcnow(), "ssh: timeout"
        await db.commit()
        # неудача: повтор не сразу
        assert (await jobs.maintenance(db))["queued"] == 0
        await db.execute(update(HostConnection).values(expires_at=utcnow() - timedelta(minutes=1)))
        await db.commit()
        done = await jobs.maintenance(db)
    assert done["connections_expired"] == 1
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["status"] == "expired"
    r = await admin.post(f"/api/connections/{conn['id']}/collect")
    assert r.json()["detail"] == "not_active"


async def test_upload_report_file(app, admin):
    a = await make_asset(admin)
    r = await admin.post(f"/api/assets/{a['id']}/report", content=gz(make_report()))
    assert r.status_code == 200, r.text
    snaps = (await admin.get(f"/api/assets/{a['id']}/snapshots")).json()
    assert snaps[0]["mode"] == "file"
    audit = (await admin.get("/api/audit")).json()
    assert any(e["action"] == "report_upload" for e in audit)


def test_sbom_stats_keeps_skipped_dirs():
    """Агент пропускает большие каталоги данных сверх бюджета файлов SBOM: список доходит до карточки."""
    st = report_mod.SBOMStatsIn.model_validate({"format": "CycloneDX", "components": 3,
                                                "skipped": ["/data: 267020", "/opt/app: 12000"]})
    assert st.skipped == ["/data: 267020", "/opt/app: 12000"]
    assert report_mod.SBOMStatsIn.model_validate({}).skipped == []
