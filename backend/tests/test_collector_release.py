"""Подпись выпуска коллектора и самообновление агента.

- манифест и подпись, которые делает deploy/sign-collector.py (dist.build_manifest,
  dist.sign_manifest), проверяет установщик из релиза, а агент - ту же подпись
  тем же ключом (collector/update_test.go, TestReleaseScriptSignatureVerifies);
- min_version в манифесте понимают панель и установщик;
- агент сообщает при опросе, включено ли самообновление и чем кончилась последняя
  попытка, панель показывает это и «доступно обновление» в подключении.

Данные синтетические, адреса документационные.
"""

import base64
import gzip
import hashlib
import shlex
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.collector import dist
from app.models import HostConnection
from tests.conftest import make_asset, make_client
from tests.test_collector import _agent, signed_dist  # noqa: F401 - фикстура
from tests.test_collector_install import _sandbox, needs_sh
from tests.test_collector_trust import _installer, _pub, _run

# те же значения, что в collector/update_test.go: подпись сходится байт в байт
FIXTURE_SEED = b"kaskan synthetic release test key"
FIXTURE_BINARY = b"#!/bin/sh\necho 0.13.0\n"
FIXTURE_MANIFEST = (
    b"kaskan-agent-manifest 1\nversion 0.13.0\nreleased 2026-11-25T10:00:00Z\nmin_version 0.12.0\n"
    b"linux-amd64 f5a06632ec0312f0de7f0612ef86d91ce2be6c44f4c497771a482a58b2365da5 22\n"
    b"linux-arm64 f5a06632ec0312f0de7f0612ef86d91ce2be6c44f4c497771a482a58b2365da5 22\n"
)
FIXTURE_SIG = "/9lDSzhFFBtDRrEteJOWORW7/VGATMs0iNh5FpSNX4ybUlBKN2kcatd6rvYfVg8tEL0RqTufCut3ha6cUaY1Cg=="
FIXTURE_PUB = "CS/6LRf5slGOZz9/Wr3qEl/7PpiJIzddn/6trR6Yre8="


def _fixture_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(FIXTURE_SEED).digest())


def test_release_signature_matches_agent_fixture():
    key = _fixture_key()
    assert _pub(key) == FIXTURE_PUB
    manifest = dist.build_manifest("0.13.0", "2026-11-25T10:00:00Z",
                                   {a: FIXTURE_BINARY for a in dist.ARCHES}, "0.12.0")
    assert manifest == FIXTURE_MANIFEST
    assert dist.sign_manifest(key, manifest) == FIXTURE_SIG
    dist.verify(manifest, FIXTURE_SIG, base64.b64decode(FIXTURE_PUB))


def test_build_manifest_checks_input():
    bins = {"amd64": b"x"}
    for args in (("0.1;rm", "2026-11-25T10:00:00Z", bins, ""), ("0.1.0", "yesterday", bins, ""),
                 ("0.1.0", "2026-11-25T10:00:00Z", {"mips": b"x"}, ""),
                 ("0.1.0", "2026-11-25T10:00:00Z", bins, "0.2.0"),
                 ("0.1.0", "2026-11-25T10:00:00Z", {}, "")):
        with pytest.raises(dist.DistError):
            dist.build_manifest(*args)


def test_manifest_min_version(tmp_path):
    version, released, minimum, arts = dist.parse_manifest_full(FIXTURE_MANIFEST.decode())
    assert (version, released, minimum) == ("0.13.0", "2026-11-25T10:00:00Z", "0.12.0")
    assert sorted(arts) == ["amd64", "arm64"]
    # старый разбор (три поля) работает и с min_version
    assert dist.parse_manifest(FIXTURE_MANIFEST.decode())[0] == "0.13.0"
    with pytest.raises(dist.DistError):
        dist.parse_manifest_full(FIXTURE_MANIFEST.decode().replace("min_version 0.12.0", "min_version ;id"))
    (tmp_path / "manifest.txt").write_bytes(FIXTURE_MANIFEST)
    (tmp_path / "manifest.sig").write_text(FIXTURE_SIG + "\n")
    d = dist.load(str(tmp_path), FIXTURE_PUB)
    assert d.ok and d.min_version == "0.12.0" and d.version == "0.13.0"


VERSION_CASES = [
    ("0.9.1", "0.10.0", True), ("0.10.0", "0.9.1", False), ("0.12.0", "0.12.0", False), ("0.12", "0.12.0", False),
    ("v0.12.0", "0.13", True), ("dev", "0.1.0", True), ("", "0.0.1", True), ("0.12.0", "0.12.0-1", True),
    ("0.12.0", "0.12.1", True), ("1.0.0", "", False), ("99999999999999999999.0", "100000000000000000000.0", True),
    # пред-выпуск младше выпуска, как у агента (TestVersionLess в collector/update_test.go): раньше панель
    # считала 1.0.0-rc1 новее 1.0.0 из-за лишнего поля и предлагала агентам 1.0.0 «обновиться» на rc
    ("1.0.0-rc1", "1.0.0", True), ("1.0.0", "1.0.0-rc1", False), ("0.12.0", "1.0.0-rc1", True),
    ("1.0.0-rc1", "0.12.0", False), ("1.0.0-rc1", "1.0.0-rc2", True), ("1.0.0-beta.2", "1.0.0-rc.1", True),
    ("1.0.0-alpha", "1.0.0-beta", True), ("1.0.0-RC1", "1.0.0-rc1", False), ("1.0.0-rc1", "1.0.0-1", True),
]


@pytest.mark.parametrize(("a", "b", "less"), VERSION_CASES)
def test_version_less_matches_agent(a, b, less):
    assert dist.version_less(a, b) is less


def _shell_ver_lt(name: str) -> str:
    text = (Path(dist.__file__).parent / name).read_text(encoding="utf-8")
    start = text.index("ver_lt() {")
    return text[start:text.index("\n}\n", start) + 3]


@needs_sh
@pytest.mark.parametrize("script", ["install.sh", "cluster-boot.sh"])
def test_shell_ver_lt_matches_agent(script):
    """ver_lt установщика и init-контейнера помощника в кластере - та же семантика, что у агента и панели.
    Регрессия: в cluster-boot.sh пред-выпуск не учитывался, 1.0.0-rc1 не считалась младше 1.0.0, и откат на rc
    проходил мимо FLOOR_VERSION и min_version."""
    func = _shell_ver_lt(script)
    lines = "".join(f'ver_lt {shlex.quote(a)} {shlex.quote(b)} && echo 1 || echo 0\n' for a, b, _ in VERSION_CASES)
    r = subprocess.run(["/bin/sh", "-c", func + "\n" + lines], capture_output=True, text=True, timeout=60,  # noqa: S603
                       check=True)
    got = r.stdout.split()
    assert len(got) == len(VERSION_CASES), r.stderr
    wrong = [(a, b) for (a, b, less), g in zip(VERSION_CASES, got, strict=True) if (g == "1") is not less]
    assert not wrong, wrong


@needs_sh
def test_signed_release_verified_by_installer(tmp_path):
    """Каталог, как его пишет deploy/sign-collector.py, проходит проверку установщика из
    релиза; подмененный бинарник и подпись чужим ключом - нет."""
    key, other = _fixture_key(), Ed25519PrivateKey.generate()
    binary = b'#!/bin/sh\necho "agent ran $1" >>"$LOG/agent"\n'
    out = tmp_path / "dist"
    out.mkdir()
    manifest = dist.build_manifest("0.13.0", "2026-11-25T10:00:00Z", {a: binary for a in dist.ARCHES}, "0.13.0")
    (out / "manifest.txt").write_bytes(manifest)
    (out / "manifest.sig").write_text(dist.sign_manifest(key, manifest) + "\n")
    for a in dist.ARCHES:
        (out / f"kaskan-agent-linux-{a}.gz").write_bytes(gzip.compress(binary, mtime=0))
    env, _ = _sandbox(tmp_path)
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)], min_version="0.13.0")))
    code, text = _run(env, f"sh {script} verify --dist {shlex.quote(str(out))}")
    assert code == 0 and "версия 0.13.0" in text, text
    # подпись другим ключом
    (out / "manifest.sig").write_text(dist.sign_manifest(other, manifest) + "\n")
    code, text = _run(env, f"sh {script} verify --dist {shlex.quote(str(out))}")
    assert code != 0 and "подпись манифеста не сошлась" in text, text
    # подпись своя, бинарник подменен
    (out / "manifest.sig").write_text(dist.sign_manifest(key, manifest) + "\n")
    for a in dist.ARCHES:
        (out / f"kaskan-agent-linux-{a}.gz").write_bytes(gzip.compress(binary + b"#", mtime=0))
    code, text = _run(env, f"sh {script} verify --dist {shlex.quote(str(out))}")
    assert code != 0 and "SHA-256" in text, text


def test_installer_sets_up_self_update():
    text = dist.render_installer([FIXTURE_PUB], [], "0.13.0", "test")
    # проверка обновления - отдельной службой без прав root, служба агента ее не делает
    # службы проверки агента и узлов - из одного шаблона write_update_units: своя пара аргументов
    assert "ExecStart=$BIN update --auto $4" in text and '"--config $CONF_DIR/agent.conf"' in text
    assert '"--config-glob $CONF_DIR/probe*.conf"' in text
    assert "CapabilityBoundingSet=\n" in text and "ReadWritePaths=$LIBEXEC $STATE_DIR" in text
    assert "OnUnitActiveSec=6h" in text and "kaskan-agent-update.timer" in text
    # выключение владельцем и его сохранение при переустановке
    assert "--no-auto-update) AUTO_UPDATE=false" in text
    assert """grep -qs '"auto_update":false' "$CONF_DIR/agent.conf" """.strip() in text
    assert '"auto_update":%s' in text
    # удаление убирает таймер и состояние
    assert 'rm -rf "$CONF_DIR" "$STATE_DIR"' in text and "disable --now kaskan-agent-update.timer" in text


async def test_poll_reports_self_update(app, admin, factory, signed_dist):  # noqa: F811
    a = await make_asset(admin)
    token = await _agent(app, admin, a["id"])
    hdr = {"authorization": f"Bearer {token}"}
    body = {"version": "0.4.0", "hostname": "web-1", "auto_update": False,
            "update": {"status": "rolled_back", "version": "0.5.0", "from": "0.4.0", "at": "2026-11-25T11:00:00Z",
                       "error": "0.5.0 did not start (service restarted), rolled back to 0.4.0\x1b[31m"}}
    async with make_client(app) as c:
        r = await c.post("/api/collector/agent/poll", json=body, headers=hdr)
        assert r.status_code == 200, r.text
        # ответ панели по-прежнему без команд обновления: collect, poll_seconds и при сборе
        # known_images (образы, SBOM которых не строить)
        assert set(r.json()) == {"collect", "poll_seconds", "known_images"} and r.json()["known_images"] == []
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["agent_version"] == "0.4.0" and conn["available_version"] == "0.5.0"
    assert conn["auto_update"] is False
    assert (conn["update_status"], conn["update_version"], conn["update_from"]) == ("rolled_back", "0.5.0", "0.4.0")
    assert conn["update_at"].startswith("2026-11-25T11:00:00") and "\x1b" not in conn["update_error"]
    assert conn["update_error"].startswith("0.5.0 did not start")

    # мусор не ломает опрос и не попадает в панель; агент без этих полей - «не сообщает»
    junk = {"version": "0.5.0", "update": {"status": "<script>", "version": "x;y", "at": "never"}}
    async with make_client(app) as c:
        assert (await c.post("/api/collector/agent/poll", json=junk, headers=hdr)).status_code == 200
        bad = {"version": "0.5.0",
               "update": {"status": "ok", "version": "0.5.0;id", "from": "../x", "at": "2026-11-25"}}
        assert (await c.post("/api/collector/agent/poll", json=bad, headers=hdr)).status_code == 200
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["auto_update"] is None and conn["available_version"] == ""
    got = (conn["update_status"], conn["update_version"], conn["update_from"], conn["update_at"])
    assert got == ("ok", "", "", None)
    async with factory() as db:
        row = (await db.scalars(select(HostConnection).where(HostConnection.asset_id == a["id"]))).one()
        assert row.agent_update_status == "ok"


async def test_ssh_connection_shows_available_version(app, admin, factory, signed_dist):  # noqa: F811
    from sqlalchemy import update

    a = await make_asset(admin)
    await _agent(app, admin, a["id"])
    async with factory() as db:
        await db.execute(update(HostConnection).values(mode="ssh", agent_version="0.5.0"))
        await db.commit()
    conn = (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]
    assert conn["available_version"] == "" and conn["auto_update"] is None
    async with factory() as db:
        await db.execute(update(HostConnection).values(agent_version="0.4.9"))
        await db.commit()
    assert (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]["available_version"] == "0.5.0"
