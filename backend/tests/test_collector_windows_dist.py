"""Раздача коллектора для Windows: отдельный подписанный манифест (manifest-windows.txt),
сборка kaskan-agent-windows-amd64.exe.gz и установщик install.ps1. Сборки Linux и их манифест
от этого не меняются: агенты Linux не знают строк windows-* и отклонили бы такой манифест."""

import base64
import gzip
import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.collector import dist as dist_mod
from app.config import get_settings

PLACEHOLDERS = ("@@TRUSTED_KEYS@@", "@@PANEL_KEYS@@", "@@MIN_VERSION@@", "@@BUILD@@")


def _raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _write_dist(path, key, platform: str, binary: bytes, version: str = "0.11.0") -> None:
    manifest = dist_mod.build_manifest(version, "2026-12-11T10:00:00Z", {"amd64": binary}, platform=platform)
    mname, sname = dist_mod.MANIFEST_FILES[platform]
    (path / mname).write_bytes(manifest)
    (path / sname).write_text(dist_mod.sign_manifest(key, manifest) + "\n")
    (path / dist_mod.artifact_name("amd64", platform)).write_bytes(gzip.compress(binary))


@pytest.fixture
def both_dists(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    _write_dist(tmp_path, key, dist_mod.LINUX, b"\x7fELF synthetic kaskan-agent")
    _write_dist(tmp_path, key, dist_mod.WINDOWS, b"MZ synthetic kaskan-agent.exe")
    settings = get_settings()
    monkeypatch.setattr(settings, "collector_dist", str(tmp_path))
    monkeypatch.setattr(settings, "collector_pubkey", base64.b64encode(_raw(key.public_key())).decode())
    return tmp_path, key


def test_windows_manifest_is_separate(both_dists):
    path, _ = both_dists
    pub = get_settings().collector_pubkey
    win = dist_mod.load(str(path), pub, dist_mod.WINDOWS)
    lin = dist_mod.load(str(path), pub, dist_mod.LINUX)
    assert win.ok and lin.ok and win.version == lin.version == "0.11.0"
    assert set(win.artifacts) == set(lin.artifacts) == {"amd64"}
    assert win.artifacts["amd64"][0] == hashlib.sha256(b"MZ synthetic kaskan-agent.exe").hexdigest()
    text = (path / "manifest-windows.txt").read_text()
    assert "\nwindows-amd64 " in text and "linux-" not in text
    # агент Linux разбирает манифест строго: строка windows-* в его манифесте - ошибка
    with pytest.raises(dist_mod.DistError):
        dist_mod.parse_manifest(text)
    with pytest.raises(dist_mod.DistError):
        dist_mod.parse_manifest_full((path / "manifest.txt").read_text(), dist_mod.WINDOWS)
    # подпись Windows-манифеста проверяется тем же ключом панели
    (path / "manifest-windows.txt").write_text(text.replace("0.11.0", "0.11.1"))
    assert dist_mod.load(str(path), pub, dist_mod.WINDOWS).error == "bad_signature"
    assert dist_mod.load(str(path), pub, dist_mod.LINUX).ok


def test_windows_build_manifest_and_names():
    with pytest.raises(dist_mod.DistError):
        dist_mod.build_manifest("0.11.0", "2026-12-11T10:00:00Z", {"arm64": b"x"}, platform=dist_mod.WINDOWS)
    assert dist_mod.artifact_name("amd64", dist_mod.WINDOWS) == "kaskan-agent-windows-amd64.exe.gz"
    assert dist_mod.artifact_name("amd64") == "kaskan-agent-linux-amd64.gz"
    for arch, platform in (("arm64", dist_mod.WINDOWS), ("../x", dist_mod.WINDOWS), ("amd64", "darwin")):
        with pytest.raises(dist_mod.DistError):
            dist_mod.artifact_name(arch, platform)


def test_render_windows_installer():
    key = base64.b64encode(_raw(Ed25519PrivateKey.generate().public_key())).decode()
    text = dist_mod.render_installer([key], [], "0.11.0", "release v0.11.0", dist_mod.WINDOWS_INSTALLER)
    assert f"$TrustedKeys = '{key}'" in text and "$PanelKeys = ''" in text
    assert "$MinVersion = '0.11.0'" in text and "# release v0.11.0" in text
    assert not any(p in text for p in PLACEHOLDERS)
    with pytest.raises(dist_mod.DistError):
        dist_mod.render_installer([key], [], "0", "", "evil.ps1")


async def test_windows_distribution(app, client, both_dists):
    pub = get_settings().collector_pubkey
    r = await client.get("/api/collector/install.ps1")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    # BOM: скачанный файл должен читаться в Windows PowerShell 5.1 (без BOM там ANSI)
    assert r.content.startswith(b"\xef\xbb\xbf# Kaskan")
    assert f"$PanelKeys = '{pub}'" in r.text and "function Test-Ed25519" in r.text
    assert not any(p in r.text for p in PLACEHOLDERS)
    assert "/api/collector/manifest-windows.txt" in r.text and "/api/collector/download/windows-$Arch" in r.text
    r = await client.get("/api/collector/manifest-windows.txt")
    assert r.status_code == 200 and "\nwindows-amd64 " in r.text
    assert len(base64.b64decode((await client.get("/api/collector/manifest-windows.sig")).text)) == 64
    r = await client.get("/api/collector/download/windows-amd64")
    assert r.status_code == 200 and gzip.decompress(r.content).startswith(b"MZ")
    assert "kaskan-agent-windows-amd64.exe.gz" in r.headers["content-disposition"]
    # Linux - по-прежнему
    r = await client.get("/api/collector/download/amd64")
    assert r.status_code == 200 and gzip.decompress(r.content).startswith(b"\x7fELF")
    assert "windows" not in (await client.get("/api/collector/manifest.txt")).text
    for bad in ("windows-arm64", "windows-", "windows-..%2fmanifest.txt", "linux-amd64"):
        assert (await client.get(f"/api/collector/download/{bad}")).status_code == 404, bad


async def test_no_windows_dist(app, client, both_dists):
    path, _ = both_dists
    for name in ("manifest-windows.txt", "manifest-windows.sig", "kaskan-agent-windows-amd64.exe.gz"):
        (path / name).unlink()
    for url in ("/api/collector/install.ps1", "/api/collector/manifest-windows.txt",
                "/api/collector/download/windows-amd64"):
        r = await client.get(url)
        assert r.status_code == 503 and r.json()["detail"]["code"] == "collector_unavailable", url
    # установка на Linux от этого не зависит
    assert (await client.get("/api/collector/install.sh")).status_code == 200


def test_windows_installer_sets_up_self_update():
    """install.ps1 ставит задачу самообновления самим exe, сохраняет выключатель владельца (только при уже
    установленной задаче: прежние установщики писали false всегда) и удаляет задачу первой при -Uninstall."""
    key = base64.b64encode(_raw(Ed25519PrivateKey.generate().public_key())).decode()
    text = dist_mod.render_installer([key], [], "0.11.0", "test", dist_mod.WINDOWS_INSTALLER)
    assert "& $Exe update-task install" in text and "$TaskName = 'kaskan-agent-update'" in text
    assert '"auto_update":\' + $autoUpdate' in text and '"auto_update":false}' not in text
    assert "if (-not (Test-Path -LiteralPath $TaskFile)" in text
    assert "/Delete /TN $TaskName /F" in text
    # порядок -Uninstall: задача, ожидание идущей проверки по update.lock (иначе она положит exe после удаления),
    # служба
    task, wait, stop = (text.index(s, text.index("function Uninstall-Agent")) for s in
                        ("Remove-UpdateTask", "(Lock-Update).Close()", "if (Stop-AgentService)"))
    assert task < wait < stop
    # новые файлы самообновления удаляются и принимаются по именам
    for name in ("kaskan-agent.exe.prev", "release.json.prev", "kaskan-agent-update.xml", "'update.json'",
                 "'update.lock'"):
        assert name in text, name
    assert "$lock = Lock-Update" in text and "$fs.Lock(0, 1)" in text


def test_windows_installer_checks_install_dir_and_stop_timeout():
    """Каталог установки - не ссылка (junction): проверка до регистрации, как checkInstallDir в exe, и еще раз
    перед копированием exe. Служба не остановилась за 30 секунд после регистрации - подсказка, что токен
    израсходован и нужна новая команда (раньше - голое исключение WaitForStatus)."""
    text = (Path(dist_mod.__file__).parent / "install.ps1").read_text(encoding="utf-8")
    install = text[text.index("function Install-Agent {"):text.index("function Invoke-Once {")]
    assert install.index("Assert-InstallDir") < install.index("'/api/collector/enroll'")
    assert install.count("Assert-InstallDir") == 2
    assert "(Test-Reparse $item)" in text[text.index("function Assert-InstallDir {"):]
    assert "Stop-AgentService ('токен установки уже израсходован" in install
    assert "try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch {" in text


async def test_windows_agent_poll_self_update(app, admin, both_dists):
    """Опрос агента Windows: с задачей самообновления (auto_update и update) - как на Linux, без нее -
    «повторите команду установки» (manual)."""
    from tests.conftest import make_asset, make_client
    from tests.test_collector import _agent

    a = await make_asset(admin)
    hdr = {"authorization": f"Bearer {await _agent(app, admin, a['id'])}"}
    served = hashlib.sha256(b"MZ synthetic kaskan-agent.exe").hexdigest()

    async def poll(body: dict) -> dict:
        async with make_client(app) as c:
            r = await c.post("/api/collector/agent/poll", json=body, headers=hdr)
            assert r.status_code == 200, r.text
        return (await admin.get(f"/api/assets/{a['id']}/connections")).json()[0]

    old = {"version": "0.11.0", "hostname": "win-1", "arch": "windows-amd64", "build": "c" * 64,
           "released": "2026-12-01T10:00:00Z"}
    conn = await poll(old)
    assert (conn["arch"], conn["auto_update"], conn["agent_state"]) == ("windows-amd64", None, "manual")
    conn = await poll(old | {"auto_update": True, "update": {"checked": "2026-12-12T10:00:00Z"}})
    assert (conn["auto_update"], conn["agent_state"], conn["build_state"]) == (True, "build", "build")
    assert conn["update_checked"].startswith("2026-12-12T10:00:00")
    conn = await poll(old | {"auto_update": False})
    assert conn["agent_state"] == "disabled"
    rolled = {"status": "rolled_back", "version": "0.11.0", "from": "0.11.0", "at": "2026-12-12T11:00:00Z",
              "error": "0.11.0 did not start (the new build did not reach the panel in 2m0s), rolled back to 0.11.0"}
    conn = await poll(old | {"auto_update": True, "update": rolled})
    assert (conn["agent_state"], conn["update_status"]) == ("rolled_back", "rolled_back")
    assert "did not reach the panel" in conn["update_error"]
    ok = {"status": "ok", "version": "0.11.0", "from": "0.11.0", "at": "2026-12-12T17:00:00Z"}
    conn = await poll({"version": "0.11.0", "hostname": "win-1", "arch": "windows-amd64", "build": served,
                       "released": "2026-12-11T10:00:00Z", "auto_update": True, "update": ok})
    assert (conn["agent_state"], conn["build_state"], conn["update_status"]) == ("latest", "latest", "ok")
