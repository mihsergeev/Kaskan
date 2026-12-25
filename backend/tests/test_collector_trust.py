"""Установщик не доверяет панели целиком.

Установщик из релиза проверяет подпись манифеста только вшитыми ключами:
- сборку, подписанную чужим ключом, не ставит, даже если панель отдает этот
  ключ (signing.pub, переменные окружения, свой установщик);
- не ставит сборку младше MIN_VERSION и младше уже установленной (без
  --allow-downgrade);
- корректная сборка проходит, в том числе проверенным способом из релиза.

Shell-тесты идут настоящим /bin/sh и OpenSSL образа, сеть заменяет фальшивый
curl (tests/test_collector_install.py). Данные синтетические.
"""

import base64
import gzip
import hashlib
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.collector import dist, service
from app.config import get_settings
from tests.conftest import make_asset
from tests.test_collector import PANEL, _connection
from tests.test_collector_install import TOKEN, _read, _sandbox, _simple_commands, needs_sh

RELEASE_DIR = "https://github.com/mihsergeev/Kaskan/releases/download/v0.11.0"
# бинарник-заглушка: отмечает запуск и ничего больше не делает
AGENT = b'#!/bin/sh\necho "agent ran $1" >>"$LOG/agent"\n'


def _pub(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def make_dist(path: Path, key: Ed25519PrivateKey, version: str = "0.5.0", binary: bytes = AGENT) -> Path:
    """Каталог сборок, как у панели: манифест, подпись и gzip под обе архитектуры."""
    path.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256(binary).hexdigest()
    manifest = (f"kaskan-agent-manifest 1\nversion {version}\nreleased 2026-11-23T10:00:00Z\n"
                + "".join(f"linux-{a} {sha} {len(binary)}\n" for a in dist.ARCHES)).encode()
    (path / "manifest.txt").write_bytes(manifest)
    (path / "manifest.sig").write_text(base64.b64encode(key.sign(manifest)).decode() + "\n")
    for a in dist.ARCHES:
        (path / f"kaskan-agent-linux-{a}.gz").write_bytes(gzip.compress(binary))
    # открытый ключ рядом со сборками - как кладет его деплой; установщик его не читает
    (path / "signing.pub").write_text(_pub(key) + "\n")
    return path


def _run(env: dict, command: str, stdin: bytes | None = None, extra: dict | None = None) -> tuple[int, str]:
    r = subprocess.run(["/bin/sh", "-c", command], env={**env, **(extra or {})}, input=stdin or b"",  # noqa: S603
                       capture_output=True, timeout=60, check=False)
    return r.returncode, r.stderr.decode() + r.stdout.decode()


def _installer(tmp_path: Path, release: list[str], panel: list[str] = (), min_version: str = "0") -> Path:
    path = tmp_path / "release" / dist.INSTALLER
    path.parent.mkdir(exist_ok=True)
    path.write_text(dist.render_installer(release, panel, min_version, "test release"))
    return path


# ---------------------------------------------------------------- сборка установщика
def test_render_installer_embeds_keys():
    a, b = _pub(Ed25519PrivateKey.generate()), _pub(Ed25519PrivateKey.generate())
    text = dist.render_installer([a], [b, a], "0.11.0", "test")
    assert f"TRUSTED_KEYS='{a}'" in text and f"PANEL_KEYS='{b}'" in text and "MIN_VERSION='0.11.0'" in text
    assert not any(p in text for p in ("@@TRUSTED_KEYS@@", "@@PANEL_KEYS@@", "@@MIN_VERSION@@", "@@BUILD@@"))
    # релиз: ключа панели нет вовсе
    assert "PANEL_KEYS=''" in dist.render_installer([a], [], "0.11.0")
    for bad in (["not-a-key"], ["AAAA"], [a + "'; rm -rf /; '"]):
        with pytest.raises(dist.DistError):
            dist.render_installer(bad)
    with pytest.raises(dist.DistError):
        dist.render_installer([a], [], "0.1'; id; '")
    with pytest.raises(dist.DistError):
        dist.render_installer([], [])


def test_release_keys_file_parses():
    # файл из репозитория читается; ключи в нем - валидные ed25519 без повторов
    keys = dist.release_keys()
    assert len(set(keys)) == len(keys)
    assert all(len(base64.b64decode(k)) == 32 for k in keys)
    a = _pub(Ed25519PrivateKey.generate())
    assert dist.parse_keys(f"# comment\n\n{a}  # main\n{a}\n") == [a]


async def test_panel_installer_adds_only_its_own_key(app, client, tmp_path, monkeypatch):
    release, panel = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    make_dist(tmp_path, panel)
    s = get_settings()
    monkeypatch.setattr(s, "collector_dist", str(tmp_path))
    monkeypatch.setattr(s, "collector_pubkey", _pub(panel))
    monkeypatch.setattr(dist, "release_keys", lambda: (_pub(release),))
    text = (await client.get("/api/collector/install.sh")).text
    assert f"TRUSTED_KEYS='{_pub(release)}'" in text and f"PANEL_KEYS='{_pub(panel)}'" in text
    # ключ панели из релиза: установщик панели совпадает по ключам с релизным
    monkeypatch.setattr(s, "collector_pubkey", _pub(release))
    make_dist(tmp_path, release)
    text = (await client.get("/api/collector/install.sh")).text
    assert f"TRUSTED_KEYS='{_pub(release)}'" in text and "PANEL_KEYS=''" in text


# ---------------------------------------------------------------- проверенный способ: команда
def test_commands_quote_panel_url():
    """Регрессия: адрес панели шел в shell без кавычек, а panel_url_ok пропускал [ ] в любом месте. Квадратные
    скобки IPv6 shell раскрыл бы как маску по файлам текущего каталога. Теперь адрес в одинарных кавычках, а
    скобки допускаются только вокруг IPv6."""
    url = "https://[2001:db8::1]:8443"
    commands = (service.install_command(url, "agent", TOKEN), service.prompt_install_command(url, "agent"),
                service.verified_install_command(url, "agent", TOKEN, RELEASE_DIR),
                service.uninstall_command("probe", url))
    for command in commands:
        assert f"--panel '{url}'" in command, command
        assert url in [w for c in _simple_commands(command) for w in c], command
    assert f"curl -fsSL --proto =https '{url}/api/collector/install.sh' " in commands[0]
    for bad in ("https://p[1].example.invalid", "https://p.example.invalid/[a]", "https://p.example.invalid/a'b",
                "https://p.example.invalid/$(id)", "https://[p.example.invalid]", "http://example.invalid"):
        assert not service.panel_url_ok(bad), bad
    for good in (PANEL, url, "https://p.example.invalid:8443/kaskan~1", "https://192.0.2.10", "http://127.0.0.1:18141"):
        assert service.panel_url_ok(good), good


@pytest.mark.parametrize("mode", ["ssh", "agent", "once"])
def test_verified_command_takes_installer_from_release(mode):
    command = service.verified_install_command(PANEL, mode, TOKEN, RELEASE_DIR)
    commands = _simple_commands(command)
    assert [c for c in commands if any(TOKEN in w for w in c)] == [["printf", "%s\\n", TOKEN]], commands
    curl = next(c for c in commands if c[0] == "curl")
    # установщик и суммы - только из релиза, ничего с панели
    assert f"{RELEASE_DIR}/kaskan-install.sh" in curl and f"{RELEASE_DIR}/SHA256SUMS" in curl
    assert not any(PANEL in w for w in curl) and "=https" in curl
    # только строка установщика: SHA256SUMS релиза перечисляет и kaskan-install.ps1, которого здесь нет
    assert ["grep", " kaskan-install.sh$", "SHA256SUMS", ">", "kaskan-install.sh.sha256"] in commands, commands
    assert ["sha256sum", "-c", "kaskan-install.sh.sha256"] in commands
    names = [c[0] for c in commands]
    assert names[names.index("printf") + 1] == ("sh" if mode == "once" else "sudo")
    assert command.endswith('; rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')


async def test_connection_returns_both_commands(app, admin):
    a = await make_asset(admin)
    created = await _connection(admin, a["id"], "agent")
    assert "/api/collector/install.sh" in created["command"]
    assert "github.com/mihsergeev/Kaskan/releases/download/v" in created["verified_command"]
    assert "/api/collector/" not in created["verified_command"]
    info = (await admin.get("/api/collector/info")).json()
    assert info["release_url"].endswith(f"/tag/v{info['release_version']}")
    assert isinstance(info["release_fingerprints"], list) and info["key_published"] in (True, False)


# ---------------------------------------------------------------- установщик в shell
@needs_sh
def test_unrendered_installer_refuses(tmp_path):
    """Файл из git без вшитых ключей ничего не скачивает и не запускает."""
    from importlib import resources

    env, log = _sandbox(tmp_path)
    raw = shlex.quote(str(resources.files("app.collector").joinpath("install.sh")))
    code, out = _run(env, f"sh {raw} verify --panel {PANEL}")
    assert code != 0 and "не вшиты ключи подписи" in out, out
    assert "manifest" not in _read(log / "argv")


@needs_sh
def test_release_key_accepted(tmp_path):
    """Корректный путь: сборка подписана ключом релиза, разовый сбор запускает коллектор."""
    key = Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    src = make_dist(tmp_path / "panel-dist", key)
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)], min_version="0.5.0")))
    code, out = _run(env, f"sh {script} verify --panel {PANEL}", extra={"DIST_SRC": str(src)})
    assert code == 0, out
    assert "ключ релиза Kaskan " + dist.fingerprint(base64.b64decode(_pub(key))) in out and "версия 0.5.0" in out
    code, out = _run(env, f"sh {script} once --panel {PANEL}", stdin=f"{TOKEN}\n".encode(),
                     extra={"DIST_SRC": str(src)})
    assert code == 0 and "готово" in out, out
    assert _read(log / "agent") == "agent ran collect\n"
    # каталог сборок --dist (закрытый контур) проверяется тем же ключом
    code, out = _run(env, f"sh {script} verify --dist {shlex.quote(str(src))}")
    assert code == 0, out


@needs_sh
def test_foreign_key_rejected_even_if_panel_serves_it(tmp_path):
    """Взломанная панель подписала свою сборку своим ключом и отдает этот ключ
    отовсюду, откуда может: signing.pub, переменные окружения, свой установщик.
    Установщик из релиза сборку не принимает и ничего не запускает."""
    release, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    src = make_dist(tmp_path / "panel-dist", attacker)
    # свой установщик панели - с ключом атакующего (быстрый способ доверяет панели)
    Path(env["SCRIPT"]).write_text(dist.render_installer([], [_pub(attacker)]))
    script = shlex.quote(str(_installer(tmp_path, [_pub(release)])))
    extra = {"DIST_SRC": str(src), "TRUSTED_KEYS": _pub(attacker), "PANEL_KEYS": _pub(attacker),
             "MIN_VERSION": "0", "KASKAN_PUBKEY": _pub(attacker)}
    for command in (f"sh {script} verify --panel {PANEL}", f"sh {script} once --panel {PANEL}"):
        code, out = _run(env, command, stdin=f"{TOKEN}\n".encode(), extra=extra)
        assert code != 0 and "подпись манифеста не сошлась" in out, out
        assert dist.fingerprint(base64.b64decode(_pub(release))) in out
    assert _read(log / "agent") == ""
    assert "signing.pub" not in _read(log / "argv")
    # для сравнения: установщик самой панели такую сборку принимает и честно пишет, чьим ключом
    code, out = _run(env, f"sh {shlex.quote(env['SCRIPT'])} verify --panel {PANEL}", extra={"DIST_SRC": str(src)})
    assert code == 0 and "ключ этой панели, его нет среди ключей релиза" in out, out


@needs_sh
@pytest.mark.parametrize(("version", "minimum", "ok"), [
    ("0.5.0", "0.6.0", False), ("0.9.1", "0.10.0", False), ("0.10.0", "0.9.1", True), ("0.6.0", "0.6.0", True),
])
def test_min_version_blocks_rollback(tmp_path, version, minimum, ok):
    key = Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    src = make_dist(tmp_path / "panel-dist", key, version=version)
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)], min_version=minimum)))
    code, out = _run(env, f"sh {script} once --panel {PANEL}", stdin=f"{TOKEN}\n".encode(),
                     extra={"DIST_SRC": str(src)})
    assert (code == 0) is ok, out
    if not ok:
        assert f"не младше {minimum}" in out and _read(log / "agent") == ""


@pytest.fixture
def installed_version():
    """Версия «уже установленного» коллектора в /usr/local/libexec/kaskan/version.
    Нужен root: тест идет в одноразовом контейнере, файл удаляется после теста."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        pytest.skip("нужен root: путь установки коллектора фиксирован")
    libexec = Path("/usr/local/libexec/kaskan")
    existed = libexec.exists()
    if existed and any(libexec.iterdir()):
        pytest.skip("на машине уже стоит коллектор")
    libexec.mkdir(parents=True, exist_ok=True)

    def put(version: str) -> None:
        (libexec / "version").write_text(version + "\n")

    yield put
    shutil.rmtree(libexec, ignore_errors=True)
    if existed:
        libexec.mkdir(parents=True, exist_ok=True)


@needs_sh
def test_older_than_installed_needs_explicit_flag(tmp_path, installed_version):
    key = Ed25519PrivateKey.generate()
    env, _ = _sandbox(tmp_path)
    src = make_dist(tmp_path / "panel-dist", key, version="0.5.0")
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)])))
    extra = {"DIST_SRC": str(src)}
    installed_version("0.6.0")
    code, out = _run(env, f"sh {script} verify --panel {PANEL}", extra=extra)
    assert code != 0 and "уже стоит коллектор 0.6.0" in out and "откат отклонен" in out, out
    code, out = _run(env, f"sh {script} verify --panel {PANEL} --allow-downgrade", extra=extra)
    assert code == 0 and "--allow-downgrade" in out, out
    # та же версия - переустановка, не откат
    installed_version("0.5.0")
    assert _run(env, f"sh {script} verify --panel {PANEL}", extra=extra)[0] == 0


@needs_sh
def test_verified_command_end_to_end(tmp_path):
    """Команда проверенного способа целиком: установщик и SHA256SUMS из релиза,
    сборки с панели. Подмененный в релизе установщик не проходит sha256sum -c,
    а сборку с чужим ключом не принимает установщик релиза."""
    release, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    rel = _installer(tmp_path, [_pub(release)]).parent
    data = (rel / dist.INSTALLER).read_bytes()
    # как в настоящем релизе: в SHA256SUMS есть и установщик для Windows, которого команда не скачивает
    (rel / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  {dist.INSTALLER}\n"
                                    f"{'0' * 64}  kaskan-install.ps1\n")
    command = service.verified_install_command(PANEL, "once", TOKEN, RELEASE_DIR)
    extra = {"RELEASE_SRC": str(rel), "DIST_SRC": str(make_dist(tmp_path / "good", release))}
    code, out = _run(env, command, extra=extra)
    assert code == 0 and "kaskan-install.sh: OK" in out and "готово" in out, out
    assert _read(log / "agent") == "agent ran collect\n"
    assert "/api/collector/install.sh" not in _read(log / "argv")
    assert TOKEN not in _read(log / "argv")

    # панель взломана: своя сборка и свой ключ. Код выхода всей строки - от rm,
    # поэтому смотрим на вывод и на то, что коллектор не запускался
    (log / "agent").unlink()
    code, out = _run(env, command, extra={**extra, "DIST_SRC": str(make_dist(tmp_path / "evil", attacker))})
    assert "kaskan-install.sh: OK" in out and "подпись манифеста не сошлась" in out, out
    assert _read(log / "agent") == ""

    # установщик в релизе подменен без суммы
    forged = data.replace(b"TRUSTED_KEYS='", b"TRUSTED_KEYS='" + _pub(attacker).encode() + b" ")
    (rel / dist.INSTALLER).write_bytes(forged)
    code, out = _run(env, command, extra={**extra, "DIST_SRC": str(make_dist(tmp_path / "evil2", attacker))})
    assert "FAILED" in out and "kaskan:" not in out, out
    assert _read(log / "agent") == ""
    assert list(Path(env["TMPDIR"]).iterdir()) == []


def _old_openssl(env: dict) -> None:
    """OpenSSL 1.1.1, как на Ubuntu 20.04: версия старая, pkeyutl -rawin не умеет, dgst работает."""
    bin_dir = Path(env["PATH"])
    real = os.path.realpath(bin_dir / "openssl")
    (bin_dir / "openssl").unlink()
    (bin_dir / "openssl").write_text(
        '#!/bin/sh\ncase "$1" in\n  version) echo "OpenSSL 1.1.1f  31 Mar 2020" ;;\n'
        f'  pkeyutl) echo "pkeyutl: Unknown option: -rawin" >&2; exit 1 ;;\n  *) exec {real} "$@" ;;\nesac\n')
    (bin_dir / "openssl").chmod(0o755)


@needs_sh
def test_old_openssl_verifies_with_python(tmp_path):
    """Регрессия (Ubuntu 20.04): «нужен OpenSSL 3 для проверки подписи ed25519». Без OpenSSL 3
    подпись проверяет python3 по RFC 8032 теми же вшитыми ключами: своя сборка ставится, чужая - нет."""
    py = shutil.which("python3")
    if py is None:
        pytest.skip("нет python3")
    release, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    _old_openssl(env)
    (Path(env["PATH"]) / "python3").symlink_to(py)
    script = shlex.quote(str(_installer(tmp_path, [_pub(release)], min_version="0.5.0")))
    good = make_dist(tmp_path / "good", release)
    code, out = _run(env, f"sh {script} verify --panel {PANEL}", extra={"DIST_SRC": str(good)})
    assert code == 0, out
    assert "ключ релиза Kaskan " + dist.fingerprint(base64.b64decode(_pub(release))) in out
    code, out = _run(env, f"sh {script} once --panel {PANEL}", stdin=f"{TOKEN}\n".encode(),
                     extra={"DIST_SRC": str(good)})
    assert code == 0 and _read(log / "agent") == "agent ran collect\n", out
    evil = make_dist(tmp_path / "evil", attacker)
    code, out = _run(env, f"sh {script} once --panel {PANEL}", stdin=f"{TOKEN}\n".encode(),
                     extra={"DIST_SRC": str(evil)})
    assert code != 0 and "подпись манифеста не сошлась" in out, out
    assert _read(log / "agent") == "agent ran collect\n"


@needs_sh
def test_old_openssl_without_python_explains(tmp_path):
    """Нет ни OpenSSL 3, ни python3: установщик говорит, что поставить, и ничего не запускает."""
    key = Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    _old_openssl(env)
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)])))
    code, out = _run(env, f"sh {script} verify --panel {PANEL}",
                     extra={"DIST_SRC": str(make_dist(tmp_path / "d", key))})
    assert code != 0 and "нужен OpenSSL 3 или python3" in out and "1.1.1f" in out, out
    assert _read(log / "agent") == ""


@needs_sh
def test_gzip_bomb_not_unpacked_past_manifest_size(tmp_path):
    """Регрессия: архив сборки с панели распаковывался целиком до сверки SHA-256. Панель (или
    подмена ответа) могла отдать «gzip-бомбу» на гигабайты и забить $TMPDIR сервера (часто tmpfs,
    то есть память). Распаковка ограничена размером из подписанного манифеста."""
    key = Ed25519PrivateKey.generate()
    env, log = _sandbox(tmp_path)
    src = make_dist(tmp_path / "panel-dist", key)
    bomb = gzip.compress(b"\0" * (32 << 20))
    for a in dist.ARCHES:
        (src / f"kaskan-agent-linux-{a}.gz").write_bytes(bomb)
    # gzip-обертка копирует распакованное в журнал: по нему видно, сколько успели распаковать
    bin_dir = Path(env["PATH"])
    real_gzip = os.path.realpath(bin_dir / "gzip")
    tee = shutil.which("tee")
    if tee is None:
        pytest.skip("нет tee")
    (bin_dir / "tee").symlink_to(tee)
    (bin_dir / "gzip").unlink()
    (bin_dir / "gzip").write_text(f'#!/bin/sh\n{shlex.quote(real_gzip)} "$@" | tee -a "$LOG/unpacked"\n')
    (bin_dir / "gzip").chmod(0o755)
    script = shlex.quote(str(_installer(tmp_path, [_pub(key)])))
    code, out = _run(env, f"sh {script} once --panel {PANEL}", stdin=f"{TOKEN}\n".encode(),
                     extra={"DIST_SRC": str(src)})
    assert code != 0 and "архив коллектора поврежден" in out, out
    assert (log / "unpacked").stat().st_size < (1 << 20)
    assert _read(log / "agent") == ""
    assert list(Path(env["TMPDIR"]).iterdir()) == []
