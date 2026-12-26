"""Команда установки коллектора и from= для SSH-учетки.

- токен установки не попадает в аргументы процессов на сервере (их видит любой
  пользователь через ps): ни в команде из панели, ни внутри установщика;
- from= в authorized_keys по умолчанию - адреса панели из настроек коллектора,
  без них не подставляется, чужие символы не проходят.

Данные синтетические, адреса документационные.
"""

import base64
import hashlib
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from app.collector import dist, service
from tests.conftest import PW_VIEWER, elevate, login, make_asset, make_client
from tests.test_collector import PANEL, _connection, _enroll, _kv

TOKEN = "kse_SyntheticToken-0123456789_abcdefghijklmnopqrstu"
SHELL_OPS = {"&&", "||", "|", ";", "(", ")", "$(", "&"}


def _simple_commands(command: str) -> list[list[str]]:
    """Простые команды строки shell: слова между &&, |, ; и скобками $(...)."""
    lex = shlex.shlex(command, posix=True, punctuation_chars="&|;()")
    lex.whitespace_split = True
    out: list[list[str]] = [[]]
    for word in lex:
        if word in SHELL_OPS or set(word) <= set("&|;()"):
            out.append([])
        else:
            out[-1].append(word.removeprefix("$"))
    return [c for c in out if c]


@pytest.mark.parametrize("mode", ["ssh", "agent", "once", "probe"])
def test_install_command_token_not_in_argv(mode):
    command = service.install_command(PANEL, mode, TOKEN)
    assert "--token" not in command
    commands = _simple_commands(command)
    holders = [c for c in commands if any(TOKEN in w for w in c)]
    # токен есть ровно в одной команде - встроенном printf, который пишет его в pipe
    assert holders == [["printf", "%s\\n", TOKEN]], commands
    names = [c[0] for c in commands]
    assert "printf" in names and names[names.index("printf") + 1] == ("sh" if mode == "once" else "sudo")
    # подпись и SHA-256 проверяет установщик из своего каталога mktemp, каталог удаляется
    assert command.startswith(" d=$(mktemp -d) && curl ") and command.endswith('; rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')


# ---------------------------------------------------------------- установщик в shell
TOOLS = ("mktemp", "chmod", "rm", "cat", "cp", "uname", "id", "sed", "grep", "tr", "cut", "head", "awk",
         "hostname", "stat", "stty", "sleep", "openssl", "base64", "gzip", "sha256sum")
# ключ подписи песочницы: установщик с панели вшивает его как PANEL_KEYS
SANDBOX_KEY = base64.b64encode(bytes(range(32))).decode()

FAKE_CURL = r"""#!/bin/sh
# curl для теста: пишет аргументы и конфиг из stdin (-K -), сети не трогает.
# Панель отдает файлы из $DIST_SRC, релиз на GitHub - из $RELEASE_SRC
printf '%s\n' "curl $*" >>"$LOG/argv"
serve() {
	case "$1" in
	*/api/collector/install.sh) cp "$SCRIPT" "$2" ;;
	*/api/collector/hello) printf ok >"$2"; printf 200 ;;
	*/api/probe/enroll) printf 'node_token=%s\n' "$NODE_TOKEN" >"$2"; printf 200 ;;
	*/api/collector/enroll) printf 'agent_token=%s\n' "$AGENT_TOKEN" >"$2"; printf 200 ;;
	*/api/collector/manifest.txt) cp "$DIST_SRC/manifest.txt" "$2" 2>/dev/null ;;
	*/api/collector/manifest.sig) cp "$DIST_SRC/manifest.sig" "$2" 2>/dev/null ;;
	*/api/collector/signing.pub) cp "$DIST_SRC/signing.pub" "$2" 2>/dev/null ;;
	*/api/collector/download/*) cp "$DIST_SRC/kaskan-agent-linux-${1##*/}.gz" "$2" 2>/dev/null ;;
	*/releases/download/*) cp "$RELEASE_SRC/${1##*/}" "$2" 2>/dev/null ;;
	*) return 22 ;;
	esac
}
out=""
url=""
remote=0
while [ $# -gt 0 ]; do
	case "$1" in
	-K) if [ "$2" = - ]; then cat >>"$LOG/curl-config"; fi; shift 2 ;;
	-o) out=$2; shift 2 ;;
	-O) remote=1; shift ;;
	-w | --proto | --max-redirs | -X | -H | --data-binary | --retry | --max-filesize | --connect-timeout | \
		--speed-limit | --speed-time) shift 2 ;;
	-*) shift ;;
	*)
		if [ "$remote" = 1 ]; then serve "$1" "${1##*/}" || exit 22; remote=0; else url=$1; fi
		shift
		;;
	esac
done
[ -z "$url" ] || serve "$url" "$out" || exit 22
"""

FAKE_WGET = r"""#!/bin/sh
printf '%s\n' "wget $*" >>"$LOG/argv"
out=""
url=""
while [ $# -gt 0 ]; do
	case "$1" in
	--config=*) f=${1#--config=}; cat "$f" >>"$LOG/wget-config"; stat -c %a "$f" >>"$LOG/wget-config-mode"; shift ;;
	-O) out=$2; shift 2 ;;
	-*) shift ;;
	*) url=$1; shift ;;
	esac
done
[ "$out" != - ] || out=/dev/stdout
case "$url" in
*/api/collector/hello) printf ok >"$out" ;;
*) exit 8 ;;
esac
"""

# sh и sudo пишут свои аргументы и запускают настоящий /bin/sh
FAKE_SH = '#!/bin/sh\nprintf \'%s\\n\' "sh $*" >>"$LOG/argv"\nexec /bin/sh "$@"\n'
FAKE_SUDO = '#!/bin/sh\nprintf \'%s\\n\' "sudo $*" >>"$LOG/argv"\nexec "$@"\n'


def _sandbox(tmp_path: Path, with_curl: bool = True, with_wget: bool = False) -> tuple[dict, Path]:
    """Каталог bin только с нужными утилитами и обертками, которые пишут свои argv."""
    bin_dir, log, tmp = tmp_path / "bin", tmp_path / "log", tmp_path / "tmp"
    for d in (bin_dir, log, tmp):
        d.mkdir()
    for tool in TOOLS:
        path = shutil.which(tool)
        if path:
            (bin_dir / tool).symlink_to(path)
    fakes = {"sh": FAKE_SH, "sudo": FAKE_SUDO}
    if with_curl:
        fakes["curl"] = FAKE_CURL
    if with_wget:
        fakes["wget"] = FAKE_WGET
    for name, text in fakes.items():
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    # установщик, каким его отдает панель: файл из git без ключей не запускается
    script = tmp_path / "kaskan-install.sh"
    script.write_text(dist.render_installer([], [SANDBOX_KEY]))
    env = {"PATH": str(bin_dir), "LOG": str(log), "TMPDIR": str(tmp), "SCRIPT": str(script), "HOME": str(tmp_path)}
    return env, log


def _read(path: Path) -> str:
    return path.read_text() if path.exists() else ""


needs_sh = pytest.mark.skipif(not os.path.exists("/bin/sh") or shutil.which("mktemp") is None,
                              reason="нужен POSIX sh")


@needs_sh
def test_install_command_in_shell_keeps_token_out_of_argv(tmp_path):
    """Команда из панели как есть: токен доходит до панели только заголовком из stdin curl."""
    env, log = _sandbox(tmp_path)
    command = service.install_command(PANEL, "once", TOKEN)
    r = subprocess.run(["/bin/sh", "-c", command], env=env, stdin=subprocess.DEVNULL, capture_output=True,  # noqa: S603
                       timeout=60, check=False)
    err = r.stderr.decode()
    # hello прошел с токеном, дальше фальшивый curl не отдает манифест - установка останавливается
    assert "токен и адрес сервера приняты" in err and "не удалось скачать манифест" in err, err
    argv = _read(log / "argv")
    assert f"sh {env['TMPDIR']}" in argv and "/api/collector/hello" in argv, argv
    assert TOKEN not in argv, argv
    assert _read(log / "curl-config") == f'header = "Authorization: Bearer {TOKEN}"\n'
    # временных файлов не осталось: ни каталога команды, ни рабочего каталога установщика
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
def test_install_sudo_mode_keeps_token_out_of_argv(tmp_path):
    env, log = _sandbox(tmp_path)
    command = service.install_command(PANEL, "ssh", TOKEN)
    subprocess.run(["/bin/sh", "-c", command], env=env, stdin=subprocess.DEVNULL, capture_output=True,  # noqa: S603
                   timeout=60, check=False)
    argv = _read(log / "argv")
    assert "sudo sh " in argv and TOKEN not in argv, argv
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
def test_installer_wget_reads_token_from_private_file(tmp_path):
    env, log = _sandbox(tmp_path, with_curl=False, with_wget=True)
    script = shlex.quote(env["SCRIPT"])
    r = subprocess.run(["/bin/sh", "-c", f"printf '%s\\r\\n' {TOKEN} | sh {script} once --panel {PANEL}"],  # noqa: S603
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    err = r.stderr.decode()
    assert "токен и адрес сервера приняты" in err, err
    assert TOKEN not in _read(log / "argv")
    assert _read(log / "wget-config") == f"header = Authorization: Bearer {TOKEN}\n"
    assert _read(log / "wget-config-mode").strip() == "600"
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
def test_installer_refuses_busybox_wget(tmp_path):
    """Регрессия (ревью): wget из BusyBox не знает --max-redirect, --config и --content-on-error, и установка
    падала на «не удалось скачать» без причины. Теперь сразу понятный отказ, до запросов к панели."""
    env, log = _sandbox(tmp_path, with_curl=False, with_wget=True)
    busybox = '#!/bin/sh\nif [ "$1" = --help ]; then echo "BusyBox v1.36.1 multi-call binary."; exit 0; fi\n' \
              'printf \'%s\\n\' "wget $*" >>"$LOG/argv"\nexit 1\n'
    (tmp_path / "bin" / "wget").write_text(busybox)
    script = shlex.quote(env["SCRIPT"])
    r = subprocess.run(["/bin/sh", "-c", f"printf '%s\\n' {TOKEN} | sh {script} once --panel {PANEL}"],  # noqa: S603
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    err = r.stderr.decode()
    assert r.returncode != 0 and "wget из BusyBox" in err, err
    assert "/api/collector/" not in _read(log / "argv")


@needs_sh
def test_installer_requires_token(tmp_path):
    env, log = _sandbox(tmp_path)
    script = shlex.quote(env["SCRIPT"])
    r = subprocess.run(["/bin/sh", "-c", f"sh {script} once --panel {PANEL} </dev/null"],  # noqa: S603
                       env=env, capture_output=True, timeout=60, check=False)
    assert r.returncode != 0 and "нужен токен установки" in r.stderr.decode()
    assert "/api/collector/hello" not in _read(log / "argv")


# ---------------------------------------------------------------- команда, которая спрашивает токен
# Регрессия: вопрос токена шел через «;» без группировки, и цепочка get && ask && установка разваливалась:
# при ошибке curl или mktemp команда все равно ждала токен с выключенным эхом, потом запускала sudo sh на
# несуществующем файле; Ctrl-C на вопросе оставлял терминал без эха.
SHELLS = list(dict.fromkeys(os.path.realpath(s) for s in ("/bin/sh", shutil.which("bash"), shutil.which("dash"))
                             if s and os.path.exists(s)))
FAILING_CURL = '#!/bin/sh\nprintf \'%s\\n\' "curl $*" >>"$LOG/argv"\nexit 7\n'


def _ran_installer(argv: str) -> bool:
    """Запускался ли установщик: строки журнала оберток sh и sudo (у curl в аргументах тоже есть «.sh»)."""
    return any(line.startswith(("sh ", "sudo ")) for line in argv.splitlines())


def _prompt_run(tmp_path: Path, shell: str, stdin: bytes, mode: str = "ssh", curl_fails: bool = False,
                no_tmp: bool = False) -> tuple[subprocess.CompletedProcess, Path, dict]:
    env, log = _sandbox(tmp_path)
    if curl_fails:
        (tmp_path / "bin" / "curl").write_text(FAILING_CURL)
    if no_tmp:
        env["TMPDIR"] = str(tmp_path / "missing")
    command = service.prompt_install_command(PANEL, mode)
    r = subprocess.run([shell, "-c", command], env=env, input=stdin, capture_output=True,  # noqa: S603
                       timeout=60, check=False)
    return r, log, env


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("mode", ["once", "ssh"])
def test_prompt_command_installs_with_token_from_stdin(tmp_path, shell, mode):
    r, log, env = _prompt_run(tmp_path, shell, f"{TOKEN}\n".encode(), mode=mode)
    err = r.stderr.decode()
    assert "Kaskan token: " in err, err
    argv = _read(log / "argv")
    assert TOKEN not in argv, argv
    if mode == "once":
        # токен дошел до установщика: hello прошел с ним (дальше фальшивый curl не отдает манифест)
        assert "токен и адрес сервера приняты" in err, err
        assert _read(log / "curl-config") == f'header = "Authorization: Bearer {TOKEN}"\n'
    else:
        assert f"sudo sh {env['TMPDIR']}" in argv, argv
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("failure", ["curl", "mktemp"])
def test_prompt_command_stops_before_question_on_download_error(tmp_path, shell, failure):
    r, log, _ = _prompt_run(tmp_path, shell, f"{TOKEN}\n".encode(), curl_fails=failure == "curl",
                            no_tmp=failure == "mktemp")
    err = r.stderr.decode()
    assert r.returncode != 0
    # токен не спрошен (read не вызван), установщик и sudo не запускались
    assert "Kaskan token" not in err, err
    argv = _read(log / "argv")
    assert not _ran_installer(argv), argv
    assert ("curl " in argv) == (failure == "curl"), argv


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("stdin", [b"", b"\n"], ids=["eof", "empty"])
def test_prompt_command_without_token_does_not_run_installer(tmp_path, shell, stdin):
    r, log, env = _prompt_run(tmp_path, shell, stdin)
    assert r.returncode != 0 and "Kaskan token: " in r.stderr.decode()
    argv = _read(log / "argv")
    assert not _ran_installer(argv), argv
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
@pytest.mark.skipif(shutil.which("stty") is None, reason="нужен stty")
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("way", ["panel", "release"])
def test_prompt_command_restores_echo_on_interrupt(tmp_path, shell, way):
    """Ctrl-C на вопросе токена: эхо терминала возвращается, установщик не запускается.
    Регрессия (e2e 1.1.1): приглашение печаталось до stty -echo, и токен, вставленный сразу, был виден.
    Теперь эхо выключено уже к моменту, когда приглашение появилось."""
    import select
    import signal
    import termios
    import time

    env, log = _sandbox(tmp_path)
    if way == "release":
        env["RELEASE_SRC"] = str(_release(tmp_path))
        command = service.verified_prompt_install_command(PANEL, "ssh", RELEASE_DIR)
    else:
        command = service.prompt_install_command(PANEL, "ssh")
    master, slave = os.openpty()
    proc = subprocess.Popen([shell, "-c", command], env=env, stdin=slave, stdout=subprocess.DEVNULL,  # noqa: S603
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        err, deadline = b"", time.monotonic() + 30
        while b"Kaskan token: " not in err and time.monotonic() < deadline:
            if select.select([proc.stderr], [], [], 0.2)[0]:
                err += os.read(proc.stderr.fileno(), 4096)
        assert b"Kaskan token: " in err, err
        # эхо выключено до приглашения: проверка сразу, без ожидания
        assert not termios.tcgetattr(slave)[3] & termios.ECHO
        time.sleep(0.2)  # read уже ждет ввода
        os.killpg(proc.pid, signal.SIGINT)
        proc.wait(timeout=10)
        deadline = time.monotonic() + 5
        while not termios.tcgetattr(slave)[3] & termios.ECHO and time.monotonic() < deadline:
            time.sleep(0.05)
        assert termios.tcgetattr(slave)[3] & termios.ECHO, "эхо терминала не вернулось"
        assert proc.returncode != 0
        assert not _ran_installer(_read(log / "argv"))
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()
        os.close(master)
        os.close(slave)



# ---------------------------------------------------------------- неверный адрес панели и проверенный способ
# Регрессия (e2e 1.1.1): SPA панели отдает index.html с кодом 200 на любой путь, и команда с адресом
# https://host/kaskan скачивала HTML, спрашивала токен и запускала на нем sudo sh. Теперь до вопроса токена
# понятная ошибка, ни sh, ни sudo не запускаются.
RELEASE_DIR = "https://github.com/mihsergeev/Kaskan/releases/download/v0.11.0"
HTML = "<!doctype html><html><head><title>Kaskan</title></head><body></body></html>\n"


def _release(tmp_path: Path, script: str | None = None) -> Path:
    """Файлы релиза для фальшивого curl: установщик (как его отдает песочница) и SHA256SUMS с его строкой."""
    rel = tmp_path / "release"
    rel.mkdir(exist_ok=True)
    data = (script if script is not None else (tmp_path / "kaskan-install.sh").read_text()).encode()
    (rel / "kaskan-install.sh").write_bytes(data)
    (rel / "SHA256SUMS").write_text(f"{hashlib.sha256(data).hexdigest()}  kaskan-install.sh\n"
                                    f"{'0' * 64}  kaskan-install.ps1\n")
    return rel


def _commands(way: str) -> str:
    return {"inline": service.install_command(PANEL, "ssh", TOKEN),
            "prompt": service.prompt_install_command(PANEL, "ssh"),
            "verified": service.verified_install_command(PANEL, "ssh", TOKEN, RELEASE_DIR),
            "verified-prompt": service.verified_prompt_install_command(PANEL, "ssh", RELEASE_DIR)}[way]


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("way", ["inline", "prompt", "verified", "verified-prompt"])
def test_command_refuses_html_instead_of_installer(tmp_path, shell, way):
    env, log = _sandbox(tmp_path)
    Path(env["SCRIPT"]).write_text(HTML)
    env["RELEASE_SRC"] = str(_release(tmp_path, HTML))
    r = subprocess.run([shell, "-c", _commands(way)], env=env, input=f"{TOKEN}\n".encode(),  # noqa: S603
                       capture_output=True, timeout=60, check=False)
    err = r.stderr.decode()
    assert r.returncode != 0
    assert "did not return the installer script" in err, err
    assert "Kaskan token" not in err, err
    assert not _ran_installer(_read(log / "argv")), _read(log / "argv")
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@needs_sh
@pytest.mark.parametrize("shell", SHELLS)
def test_verified_prompt_command_installs_with_token_from_stdin(tmp_path, shell):
    """Проверенный способ без токена в команде: SHA256SUMS сверяется до вопроса, токен доходит до установщика
    через stdin, в аргументы процессов не попадает."""
    env, log = _sandbox(tmp_path)
    env["RELEASE_SRC"] = str(_release(tmp_path))
    command = service.verified_prompt_install_command(PANEL, "once", RELEASE_DIR)
    assert TOKEN not in command and "/api/collector/" not in command
    r = subprocess.run([shell, "-c", command], env=env, input=f"{TOKEN}\n".encode(),  # noqa: S603
                       capture_output=True, timeout=60, check=False)
    out, err = r.stdout.decode(), r.stderr.decode()
    assert "kaskan-install.sh: OK" in out and "Kaskan token: " in err, out + err
    assert "токен и адрес сервера приняты" in err, err
    argv = _read(log / "argv")
    assert TOKEN not in argv and "/api/collector/install.sh" not in argv, argv
    assert _read(log / "curl-config") == f'header = "Authorization: Bearer {TOKEN}"\n'
    assert list(Path(env["TMPDIR"]).iterdir()) == []


@pytest.mark.parametrize("way", ["inline", "verified"])
def test_commands_with_token_start_with_space(way):
    """Регрессия (e2e 1.1.1): у проверенной команды не было пробела в начале, и bash с HISTCONTROL=ignorespace
    (ignoreboth по умолчанию в Debian и Ubuntu) записывал ее вместе с токеном в историю."""
    command = _commands(way)
    assert TOKEN in command and command.startswith(" ") and not command.startswith("  ")


# ---------------------------------------------------------------- тайм-ауты загрузок установщика
# Регрессия (e2e 1.1.1): у curl и wget в установщике не было тайм-аутов, и verify или установка на зависшем
# соединении висели бесконечно. Теперь подключение до 20 с и обрыв, если 60 с нет данных (скорость < 1 КБ/с).
CURL_LIMITS = "--connect-timeout 20 --speed-limit 1024 --speed-time 60"


def _panel_lines(argv: str, tool: str) -> list[str]:
    return [line for line in argv.splitlines() if line.startswith(tool + " ") and "/api/collector/" in line]


@needs_sh
def test_installer_curl_has_timeouts(tmp_path):
    env, log = _sandbox(tmp_path)
    script = shlex.quote(env["SCRIPT"])
    r = subprocess.run(["/bin/sh", "-c", f"printf '%s\\n' {TOKEN} | sh {script} once --panel {PANEL}"],  # noqa: S603
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    lines = _panel_lines(_read(log / "argv"), "curl")
    # hello (POST) и манифест (GET): у обоих пределы
    assert any("/hello" in line for line in lines) and any("/manifest.txt" in line for line in lines), \
        lines + [r.stderr.decode()]
    assert all(CURL_LIMITS in line for line in lines), lines


@needs_sh
def test_installer_wget_has_timeouts(tmp_path):
    env, log = _sandbox(tmp_path, with_curl=False, with_wget=True)
    script = shlex.quote(env["SCRIPT"])
    r = subprocess.run(["/bin/sh", "-c", f"printf '%s\\n' {TOKEN} | sh {script} once --panel {PANEL}"],  # noqa: S603
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    lines = _panel_lines(_read(log / "argv"), "wget")
    hello = [line for line in lines if "/hello" in line]
    fetch = [line for line in lines if "/manifest.txt" in line]
    assert hello and fetch, lines + [r.stderr.decode()]
    for line in lines:
        assert "--connect-timeout=20" in line and "--read-timeout=60" in line and "--dns-timeout=20" in line, line
    # POST с токеном без повторов, скачивание - с ограниченным числом попыток (по умолчанию у wget 20)
    assert all("--tries=1" in line for line in hello) and all("--tries=3" in line for line in fetch), lines

# ---------------------------------------------------------------- from= для SSH
async def test_ssh_from_setting(app, admin):
    await elevate(admin)
    assert (await admin.get("/api/collector/info")).json()["ssh_from"] == ""
    r = await admin.put("/api/collector/ssh-from", json={"ssh_from": "203.0.113.7 198.51.100.0/24"})
    assert r.status_code == 200 and r.json()["ssh_from"] == "203.0.113.7,198.51.100.0/24"
    assert (await admin.get("/api/collector/info")).json()["ssh_from"] == "203.0.113.7,198.51.100.0/24"
    # кавычка закрыла бы from="..." и добавила свои опции ключа
    for bad in ('192.0.2.1",command="sh', "192.0.2.1 no-pty", "example.invalid"):
        r = await admin.put("/api/collector/ssh-from", json={"ssh_from": bad})
        assert r.status_code == 400 and r.json()["detail"] == "bad_from", bad
    assert (await admin.get("/api/collector/info")).json()["ssh_from"] == "203.0.113.7,198.51.100.0/24"
    assert (await admin.put("/api/collector/ssh-from", json={"ssh_from": ""})).json()["ssh_from"] == ""
    audit = (await admin.get("/api/audit")).json()
    assert sum(e["action"] == "collector_ssh_from" for e in audit) == 2

    await elevate(admin)
    await admin.post("/api/users", json={"username": "view", "role": "viewer", "password": PW_VIEWER})
    async with make_client(app) as v:
        await login(v, "view", PW_VIEWER)
        assert (await v.put("/api/collector/ssh-from", json={"ssh_from": "192.0.2.1"})).status_code == 403


async def test_ssh_from_default_in_authorized_keys(app, admin):
    a = await make_asset(admin)
    # адрес панели не задан: from= не добавляется
    created = await _connection(admin, a["id"], "ssh")
    assert created["connection"]["ssh_from"] == ""
    assert _kv((await _enroll(app, created["token"], "ssh")).text)["ssh_from"] == ""

    await admin.put("/api/collector/ssh-from", json={"ssh_from": "203.0.113.7"})
    b = await make_asset(admin, target="192.0.2.11")
    created = await _connection(admin, b["id"], "ssh")
    assert created["connection"]["ssh_from"] == "203.0.113.7"
    assert _kv((await _enroll(app, created["token"], "ssh")).text)["ssh_from"] == "203.0.113.7"

    # человек поправил подсказку: его значение важнее, пустая строка - без from=
    c = await make_asset(admin, target="192.0.2.12")
    created = await _connection(admin, c["id"], "ssh", ssh_from="192.0.2.200")
    assert created["connection"]["ssh_from"] == "192.0.2.200"
    d = await make_asset(admin, target="192.0.2.13")
    created = await _connection(admin, d["id"], "ssh", ssh_from="")
    assert created["connection"]["ssh_from"] == ""
    r = await admin.post(f"/api/assets/{d['id']}/connections",
                         json={"mode": "ssh", "panel_url": PANEL, "ssh_from": '192.0.2.1" ,command="sh'})
    assert r.json()["detail"] == "bad_from"
    # агенту from= не нужен
    created = await _connection(admin, d["id"], "agent")
    assert created["connection"]["ssh_from"] == ""


# ---------------------------------------------------------------- узлы нескольких панелей
# Установщик целиком: подпись, регистрация узла, файлы и unit. Пути установки перенесены в
# каталог теста, systemctl, id и chown - фальшивые (systemctl пишет вызовы и, как настоящий,
# ведет ссылки в multi-user.target.wants). Адреса панелей документационные.
PROBE_TOKEN = "kpe_SyntheticProbeToken-0123456789_abcdefghijk"
PANEL_A = "https://panel-a.example.invalid"
PANEL_B = "https://b.example.invalid:8443"
INST_A, INST_B = "panel-a-example-invalid", "b-example-invalid-8443"

FAKE_SYSTEMCTL = r"""#!/bin/sh
printf '%s\n' "$*" >>"$LOG/systemctl"
case "$1" in --version) echo "systemd 255 (255.4-1)"; exit 0 ;; esac
cmd=$1
shift
for a in "$@"; do
	case "$a" in -*) continue ;; esac
	case "$cmd" in
	enable) mkdir -p "$UNITS/multi-user.target.wants"; ln -sf "$UNITS/x" "$UNITS/multi-user.target.wants/$a" ;;
	disable) rm -f "$UNITS/multi-user.target.wants/$a" ;;
	esac
done
exit 0
"""
FAKE_ID = '#!/bin/sh\n[ "${1:-}" = -u ] && { echo 0; exit 0; }\nexit 1\n'


class ProbeBox:
    """Сервер узла в каталоге теста: /etc, /usr/local/libexec, /var/lib внутри root."""

    def __init__(self, tmp_path: Path):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from tests.test_collector_trust import _pub, make_dist  # тот модуль импортирует этот

        self.env, self.log = _sandbox(tmp_path)
        bin_dir = Path(self.env["PATH"])
        for tool in ("mv", "mkdir", "ln", "sort", "flock"):
            path = shutil.which(tool)
            if path:
                (bin_dir / tool).symlink_to(path)
        for name, text in {"systemctl": FAKE_SYSTEMCTL, "id": FAKE_ID, "chown": "#!/bin/sh\nexit 0\n"}.items():
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        root = tmp_path / "root"
        self.libexec, self.conf = root / "usr/local/libexec/kaskan", root / "etc/kaskan"
        self.units, self.state = root / "etc/systemd/system", root / "var/lib/kaskan"
        self.units.mkdir(parents=True)
        (root / "run/systemd/system").mkdir(parents=True)
        key = Ed25519PrivateKey.generate()
        text = dist.render_installer([_pub(key)])
        for old, new in (("LIBEXEC=/usr/local/libexec/kaskan\n", f"LIBEXEC={self.libexec}\n"),
                         ("AUDIT_HOME=/var/lib/kaskan-audit\n", f"AUDIT_HOME={root}/var/lib/kaskan-audit\n"),
                         ("SUDOERS=/etc/sudoers.d/kaskan-audit\n", f"SUDOERS={root}/etc/sudoers.d/kaskan-audit\n"),
                         ("CONF_DIR=/etc/kaskan\n", f"CONF_DIR={self.conf}\n"),
                         ("UNIT_DIR=/etc/systemd/system\n", f"UNIT_DIR={self.units}\n"),
                         ("STATE_DIR=/var/lib/kaskan\n", f"STATE_DIR={self.state}\n"),
                         ("[ -d /run/systemd/system ]", f"[ -d {root}/run/systemd/system ]")):
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        self.script = tmp_path / "kaskan-install.sh"
        self.script.write_text(text)
        # id -u здесь подменен (0), а файл установщика принадлежит пользователю теста: как после sudo
        self.env.update({"DIST_SRC": str(make_dist(tmp_path / "dist", key)), "UNITS": str(self.units),
                         "SUDO_UID": str(os.getuid())})

    def run(self, args: str, node_token: str = "", stdin: str = "", extra: dict | None = None) -> tuple[int, str]:
        r = subprocess.run(["/bin/sh", "-c", f"sh {shlex.quote(str(self.script))} {args}"],  # noqa: S603
                           env={**self.env, "NODE_TOKEN": node_token, **(extra or {})}, input=stdin.encode(),
                           capture_output=True, timeout=60, check=False)
        return r.returncode, r.stderr.decode() + r.stdout.decode()

    def install(self, panel: str, node_token: str, extra: str = "") -> str:
        code, out = self.run(f"probe --panel {panel} {extra}", node_token, f"{PROBE_TOKEN}\n")
        assert code == 0, out
        return out

    def calls(self, clear: bool = False) -> str:
        path = self.log / "systemctl"
        text = _read(path)
        if clear and path.exists():
            path.unlink()
        return text

    def conf_of(self, inst: str) -> Path:
        return self.conf / f"probe-{inst}.conf"

    def enabled(self) -> list[str]:
        wants = self.units / "multi-user.target.wants"
        return sorted(p.name for p in wants.iterdir()) if wants.exists() else []


@pytest.fixture
def probe_box(tmp_path):
    if not os.path.exists("/bin/sh") or shutil.which("mktemp") is None or shutil.which("openssl") is None:
        pytest.skip("нужен POSIX sh и openssl")
    return ProbeBox(tmp_path)


def _long_name(url: str) -> str:
    rest = url.split("://", 1)[1].lower()
    head = "".join(c if c.isalnum() else "-" for c in rest)
    while "--" in head:
        head = head.replace("--", "-")
    return head[:15].rstrip("-") + "-" + hashlib.sha256(rest.encode()).hexdigest()[:8]


LONG_PANEL = "https://a-very-long-panel-hostname.subdomain.example.invalid"


@pytest.mark.parametrize(("url", "name"), [
    (PANEL_A, INST_A),
    (PANEL_B, INST_B),
    ("https://Panel-A.Example.invalid/", INST_A),
    ("http://127.0.0.1:8000", "127-0-0-1-8000"),
    (LONG_PANEL, _long_name(LONG_PANEL)),
    (LONG_PANEL + "/x", _long_name(LONG_PANEL + "/x")),
])
def test_probe_instance_name_from_panel(probe_box, url, name):
    """Имя экземпляра из адреса панели: [a-z0-9-], до 24 знаков (пользователь kprobe-<имя>)."""
    assert len(name) <= 24
    code, out = probe_box.run(f"uninstall probe --panel {url}")
    assert code == 0 and f"узла проверки kaskan-probe@{name} на этом сервере нет" in out, out


def test_probe_uninstall_rejects_bad_names(probe_box):
    for args in ("uninstall probe --instance Bad_Name", "uninstall probe --instance -x",
                 f"uninstall probe --instance {'a' * 25}", "uninstall probe --panel ftp://example.invalid",
                 f"uninstall agent --panel {PANEL_A}"):
        code, out = probe_box.run(args)
        assert code != 0 and "ошибка" in out, (args, out)


def test_probe_nodes_of_several_panels(probe_box):
    box = probe_box
    out = box.install(PANEL_A, "kpn_NodeA1")
    assert f"kaskan-probe@{INST_A} запущен" in out and f"uninstall probe --panel {PANEL_A}" in out, out
    box.install(PANEL_B, "kpn_NodeB1", "--no-auto-update")
    for inst, panel, token, auto in ((INST_A, PANEL_A, "kpn_NodeA1", "true"), (INST_B, PANEL_B, "kpn_NodeB1", "false")):
        conf = box.conf_of(inst)
        assert conf.read_text() == f'{{"panel":"{panel}","token":"{token}","auto_update":{auto}}}\n'
        assert conf.stat().st_mode & 0o777 == 0o600
    assert box.conf.stat().st_mode & 0o777 == 0o700
    # шаблон службы: свой конфиг и свой временный пользователь у каждого экземпляра, прежние ограничения
    unit = (box.units / "kaskan-probe@.service").read_text()
    for line in (f"LoadCredential=probe.conf:{box.conf}/probe-%i.conf",
                 f"ExecStart={box.libexec}/kaskan-agent probe --config %d/probe.conf",
                 "DynamicUser=yes", "User=kprobe-%i", "CapabilityBoundingSet=", "AmbientCapabilities=",
                 "NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateUsers=yes",
                 "IPAddressDeny=link-local multicast",
                 "SystemCallFilter=~@privileged", "WantedBy=multi-user.target"):
        assert f"\n{line}\n" in unit, line
    assert not (box.units / "kaskan-probe.service").exists()
    # один таймер обновления на все узлы: панели всех конфигов по очереди
    upd = (box.units / "kaskan-probe-update.service").read_text()
    assert f"ExecStart={box.libexec}/kaskan-agent update --auto --config-glob {box.conf}/probe*.conf\n" in upd
    assert f"ConditionPathExistsGlob={box.conf}/probe*.conf\n" in upd
    assert f"ReadWritePaths={box.libexec} {box.state}\n" in upd and "CapabilityBoundingSet=\n" in upd
    assert (box.units / "kaskan-probe-update.timer").exists()
    assert not (box.units / "kaskan-agent-update.service").exists()
    assert box.enabled() == sorted([f"kaskan-probe@{INST_A}.service", f"kaskan-probe@{INST_B}.service",
                                    "kaskan-probe-update.timer"])
    calls = box.calls(clear=True)
    assert f"restart kaskan-probe@{INST_A}.service" in calls and f"restart kaskan-probe@{INST_B}.service" in calls

    # переустановка для панели A: меняется только ее экземпляр. Самообновление выключено у узла B -
    # выключено и у нового A (бинарник общий)
    before_b = box.conf_of(INST_B).read_bytes()
    out = box.install(PANEL_A, "kpn_NodeA2")
    assert "самообновление узлов выключено" in out, out
    assert box.conf_of(INST_A).read_text() == f'{{"panel":"{PANEL_A}","token":"kpn_NodeA2","auto_update":false}}\n'
    assert box.conf_of(INST_B).read_bytes() == before_b
    calls = box.calls()
    assert f"restart kaskan-probe@{INST_A}.service" in calls and INST_B not in calls, calls
    # общий бинарник и установщик рядом
    assert (box.libexec / "kaskan-agent").exists() and (box.libexec / "kaskan-install.sh").exists()


def test_probe_uninstall_one_then_last(probe_box):
    box = probe_box
    box.install(PANEL_A, "kpn_NodeA1")
    box.install(PANEL_B, "kpn_NodeB1")
    box.calls(clear=True)
    code, out = box.run(f"uninstall probe --panel {PANEL_A}")
    assert code == 0 and f"kaskan-probe@{INST_A} удален" in out, out
    assert f"disable --now kaskan-probe@{INST_A}.service" in box.calls() and INST_B not in box.calls()
    assert not box.conf_of(INST_A).exists() and box.conf_of(INST_B).exists()
    # узел B остался: шаблон, таймер обновления и бинарник на месте
    for f in ("kaskan-probe@.service", "kaskan-probe-update.service", "kaskan-probe-update.timer"):
        assert (box.units / f).exists(), f
    assert (box.libexec / "kaskan-agent").exists()
    assert box.enabled() == sorted([f"kaskan-probe@{INST_B}.service", "kaskan-probe-update.timer"])
    # последний узел - по имени экземпляра: уходит все
    code, out = box.run(f"uninstall probe --instance {INST_B}")
    assert code == 0 and "коллектор удален полностью" in out, out
    assert not box.conf.exists() and not box.state.exists() and not box.libexec.exists()
    assert sorted(p.name for p in box.units.iterdir() if p.is_file()) == []
    assert box.enabled() == []


def test_probe_uninstall_all_keeps_agent(probe_box):
    box = probe_box
    box.install(PANEL_A, "kpn_NodeA1")
    box.install(PANEL_B, "kpn_NodeB1")
    # на сервере и агент: его службу, конфиг и общий бинарник удаление узлов не трогает
    (box.units / "kaskan-agent.service").write_text("[Service]\n")
    (box.conf / "agent.conf").write_text("{}\n")
    code, out = box.run("uninstall probe")
    assert code == 0 and f"kaskan-probe@{INST_A} удален" in out and f"kaskan-probe@{INST_B} удален" in out, out
    assert sorted(p.name for p in box.conf.iterdir()) == ["agent.conf"]
    assert sorted(p.name for p in box.units.iterdir() if p.is_file()) == ["kaskan-agent.service"]
    assert (box.libexec / "kaskan-agent").exists() and box.state.exists()
    assert box.enabled() == []


def test_agent_install_lock_file_release_stamp_and_size_limit(probe_box):
    """Агент: служба заранее создает файл замка сбора (/run в службе только для чтения), рядом с
    бинарником - хэш и дата выпуска сборки из подписанного манифеста (анти-откат пересборок),
    curl качает с пределом размера выше предела самообновления (160 МиБ)."""
    from tests.test_collector_trust import AGENT

    box = probe_box
    code, out = box.run(f"agent --panel {PANEL_A}", stdin=f"{TOKEN}\n",
                        extra={"AGENT_TOKEN": "ksa_SyntheticAgentToken-0123456789"})
    assert code == 0, out
    unit = (box.units / "kaskan-agent.service").read_text()
    pre = "ExecStartPre=-+/bin/sh -c 'umask 077 && : >>/run/kaskan-agent.lock'\n"
    assert pre in unit and unit.index(pre) < unit.index("ExecStart=")
    # писать служба может только в свой каталог состояния (память SBOM), остальное только для чтения
    for line in ("ProtectSystem=strict", "StateDirectory=kaskan/agent", "StateDirectoryMode=0700"):
        assert f"\n{line}\n" in unit, line
    assert "ReadWritePaths=" not in unit
    stamp = (box.libexec / "released").read_text()
    assert stamp == f"sha256 {hashlib.sha256(AGENT).hexdigest()}\nreleased 2026-11-23T10:00:00Z\n"
    fetches = [line for line in _read(box.log / "argv").splitlines()
               if line.startswith("curl ") and " -o " in line and "-X POST" not in line]
    assert fetches and all(" --max-filesize 209715200 " in line for line in fetches), fetches
    assert any("/api/collector/download/" in line for line in fetches)


def _legacy(box: ProbeBox, panel: str, token: str) -> None:
    """Одиночный узел, как его ставил прежний установщик."""
    box.conf.mkdir(parents=True, exist_ok=True)
    (box.units / "kaskan-probe.service").write_text(
        f"[Service]\nLoadCredential=probe.conf:{box.conf}/probe.conf\nExecStart=/x probe --config %d/probe.conf\n")
    (box.units / "kaskan-probe-update.service").write_text(
        f"[Service]\nExecStart=/x update --auto --config {box.conf}/probe.conf\n")
    (box.units / "kaskan-probe-update.timer").write_text("[Timer]\n")
    legacy = box.conf / "probe.conf"
    legacy.write_text(f'{{"panel":"{panel}","token":"{token}","auto_update":true}}\n')
    legacy.chmod(0o600)
    wants = box.units / "multi-user.target.wants"
    wants.mkdir()
    (wants / "kaskan-probe.service").symlink_to(box.units / "kaskan-probe.service")


def test_probe_migrates_single_node_of_other_panel(probe_box):
    box = probe_box
    _legacy(box, PANEL_B, "kpn_OldNodeB")
    out = box.install(PANEL_A, "kpn_NodeA1")
    assert f"переведен в kaskan-probe@{INST_B} (токен тот же)" in out, out
    # прежний узел продолжает работать экземпляром со своим токеном, старые unit удалены
    assert box.conf_of(INST_B).read_text() == f'{{"panel":"{PANEL_B}","token":"kpn_OldNodeB","auto_update":true}}\n'
    assert box.conf_of(INST_B).stat().st_mode & 0o777 == 0o600
    assert not (box.conf / "probe.conf").exists() and not (box.units / "kaskan-probe.service").exists()
    calls = box.calls()
    assert "disable --now kaskan-probe.service" in calls and f"enable --now kaskan-probe@{INST_B}.service" in calls
    assert box.enabled() == sorted([f"kaskan-probe@{INST_A}.service", f"kaskan-probe@{INST_B}.service",
                                    "kaskan-probe-update.timer"])
    assert "--config-glob" in (box.units / "kaskan-probe-update.service").read_text()


def test_probe_replaces_single_node_of_same_panel(probe_box):
    box = probe_box
    _legacy(box, PANEL_A + "/", "kpn_OldNodeA")
    out = box.install(PANEL_A, "kpn_NodeA1")
    assert f"заменен на kaskan-probe@{INST_A}" in out, out
    assert sorted(p.name for p in box.conf.iterdir()) == [f"probe-{INST_A}.conf"]
    assert "kpn_NodeA1" in box.conf_of(INST_A).read_text()
    assert box.enabled() == sorted([f"kaskan-probe@{INST_A}.service", "kaskan-probe-update.timer"])


def test_probe_uninstall_panel_removes_its_single_node(probe_box):
    """Команда удаления из панели снимает и прежний одиночный узел этой панели, чужой - нет."""
    box = probe_box
    _legacy(box, PANEL_B, "kpn_OldNodeB")
    code, out = box.run(f"uninstall probe --panel {PANEL_A}")
    assert code == 0 and (box.conf / "probe.conf").exists() and (box.units / "kaskan-probe.service").exists(), out
    code, out = box.run(f"uninstall probe --panel {PANEL_B}")
    assert code == 0 and "узел проверки kaskan-probe удален" in out, out
    assert not box.conf.exists() and not (box.units / "kaskan-probe.service").exists()
    assert not (box.units / "kaskan-probe-update.timer").exists()


def test_installer_keeps_no_foreign_copy_when_run_from_stdin(probe_box, tmp_path):
    """Регрессия: при запуске через stdin (curl ... | sudo sh -s) в $0 - имя оболочки, и «sh» из текущего
    каталога (чужой файл, даже с меткой установщика) копировался в libexec как скрипт удаления, который потом
    запускает root. Теперь копия - только файла установщика с меткой и безопасными владельцем и правами."""
    box = probe_box
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    (cwd / "sh").write_text("#!/bin/sh\n# kaskan-install-marker 1\necho foreign\n")
    # argv[0] - «sh», как у curl ... | sudo sh -s: это и есть $0 установщика; запускается /bin/sh (executable)
    argv = ["sh", "-s", "--", "agent", "--panel", PANEL_A, "--token", TOKEN]
    with box.script.open("rb") as script:
        r = subprocess.run(argv, executable="/bin/sh", stdin=script, cwd=cwd,  # noqa: S603
                           capture_output=True, timeout=60, check=False,
                           env={**box.env, "AGENT_TOKEN": "ksa_SyntheticAgentToken-0123456789"})
    out = r.stderr.decode() + r.stdout.decode()
    assert r.returncode == 0, out
    assert (box.libexec / "kaskan-agent").exists() and not (box.libexec / "kaskan-install.sh").exists(), out
    # файл установщика, доступный на запись всем, тоже не копируется
    box.script.chmod(0o666)
    code, out = box.run(f"agent --panel {PANEL_A}", stdin=f"{TOKEN}\n",
                        extra={"AGENT_TOKEN": "ksa_SyntheticAgentToken-0123456789"})
    assert code == 0 and not (box.libexec / "kaskan-install.sh").exists(), out
    box.script.chmod(0o644)
    code, out = box.run(f"agent --panel {PANEL_A}", stdin=f"{TOKEN}\n",
                        extra={"AGENT_TOKEN": "ksa_SyntheticAgentToken-0123456789"})
    assert code == 0 and (box.libexec / "kaskan-install.sh").read_bytes() == box.script.read_bytes(), out


@needs_sh
def test_installer_wget_download_is_size_limited():
    """Ветка wget (curl нет): ответ панели не больше предела. Раньше скачивание шло без предела и могло
    забить $TMPDIR; теперь лишний байт - отказ, а тело ответа с ошибкой (причина отказа POST) сохраняется."""
    text = (Path(dist.__file__).parent / "install.sh").read_text(encoding="utf-8")
    start = text.index("wget_limited() {")
    func = text[start:text.index("\n}\n", start) + 3]
    script = (
        'say() { echo "say: $*" >&2; }\n' + func +
        'd=$(mktemp -d)\n'
        'wget() { head -c 100 /dev/zero; }\n'
        'wget_limited 99 "$d/a" -q URL; echo "over $? $(stat -c %s "$d/a")"\n'
        'wget_limited 100 "$d/b" -q URL; echo "exact $? $(stat -c %s "$d/b")"\n'
        'wget() { printf denied; return 8; }\n'
        'wget_limited 100 "$d/c" -q URL; echo "error $? $(cat "$d/c")"\n'
        'ls -A "$d" | tr "\\n" " "; rm -rf "$d"\n'
    )
    r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    assert r.stdout.splitlines() == ["over 1 0", "exact 0 100", "error 1 denied", "a b c "], r.stdout + r.stderr
    assert "say: ответ панели больше 99 байт" in r.stderr
