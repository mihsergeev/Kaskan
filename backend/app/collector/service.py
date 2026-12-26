"""Подключения серверов: токены, установка, расписание сбора, ключ SSH панели.

Граница доступа:
- токен установки (kse_) одноразовый, живет collector_enroll_minutes и
  годится только для своего подключения и режима;
- токен агента (ksa_) годится только на отчет и вопрос «пора ли собирать»;
- помощник в кластере (mode=cluster) регистрируется так же, но под живет без
  постоянного диска и после перезапуска регистрируется заново. Поэтому его токен
  установки после первой регистрации не гаснет, а привязывается к UID kube-system
  этого кластера: повторно им зарегистрируется только тот же кластер (и с адресов
  подключения при KASKAN_COLLECTOR_IPS=auto), а каждая регистрация выдает новый
  токен агента и гасит прежний. С адреса не из подключения повторная регистрация
  проходит, только пока прежний под молчит (cluster_quiet): токен из Secret кластера
  не дает перехватить живое подключение;
- незапрошенный отчет агента или помощника - не чаще раза в MIN_REPORT_MINUTES;
- ключ SSH панели на сервере ограничен принудительной командой сбора
  (restrict,command=...), поэтому его утечка не дает shell.
"""

import hashlib
import ipaddress
import re
import secrets
from datetime import datetime, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app import secretbox
from app.config import get_settings
from app.models import AppSetting, HostConnection, Job
from app.sessions import utcnow

ENROLL_PREFIX = "kse_"
AGENT_PREFIX = "ksa_"
SSH_KEY_SETTING = "collector_ssh_key"
SSH_KEY_CONTEXT = "setting.ssh_private_key"
SSH_PUB_SETTING = "collector_ssh_pub"
INSTALL_PATH = "/usr/local/libexec/kaskan/kaskan-install.sh"
HOST_KEY = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,1100}={0,2}$")


class ConnectionError_(ValueError):  # noqa: N801 - не путать со встроенным ConnectionError
    pass


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


# ---------------------------------------------------------------- ключ SSH панели
async def ssh_keypair(db: AsyncSession) -> tuple[str, str]:
    """Ключ ed25519, которым сканер ходит на серверы. Создается один раз (без commit)."""
    priv = await db.get(AppSetting, SSH_KEY_SETTING)
    pub = await db.get(AppSetting, SSH_PUB_SETTING)
    if priv is not None and pub is not None and priv.value and pub.value:
        return secretbox.unseal(priv.value, SSH_KEY_CONTEXT), pub.value
    key = Ed25519PrivateKey.generate()
    priv_text = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                  serialization.NoEncryption()).decode()
    pub_text = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                             serialization.PublicFormat.OpenSSH).decode() + " kaskan-panel"
    for k, v in ((SSH_KEY_SETTING, secretbox.seal(priv_text, SSH_KEY_CONTEXT)), (SSH_PUB_SETTING, pub_text)):
        # при гонке двух запросов остается ключ того, кто вставил первым
        await db.execute(insert(AppSetting).values(key=k, value=v).on_conflict_do_nothing())
    priv = await db.get(AppSetting, SSH_KEY_SETTING, populate_existing=True)
    pub = await db.get(AppSetting, SSH_PUB_SETTING, populate_existing=True)
    return secretbox.unseal(priv.value, SSH_KEY_CONTEXT), pub.value


async def ssh_public_key(db: AsyncSession) -> str:
    return (await ssh_keypair(db))[1]


# Адреса, с которых сканер панели ходит на серверы по SSH (from= в authorized_keys
# по умолчанию). Задает админ: сама панель свой внешний адрес надежно не знает
# (NAT, прокси, несколько выходов), а неверный from= ломает подключение.
SSH_FROM_SETTING = "collector_ssh_from"


async def panel_ssh_from(db: AsyncSession) -> str:
    row = await db.get(AppSetting, SSH_FROM_SETTING)
    return row.value if row is not None else ""


async def set_panel_ssh_from(db: AsyncSession, raw: str) -> str:
    """Сохраняет адреса (без commit). Пусто - from= по умолчанию не подставляется."""
    value = normalize_from(raw)
    stmt = insert(AppSetting).values(key=SSH_FROM_SETTING, value=value)
    await db.execute(stmt.on_conflict_do_update(index_elements=[AppSetting.key], set_={"value": value}))
    return value


# ---------------------------------------------------------------- проверка параметров
def normalize_from(raw: str) -> str:
    """Список адресов и подсетей для from= в authorized_keys."""
    items = []
    for part in raw.replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ConnectionError_("bad_from") from None
        items.append(str(net.network_address) if net.num_addresses == 1 else str(net))
    if len(items) > 10:
        raise ConnectionError_("bad_from")
    return ",".join(items)


MAX_SOURCES = 16


def normalize_sources(raw: str) -> str:
    """Адреса сервера для путей коллектора: IP или подсети не шире /16 (IPv6 - /48)."""
    items: list[str] = []
    for part in raw.replace(" ", ",").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ConnectionError_("bad_sources") from None
        if net.prefixlen < (16 if net.version == 4 else 48):
            raise ConnectionError_("bad_sources")
        text = str(net.network_address) if net.num_addresses == 1 else str(net)
        if text not in items:
            items.append(text)
    if len(items) > MAX_SOURCES:
        raise ConnectionError_("bad_sources")
    return ", ".join(items)


def source_allowed(conn: HostConnection, ip: str, static: str = "", mode: str = "any") -> bool:
    """Можно ли этому адресу ходить в пути коллектора от имени подключения."""
    if mode != "auto":
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for part in f"{static},{conn.source_ips}".replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if addr in ipaddress.ip_network(part, strict=False):
                return True
        except ValueError:
            continue
    return False


async def default_sources(target: str) -> str:
    """Адрес сервера по умолчанию: сам IP цели или адреса, в которые резолвится имя."""
    from app import verify

    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    try:
        ips = await verify.resolve(target)
    except Exception:  # noqa: BLE001 - нет DNS - адрес укажут вручную
        return ""
    return ", ".join(dict.fromkeys(str(ip) for ip in ips))[:1000]


_PANEL_URL = re.compile(r"https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?")
_PANEL_URL_LOCAL = re.compile(r"http://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?/?")


def panel_url_ok(url: str) -> bool:
    """Адрес панели для команд установки: имя или IPv4, IPv6 только в квадратных скобках, порт и путь без
    знаков, особых для shell и PowerShell. Скобки - только вокруг IPv6: «[» в другом месте была бы маской."""
    return bool(_PANEL_URL.fullmatch(url) or _PANEL_URL_LOCAL.fullmatch(url))


def _sq(value: str) -> str:
    """Значение в одинарных кавычках shell: внутри них ни маски ([, *, ?), ни ~, ни $ не раскрываются."""
    return "'" + value.replace("'", "'\\''") + "'"


# Скачанный файл должен быть скриптом (#! в начале). SPA панели отдает index.html с кодом 200 на любой путь, и при
# неверном пути в адресе панели (https://host/kaskan вместо https://host) curl скачивал HTML, команда спрашивала
# токен и запускала sudo sh на HTML. Теперь понятная ошибка до вопроса токена и без sudo. Текст по-английски, как
# и вопрос токена: команда одна для обоих языков интерфейса, а ASCII читается при любой локали сервера. В тексте
# нет «!»: интерактивный bash раскрывает его как подстановку из истории
_NOT_SCRIPT = "kaskan: the panel address did not return the installer script, check the address (no extra path)"


def _check_script(path: str) -> str:
    return f"{{ head -c2 {path} | grep -q '^#!' || {{ echo {_sq(_NOT_SCRIPT)} >&2; false; }}; }}"


# Токен читается целиком внутри $(...): это одно звено цепочки &&, поэтому ошибка mktemp, curl или проверки
# скрипта не доходит до вопроса, а пустой или прерванный ввод - до sudo. Подоболочка возвращает эхо и при
# неудачном read, и по Ctrl-C (ловушка INT), а ловушка не остается в shell пользователя (bash и dash одинаково).
# Эхо выключается до приглашения: токен, вставленный сразу (или заранее, вместе с командой), иначе успевал
# отобразиться между приглашением и stty
_ASK = ("t=$(trap '[ -t 0 ] && stty echo; echo >&2; exit 130' INT; [ -t 0 ] && stty -echo; "
              "printf 'Kaskan token: ' >&2; IFS= read -r t; rc=$?; [ -t 0 ] && stty echo; echo >&2; "
              "[ \"$rc\" -eq 0 ] && printf '%s' \"$t\") && [ -n \"$t\" ]")


def _panel_get(base: str) -> str:
    """Скачать установщик с панели в свой каталог mktemp (файл в общем каталоге мог бы заранее создать другой
    пользователь) и проверить, что это скрипт."""
    proto = "--proto =https " if base.startswith("https://") else ""
    return (f'd=$(mktemp -d) && curl -fsSL {proto}{_sq(base + "/api/collector/install.sh")} -o "$d/kaskan-install.sh"'
            " && " + _check_script('"$d/kaskan-install.sh"'))


def install_command(panel_url: str, mode: str, token: str) -> str:
    base = panel_url.rstrip("/")
    get = _panel_get(base)
    run = "sh" if mode == "once" else "sudo sh"
    # токен идет установщику через stdin: аргументы процессов (ps, /proc/<pid>/cmdline)
    # видит любой пользователь сервера. printf - встроенная команда shell, отдельного
    # процесса с токеном в аргументах нет. Код возврата - установщика, а не rm: иначе
    # упавшая установка выглядела бы успешной
    # пробел в начале: bash с HISTCONTROL=ignorespace или ignoreboth (по умолчанию в Debian и Ubuntu) не
    # пишет команду с токеном в историю. Где это не так, есть prompt_install_command
    return (f" {get} && printf '%s\\n' {token} | {run} \"$d/kaskan-install.sh\" {mode} --panel {_sq(base)}; "
            "rc=$?; rm -rf \"$d\"; [ \"$rc\" -eq 0 ]")


def prompt_install_command(panel_url: str, mode: str) -> str:
    """Та же установка без токена в команде: shell спрашивает токен и не показывает ввод, в историю
    shell попадает только сама команда. Токен вставляют отдельно, после запуска. stty - только если
    stdin терминал (команда без терминала, из скрипта, читает токен из stdin как есть)."""
    base = panel_url.rstrip("/")
    get = _panel_get(base)
    run = "sh" if mode == "once" else "sudo sh"
    return (f"{get} && {_ASK} && printf '%s\\n' \"$t\" | {run} \"$d/kaskan-install.sh\" {mode} "
            f"--panel {_sq(base)}; rc=$?; unset t; rm -rf \"$d\"; [ \"$rc\" -eq 0 ]")


def windows_install_command(panel_url: str, token: str, legacy_sha256: str = "") -> str:
    """Установка агента Windows одной командой PowerShell от администратора, на всех версиях от Server 2008 R2
    SP1 (PowerShell 2.0) до Windows 11 и Server 2025: install.ps1 с панели сам выбирает путь по версии Windows.
    Как у Linux, токен в команде: одноразовый и с коротким сроком. Он идет скрипту через KASKAN_TOKEN, скрипт
    сразу удаляет переменную и в конце убирает строки с токеном из истории PSReadLine; последняя команда
    удаляет переменную, если скрипт не загрузился. Без Invoke-RestMethod (его нет в PowerShell 2.0); TLS 1.2
    (3072) включается явно: в Windows PowerShell 5.1 на Server 2016 и в .NET 3.5.1 по умолчанию его нет. Панель
    отдает скрипт с BOM, [scriptblock]::Create его не принимает - BOM срезается. legacy_sha256 - SHA-256
    kaskan-agent.exe для Server 2008 R2 SP1 - 2012 R2: Ed25519 без BigInteger в PowerShell 2.0 не проверить."""
    base = panel_url.rstrip("/")
    # в одинарных кавычках PowerShell особый знак только ': адрес (panel_url_ok) и токен его не содержат
    if "'" in base or "'" in token or not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ValueError("bad_command_value")
    legacy = f" -LegacySha256 '{legacy_sha256}'" if re.fullmatch(r"[0-9a-f]{64}", legacy_sha256) else ""
    return (f"$env:KASKAN_TOKEN='{token}'; "
            "[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; "
            "& ([scriptblock]::Create((New-Object Net.WebClient).DownloadString("
            f"'{base}/api/collector/install.ps1').TrimStart([char]0xFEFF))) -Panel '{base}'{legacy}; "
            "$env:KASKAN_TOKEN=$null")


def _release_get(release_dir: str) -> str:
    return (f"curl -fsSL --proto =https -O {release_dir}/kaskan-install.sh -O {release_dir}/SHA256SUMS"
            # в SHA256SUMS есть и установщик для Windows: проверяем только свою строку (sha256sum -c всего
            # списка падает на нескачанном файле, а --ignore-missing нет в busybox); нет строки - grep остановит
            " && grep ' kaskan-install.sh$' SHA256SUMS > kaskan-install.sh.sha256"
            " && sha256sum -c kaskan-install.sh.sha256 && " + _check_script("kaskan-install.sh"))


def verified_install_command(panel_url: str, mode: str, token: str, release_dir: str) -> str:
    """Проверенный способ: установщик и SHA256SUMS из релиза на GitHub, а не с панели.
    Ключи подписи вшиты в установщик релиза, ключ панели он не принимает. Пробел в начале - как у
    install_command: bash с HISTCONTROL=ignorespace или ignoreboth не пишет команду с токеном в историю."""
    base = panel_url.rstrip("/")
    run = "sh" if mode == "once" else "sudo sh"
    return (f' d=$(mktemp -d) && (cd "$d" && {_release_get(release_dir)} && printf \'%s\\n\' {token} | {run} '
            f'kaskan-install.sh {mode} --panel {_sq(base)}); rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')


def verified_prompt_install_command(panel_url: str, mode: str, release_dir: str) -> str:
    """Проверенный способ без токена в команде: токен спрашивается после сверки SHA256SUMS, как у
    prompt_install_command."""
    base = panel_url.rstrip("/")
    run = "sh" if mode == "once" else "sudo sh"
    return (f'd=$(mktemp -d) && (cd "$d" && {_release_get(release_dir)} && {_ASK} && printf \'%s\\n\' "$t" | '
            f'{run} kaskan-install.sh {mode} --panel {_sq(base)}); rc=$?; rm -rf "$d"; [ "$rc" -eq 0 ]')


def uninstall_command(mode: str, panel_url: str = "") -> str:
    """Команда удаления на сервере. Узел проверки - только узел этой панели: на одном сервере
    могут стоять узлы нескольких панелей (kaskan-probe@<имя>), `uninstall probe` без --panel
    удалил бы все. Адрес панели неизвестен - команды нет."""
    if mode == "cluster":
        from app import k8s_push

        return k8s_push.uninstall_command()
    if mode == "probe":
        base = panel_url.rstrip("/")
        return f"sudo sh {INSTALL_PATH} uninstall probe --panel {_sq(base)}" if panel_url_ok(base) else ""
    return f"sudo sh {INSTALL_PATH} uninstall {mode}" if mode in ("ssh", "agent") else ""


# ---------------------------------------------------------------- токены
async def issue_enroll_token(conn: HostConnection) -> str:
    token = new_token(ENROLL_PREFIX)
    conn.enroll_token_hash = token_hash(token)
    conn.enroll_expires_at = utcnow() + timedelta(minutes=get_settings().collector_enroll_minutes)
    return token


async def by_enroll_token(db: AsyncSession, token: str, *, lock: bool = True) -> HostConnection | None:
    """lock=False - только проверка токена (до загрузки тела): строка не блокируется."""
    if not token.startswith(ENROLL_PREFIX) or len(token) > 100:
        return None
    q = select(HostConnection).where(HostConnection.enroll_token_hash == token_hash(token))
    conn = await db.scalar(q.with_for_update() if lock else q)
    if conn is None or conn.status not in ("pending", "active"):
        return None
    if conn.mode == "cluster" and conn.status == "active" and conn.cluster_uid:
        return conn  # привязан к кластеру при первой регистрации: срок не действует (см. enroll)
    if conn.enroll_expires_at is None or conn.enroll_expires_at < utcnow():
        return None
    return conn


async def by_agent_token(db: AsyncSession, token: str, *, lock: bool = True) -> HostConnection | None:
    if not token.startswith(AGENT_PREFIX) or len(token) > 100:
        return None
    q = select(HostConnection).where(HostConnection.agent_token_hash == token_hash(token))
    conn = await db.scalar(q.with_for_update() if lock else q)
    if conn is None or conn.mode not in ("agent", "cluster") or conn.status != "active":
        return None
    return conn


def clean_host_keys(keys: object) -> list[str]:
    out: list[str] = []
    if not isinstance(keys, list):  # установщик шлет список; прочее - недоверенный мусор
        return out
    for k in keys[:5]:
        if isinstance(k, str) and HOST_KEY.match(k.strip()):
            out.append(k.strip())
    return out


def clean_hostname(value: object) -> str:
    """Имя сервера от установщика или агента - недоверенный ввод: без управляющих и
    bidi-символов (подмена имени в интерфейсе и выгрузках), не длиннее 255."""
    return "".join(ch for ch in str(value or "") if ch.isprintable())[:255]


async def enroll(db: AsyncSession, conn: HostConnection, body: dict, remote_ip: str) -> dict[str, str]:
    """Установщик сообщил о себе. Без commit. Возвращает ответ key=value."""
    mode = body.get("mode")
    if mode != conn.mode or mode not in ("ssh", "agent", "cluster"):
        raise ConnectionError_("wrong_mode")
    now = utcnow()
    if mode == "cluster":
        return _enroll_cluster(conn, body, remote_ip, now)
    conn.hostname = clean_hostname(body.get("hostname"))
    conn.remote_ip = remote_ip[:64]
    conn.last_seen_at = conn.installed_at = now
    conn.enroll_token_hash, conn.enroll_expires_at = None, None
    conn.status, conn.last_error = "active", ""
    answer = {"mode": mode, "connection": str(conn.id)}
    if mode == "ssh":
        keys = clean_host_keys(body.get("host_keys") or [])
        if not keys:
            raise ConnectionError_("no_host_keys")
        conn.host_keys = keys
        conn.expires_at = now + timedelta(minutes=conn.ttl_minutes) if conn.ttl_minutes else None
        answer.update(ssh_key=await ssh_public_key(db), ssh_from=conn.ssh_from,
                      ttl_minutes=str(conn.ttl_minutes or 0))
    else:
        token = new_token(AGENT_PREFIX)
        conn.agent_token_hash = token_hash(token)
        answer.update(agent_token=token, poll_seconds=str(get_settings().collector_poll_seconds))
        if conn.hostname:
            # переустановка агента на том же сервере (например, ради таймера самообновления):
            # установщик заменил конфиг, прежнее подключение больше не придет - гасим его токен
            await db.execute(
                update(HostConnection)
                .where(HostConnection.asset_id == conn.asset_id, HostConnection.mode == "agent",
                       HostConnection.status == "active", HostConnection.id != conn.id,
                       HostConnection.hostname == conn.hostname)
                .values(status="revoked", agent_token_hash=None)
            )
    return answer


CLUSTER_UID = re.compile(r"^[0-9a-fA-F-]{8,64}$")


def cluster_quiet(conn: HostConnection, now: datetime) -> bool:
    """Прежний под помощника давно не опрашивал панель: его можно заменить регистрацией с нового адреса.
    Окно - два интервала опроса и минута запаса; помощник повторяет регистрацию с паузой до 10 минут."""
    window = timedelta(seconds=2 * get_settings().collector_poll_seconds + 60)
    return conn.last_seen_at is None or conn.last_seen_at < now - window


def _enroll_cluster(conn: HostConnection, body: dict, remote_ip: str, now: datetime) -> dict[str, str]:
    """Помощник в кластере: первая регистрация привязывает подключение к UID kube-system
    и, если адреса не заданы, к адресу выхода кластера; повторная (под перезапущен) -
    только с тем же UID. Токен установки остается, новый токен агента гасит прежний.

    Токен установки лежит в Secret кластера, UID kube-system читает любой, кому видны пространства
    имен: повторная регистрация с адреса не из подключения гасила бы живой под и принимала чужие
    снимки. Поэтому с нового адреса она проходит, только когда прежний под молчит (перезапуск на
    узле с другим адресом выхода): помощник повторяет регистрацию и дожидается окна."""
    uid = str(body.get("cluster_uid") or "")
    if not CLUSTER_UID.match(uid):
        raise ConnectionError_("no_cluster_uid")
    uid = uid.lower()
    if conn.cluster_uid and conn.cluster_uid != uid:
        raise ConnectionError_("other_cluster")
    if (conn.cluster_uid and conn.source_ips and not source_allowed(conn, remote_ip, mode="auto")
            and not cluster_quiet(conn, now)):
        raise ConnectionError_("cluster_busy")
    first = not conn.cluster_uid
    conn.cluster_uid = uid
    if first:
        conn.installed_at = now
        if not conn.source_ips:
            conn.source_ips = normalize_sources(remote_ip)
    conn.hostname = clean_hostname(body.get("hostname"))
    conn.remote_ip = remote_ip[:64]
    conn.last_seen_at = now
    conn.enroll_expires_at = None
    conn.status, conn.last_error = "active", ""
    token = new_token(AGENT_PREFIX)
    conn.agent_token_hash = token_hash(token)
    return {"mode": "cluster", "connection": str(conn.id), "agent_token": token,
            "poll_seconds": str(get_settings().collector_poll_seconds)}


MIN_REPORT_MINUTES = 10


def report_too_soon(conn: HostConnection, now: datetime) -> bool:
    """Отчет агента или помощника без команды собирать, а прошлый принят меньше MIN_REPORT_MINUTES назад.
    Свой агент шлет отчет только по команде (опрос вернул collect, collect_started_at позже прошлого
    отчета), поэтому лимит касается только того, кто шлет отчеты токеном сам."""
    if conn.mode not in ("agent", "cluster") or conn.last_report_at is None:
        return False
    if conn.collect_started_at is not None and conn.collect_started_at > conn.last_report_at:
        return False
    return now - conn.last_report_at < timedelta(minutes=MIN_REPORT_MINUTES)


def is_due(conn: HostConnection, now: datetime) -> bool:
    if conn.status != "active":
        return False
    if conn.collect_requested_at is not None:
        return True
    if conn.last_report_at is None:
        return True
    return conn.last_report_at + timedelta(minutes=conn.interval_minutes) <= now


# ---------------------------------------------------------------- обслуживание
async def maintenance(db: AsyncSession, now: datetime, paused: bool) -> dict:
    """Истекшие временные учетки и плановый сбор по SSH. Без commit."""
    expired = await db.execute(
        update(HostConnection)
        .where(HostConnection.status == "active", HostConnection.expires_at.is_not(None),
               HostConnection.expires_at <= now)
        .values(status="expired")
    )
    queued = 0
    if not paused:
        from app import jobs  # локально: jobs импортирует этот модуль

        due = (await db.scalars(
            select(HostConnection).where(HostConnection.mode == "ssh", HostConnection.status == "active")
            .with_for_update(skip_locked=True)
        )).all()
        for conn in due:
            last = await db.scalar(
                select(Job).where(Job.asset_id == conn.asset_id, Job.kind == "collect")
                .order_by(Job.id.desc()).limit(1)
            )
            if last is not None and last.status in ("queued", "running"):
                continue
            # после неудачной попытки ждем, а не долбим сервер каждые 15 секунд
            retry_after = timedelta(minutes=min(conn.interval_minutes, 60))
            requested = conn.collect_requested_at is not None and (
                last is None or conn.collect_requested_at > last.created_at)
            scheduled = conn.collect_requested_at is None and is_due(conn, now) and (
                last is None or last.created_at <= now - retry_after)
            if not (requested or scheduled):
                continue
            try:
                await jobs.enqueue_collect(db, conn, "scheduler")
                queued += 1
            except jobs.JobError as exc:
                conn.last_error = f"{exc.code}:{exc.reason}"[:500]
    return {"expired": expired.rowcount or 0, "collect_queued": queued}
