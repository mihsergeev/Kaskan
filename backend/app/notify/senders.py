"""Отправка в каналы: Telegram, email (SMTP), webhook.

Секреты каналов в тексты ошибок не попадают: токен бота вырезается из
сообщений httpx, пароль SMTP в ошибки не входит вовсе.

У Telegram-канала может быть свой адрес API (api_url) - прокси, когда
api.telegram.org недоступен. Токен бота уходит на этот адрес, поэтому он
проверяется как webhook: только https, без логина, запроса и фрагмента, а перед
каждым запросом - check_address (не loopback, не метаданные облака, не сети
контейнера) и соединение на проверенный адрес (netpin).
"""

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import smtplib
import socket
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit

import httpx

from app.netpin import local_networks, pinned_request
from app.scope import ip_class

TELEGRAM_API = os.environ.get("KASKAN_TELEGRAM_API", "https://api.telegram.org")
API_URL_MAX = 300
_CTRL = re.compile(r"[\x00-\x20\x7f-\x9f\u2028\u2029]")
TOKEN_RE = re.compile(r"^\d{5,15}:[A-Za-z0-9_-]{30,64}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")
TIMEOUT = 20


class SendError(Exception):
    pass


def safe_text(value) -> str:
    """Строка, которую примет PostgreSQL: без NUL и одиночных суррогатов (их пропускает json.loads).
    Тексты ошибок и имена чатов приходят от внешних сервисов, а одна такая строка в журнале доставки
    срывала commit всего прохода notifier - и другие каналы получали те же сообщения снова."""
    return str(value).replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


def _clean(msg: str, *secrets: str) -> str:
    # сначала длинные: короткий секрет, замененный первым, разрывал бы вхождения длинного (URL с ключом в пути)
    for s in sorted(secrets, key=len, reverse=True):
        if s:
            msg = msg.replace(s, "***")
    return safe_text(msg)[:400]


@contextlib.contextmanager
def _guard(cfg: dict):
    """Любой сбой отправки - SendError. Иное исключение (UnicodeEncodeError у пароля SMTP не в ASCII,
    InvalidURL у httpx) раньше выходило мимо обработки в deliver: без паузы между повторами и до записи
    отправленного, и канал каждые 5 с получал те же сообщения снова. Секреты канала из текста вырезаются."""
    try:
        yield
    except SendError:
        raise
    except Exception as exc:  # noqa: BLE001 - причина сбоя любая, канал должен уйти на паузу
        url = str(cfg.get("url") or "")
        parts = urlsplit(url) if url else None
        hidden = [x for x in (url, parts.path if parts else "", parts.query if parts else "") if len(x) >= 8]
        raise SendError(_clean(f"{type(exc).__name__}: {exc}", *(str(cfg.get(k) or "") for k in
                                                                  ("token", "password", "secret")), *hidden)) from None


def ascii_login(username: str, password: str) -> bool:
    """smtplib кодирует логин и пароль в ASCII (AUTH PLAIN и LOGIN): иначе - UnicodeEncodeError при входе."""
    return username.isascii() and password.isascii()


# ---------------------------------------------------------------- проверка настроек (для API)
def telegram_api_url(value: str) -> str:
    """Свой адрес API Telegram: https://хост[:порт][/путь], хвостовой / срезается. Пусто - по умолчанию.

    Только https: токен бота идет в пути запроса, и по http его видел бы любой на пути до прокси.
    Прокси в частной сети (10.0.0.0/8 и т.п.) допустим: check_address перед каждым запросом не пускает
    только loopback, link-local и прочие служебные адреса, метаданные облака и сети контейнера панели.
    ValueError - адрес не годится."""
    value = str(value or "").strip()
    if not value:
        return ""
    if len(value) > API_URL_MAX or _CTRL.search(value) or "?" in value or "#" in value:
        raise ValueError("bad_telegram_api")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise ValueError("bad_telegram_api") from None
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        raise ValueError("bad_telegram_api")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None  # имя: адрес проверяется перед каждым запросом (check_address)
    if literal is not None and ip_class(literal) == "forbidden":
        raise ValueError("bad_telegram_api")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"https://{host}" + (f":{port}" if port else "") + parts.path.rstrip("/")


def validate(kind: str, cfg: dict) -> dict:
    """Нормализует настройки канала. ValueError(code) - ошибка."""
    if kind == "telegram":
        token = str(cfg.get("token", "")).strip()
        chat = str(cfg.get("chat_id", "")).strip()
        if not TOKEN_RE.match(token):
            raise ValueError("bad_bot_token")
        if chat and not re.match(r"^-?\d{1,20}$|^@[A-Za-z0-9_]{5,32}$", chat):
            raise ValueError("bad_chat_id")
        # номер бота - не секрет, хранится отдельно от зашифрованного токена
        return {"token": token, "chat_id": chat, "bot": token.split(":", 1)[0],
                "api_url": telegram_api_url(cfg.get("api_url", ""))}
    if kind == "email":
        host = str(cfg.get("host", "")).strip()
        port = int(cfg.get("port") or 587)
        security = cfg.get("security", "starttls")
        to = [a.strip() for a in (cfg.get("to") or []) if str(a).strip()][:10]
        sender = str(cfg.get("from", "")).strip()
        if not re.match(r"^[A-Za-z0-9.-]{1,253}$", host) or not 1 <= port <= 65535:
            raise ValueError("bad_smtp_host")
        if security not in ("starttls", "ssl", "none"):
            raise ValueError("bad_smtp_security")
        if not to or not all(EMAIL_RE.match(a) for a in to) or not EMAIL_RE.match(sender):
            raise ValueError("bad_email")
        username = str(cfg.get("username", ""))[:200]
        password = str(cfg.get("password", ""))[:200]
        if not ascii_login(username, password):
            raise ValueError("bad_smtp_login")
        if username and security == "none":
            # логин и пароль ушли бы по сети открытым текстом
            raise ValueError("smtp_login_plain")
        return {"host": host, "port": port, "security": security, "username": username,
                "password": password, "from": sender, "to": to}
    if kind == "webhook":
        url = str(cfg.get("url", "")).strip()
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
            raise ValueError("bad_webhook_url")
        # URL целиком - секрет (у Slack, Discord и т.п. ключ в пути), наружу только схема и хост
        return {"url": url[:500], "secret": str(cfg.get("secret", ""))[:200],
                "endpoint": f"{parts.scheme}://{parts.netloc}"}
    raise ValueError("bad_channel_type")


def public_config(kind: str, cfg: dict) -> dict:
    """Настройки без секретов - для интерфейса."""
    if kind == "telegram":
        tok = cfg.get("token", "")
        bot = cfg.get("bot") or (tok.split(":", 1)[0] if tok and not tok.startswith("enc:") else "")
        return {"bot": bot, "chat_id": cfg.get("chat_id", ""), "api_url": cfg.get("api_url", "")}
    if kind == "email":
        return {k: cfg.get(k) for k in ("host", "port", "security", "username", "from", "to")} | \
            {"password_set": bool(cfg.get("password"))}
    if kind == "webhook":
        endpoint = cfg.get("endpoint") or ""
        if not endpoint and cfg.get("url") and not str(cfg["url"]).startswith("enc:"):
            parts = urlsplit(cfg["url"])
            endpoint = f"{parts.scheme}://{parts.netloc}"
        return {"url": endpoint, "secret_set": bool(cfg.get("secret"))}
    return {}


# ---------------------------------------------------------------- Telegram
async def _telegram_call(http: httpx.AsyncClient, cfg: dict, method: str, verb: str, **kwargs) -> dict:
    """Запрос к API Telegram: свой адрес канала (api_url) - через проверку адреса и соединение на
    проверенный IP, иначе KASKAN_TELEGRAM_API или api.telegram.org. Токен из ошибок вырезается."""
    token = cfg["token"]
    base = cfg.get("api_url") or ""
    if base:
        parts = urlsplit(base)
        ip = await check_address(parts.hostname or "", parts.port or 443, "telegram api")
        url, pin_headers, extensions = pinned_request(f"{base}/bot{token}/{method}", ip)
        kwargs.update(headers=pin_headers, extensions=extensions)
    else:
        url = f"{TELEGRAM_API}/bot{token}/{method}"
    try:
        r = await http.request(verb, url, timeout=TIMEOUT, follow_redirects=False, **kwargs)
        data = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise SendError(_clean(f"{type(exc).__name__}: {exc}", token)) from None
    if not isinstance(data, dict):
        raise SendError(f"telegram: HTTP {r.status_code}, unexpected answer")
    if not data.get("ok"):
        raise SendError(_clean(f"telegram: {data.get('error_code')} {data.get('description', '')}", token))
    return data


# Telegram принимает до 4096 символов текста после разбора разметки; запас - на подсчет в UTF-16 (эмодзи - два)
TELEGRAM_TEXT = 4000
_HTML_TOKEN = re.compile(r"<[^>]*>|&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z]+);|[^<&]+|[<&]")
_HTML_TAG = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)")


def html_truncate(text: str, limit: int = TELEGRAM_TEXT) -> str:
    """HTML Telegram не длиннее limit видимых символов: режется между тегами и сущностями, открытые теги закрываются,
    в конце «…». Обрезка text[:4096] резала посреди тега или сущности (&amp;), Telegram отвечал «can't parse entities»,
    и сообщение после повторов пропускалось."""
    if len(text) <= limit:
        return text
    out: list[str] = []
    stack: list[str] = []
    seen = 0
    for m in _HTML_TOKEN.finditer(text):
        tok = m.group(0)
        if tok.startswith("<") and len(tok) > 1 and tok.endswith(">"):
            t = _HTML_TAG.match(tok)
            if t and t.group(1):
                if t.group(2).lower() in stack:
                    while stack and stack.pop() != t.group(2).lower():
                        pass
            elif t and not tok.endswith("/>"):
                stack.append(t.group(2).lower())
            out.append(tok)
            continue
        size = 1 if tok.startswith("&") and len(tok) > 1 else len(tok)
        if seen + size > limit - 1:
            if not tok.startswith("&") or len(tok) == 1:
                out.append(tok[:limit - 1 - seen])
            break
        out.append(tok)
        seen += size
    return "".join(out) + "…" + "".join(f"</{t}>" for t in reversed(stack))


async def telegram(http: httpx.AsyncClient, cfg: dict, text: str) -> None:
    if not cfg.get("chat_id"):
        raise SendError("chat_id is not set")
    with _guard(cfg):
        await _telegram_call(http, cfg, "sendMessage", "POST",
                             json={"chat_id": cfg["chat_id"], "text": html_truncate(text), "parse_mode": "HTML",
                                   "disable_web_page_preview": True})


async def telegram_chats(http: httpx.AsyncClient, cfg: dict) -> list[dict]:
    """Чаты, из которых боту писали (/start): для выбора chat_id."""
    with _guard(cfg):
        data = await _telegram_call(http, cfg, "getUpdates", "GET",
                                    params={"allowed_updates": json.dumps(["message", "my_chat_member"])})
    chats: dict[int, dict] = {}
    # ответ - недоверенный JSON (свой api_url канала): поля могут быть любого типа
    result = data.get("result")
    for upd in result if isinstance(result, list) else []:
        msg = (upd.get("message") or upd.get("my_chat_member")) if isinstance(upd, dict) else None
        chat = msg.get("chat") if isinstance(msg, dict) else None
        if isinstance(chat, dict) and isinstance(chat.get("id"), int):
            title = chat.get("title") or " ".join(str(x) for x in (chat.get("first_name"), chat.get("last_name"))
                                                  if x) or chat.get("username") or ""
            chats[chat["id"]] = {"id": str(chat["id"]), "title": safe_text(title)[:100],
                                 "type": safe_text(chat.get("type"))[:16]}
    return list(chats.values())[:20]


# ---------------------------------------------------------------- email
class _PinnedSMTP(smtplib.SMTP):
    """SMTP к заранее проверенному адресу; имя сервера остается для STARTTLS."""

    def __init__(self, pin: str, *args, **kwargs):
        self._pin = pin
        super().__init__(*args, **kwargs)

    def _get_socket(self, host, port, timeout):
        return socket.create_connection((self._pin, port), timeout, self.source_address)


class _PinnedSMTPSSL(smtplib.SMTP_SSL):
    def __init__(self, pin: str, *args, **kwargs):
        self._pin = pin
        super().__init__(*args, **kwargs)

    def _get_socket(self, host, port, timeout):
        sock = socket.create_connection((self._pin, port), timeout, self.source_address)
        return self.context.wrap_socket(sock, server_hostname=self._host)


def _smtp_send(cfg: dict, subject: str, body: str, pin: str) -> None:
    msg = EmailMessage()
    msg["Subject"] = subject[:200]
    msg["From"] = cfg["from"]
    msg["To"] = ", ".join(cfg["to"])
    msg.set_content(body)
    ctx = ssl.create_default_context()
    if cfg["security"] == "ssl":
        server: smtplib.SMTP = _PinnedSMTPSSL(pin, cfg["host"], cfg["port"], timeout=TIMEOUT, context=ctx)
    else:
        server = _PinnedSMTP(pin, cfg["host"], cfg["port"], timeout=TIMEOUT)
    with server:
        if cfg["security"] == "starttls":
            server.starttls(context=ctx)
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(msg)


async def email(cfg: dict, subject: str, body: str) -> None:
    # канал, сохраненный до проверки при записи: понятная ошибка вместо UnicodeEncodeError из smtplib
    if not ascii_login(str(cfg.get("username") or ""), str(cfg.get("password") or "")):
        raise SendError("smtp: login and password must be ASCII")
    with _guard(cfg):
        pin = await check_address(cfg["host"], cfg["port"], "smtp")
        await asyncio.to_thread(_smtp_send, cfg, subject, body, str(pin))


# ---------------------------------------------------------------- проверка адреса
# службы метаданных облаков вне link-local (169.254.169.254 и так запрещен): AWS по IPv6, Alibaba, Oracle
METADATA = frozenset(ipaddress.ip_address(a) for a in ("fd00:ec2::254", "100.100.100.200", "192.0.0.192"))


def _metadata(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    return ip in METADATA or mapped in METADATA


async def check_address(host: str, port: int, what: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Адрес для webhook или SMTP: не служебный (loopback, link-local, метаданные
    облака) и не из сетей контейнера (имена сервисов docker вроде db или backend).
    Возвращает адрес, к которому и надо подключаться."""
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        if "." not in host.strip("."):
            raise SendError(f"{what}: use a full domain name or an IP address") from None
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:  # UnicodeError: имя не кодируется в IDNA (метка длиннее 63)
            raise SendError(f"{what}: dns: {exc}") from None
        addrs = [ipaddress.ip_address(i[4][0]) for i in infos]
    own = local_networks()
    if not addrs or any(ip_class(a) == "forbidden" or _metadata(a) or any(a in n for n in own) for a in addrs):
        raise SendError(f"{what} address is not allowed")
    return addrs[0]


# ---------------------------------------------------------------- webhook
async def webhook(http: httpx.AsyncClient, cfg: dict, payload: dict) -> None:
    with _guard(cfg):
        await _webhook(http, cfg, payload)


async def _webhook(http: httpx.AsyncClient, cfg: dict, payload: dict) -> None:
    parts = urlsplit(cfg["url"])
    ip = await check_address(parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80), "webhook")
    url, pin_headers, extensions = pinned_request(cfg["url"], ip)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    headers = {"content-type": "application/json", "user-agent": "kaskan-notifier"}
    if cfg.get("secret"):
        sig = hmac.new(cfg["secret"].encode(), body, hashlib.sha256).hexdigest()
        headers["x-kaskan-signature"] = f"sha256={sig}"
    try:
        r = await http.post(url, content=body, headers=headers | pin_headers, timeout=TIMEOUT,
                            follow_redirects=False, extensions=extensions)
    except httpx.HTTPError as exc:
        hidden = [x for x in (cfg["url"], parts.path, parts.query) if len(x) >= 8]
        raise SendError(_clean(f"{type(exc).__name__}: {exc}", cfg.get("secret", ""), *hidden)) from None
    if r.status_code >= 300:
        raise SendError(f"webhook: HTTP {r.status_code}")
