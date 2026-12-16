"""Шифрование секретов в базе: AES-256-GCM, ключ из KASKAN_SECRET_KEY.

Что шифруется: закрытый SSH-ключ панели, токены кластеров, токены, пароли
и URL webhook каналов оповещений, секреты TOTP. Пароли, токены сессий, агентов и API
хранятся хэшами и сюда не относятся.

Формат: «enc:v1:» + base64url(nonce 12 байт + шифртекст с тегом). Контекст
(AAD) - имя поля: зашифрованное значение одного поля не расшифруется,
если его переставить в другое. Значения без префикса - записи до появления
шифрования; они читаются как есть и шифруются при старте бэкенда (migrate).

Ключ - строка не короче 32 символов (например, openssl rand -hex 32); из нее
выводится 256-битный ключ через HKDF-SHA256. Потеря ключа = потеря этих
секретов: серверы и кластеры придется переподключить, каналы - настроить заново.
"""

import base64
import logging
import os
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PREFIX = "enc:v1:"
log = logging.getLogger("kaskan.secrets")


class SecretError(RuntimeError):
    pass


_cache: dict[str, AESGCM] = {}


def _aead() -> AESGCM:
    raw = os.environ.get("KASKAN_SECRET_KEY", "")
    if len(raw) < 32:
        raise SecretError("KASKAN_SECRET_KEY is missing or shorter than 32 characters")
    if raw not in _cache:
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"kaskan-secretbox-v1", info=b"db-secrets").derive(
            raw.encode())
        _cache.clear()
        _cache[raw] = AESGCM(key)
    return _cache[raw]


def configured() -> bool:
    return len(os.environ.get("KASKAN_SECRET_KEY", "")) >= 32


def is_sealed(value: str | None) -> bool:
    return bool(value) and value.startswith(PREFIX)


def seal(value: str, context: str) -> str:
    """Шифрует непустую строку. Уже зашифрованная возвращается как есть."""
    if not value or is_sealed(value):
        return value
    nonce = os.urandom(12)
    ct = _aead().encrypt(nonce, value.encode(), context.encode())
    return PREFIX + base64.urlsafe_b64encode(nonce + ct).decode().rstrip("=")


def unseal(value: str | None, context: str) -> str:
    """Расшифровывает; значение без префикса (старая запись) возвращается как есть."""
    if not value or not is_sealed(value):
        return value or ""
    data = value[len(PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        return _aead().decrypt(raw[:12], raw[12:], context.encode()).decode()
    except (InvalidTag, ValueError) as exc:
        raise SecretError(f"cannot decrypt {context}: wrong KASKAN_SECRET_KEY or damaged value") from exc


# секретные поля в настройках каналов
CHANNEL_SECRETS = ("token", "password", "secret", "url")


def seal_channel(kind: str, cfg: dict) -> dict:
    out = dict(cfg)
    tok = str(out.get("token") or "")
    if kind == "telegram" and tok and not is_sealed(tok) and not out.get("bot"):
        out["bot"] = tok.split(":", 1)[0]  # номер бота не секрет: виден в интерфейсе
    url = str(out.get("url") or "")
    if kind == "webhook" and url and not is_sealed(url) and not out.get("endpoint"):
        parts = urlsplit(url)
        out["endpoint"] = f"{parts.scheme}://{parts.netloc}"  # схема и хост видны в интерфейсе
    for k in CHANNEL_SECRETS:
        if out.get(k):
            out[k] = seal(str(out[k]), f"channel.{kind}.{k}")
    return out


def unseal_channel(kind: str, cfg: dict) -> dict:
    out = dict(cfg)
    for k in CHANNEL_SECRETS:
        if out.get(k):
            out[k] = unseal(str(out[k]), f"channel.{kind}.{k}")
    return out


async def migrate(db) -> int:
    """Шифрует секреты, сохраненные до появления шифрования. Без commit. Возвращает число полей."""
    from sqlalchemy import select

    from app.collector.service import SSH_KEY_SETTING
    from app.models import AppSetting, ClusterAccess, NotifyChannel, User

    n = 0
    row = await db.get(AppSetting, SSH_KEY_SETTING)
    if row is not None and row.value and not is_sealed(row.value):
        row.value = seal(row.value, "setting.ssh_private_key")
        n += 1
    for a in (await db.scalars(select(ClusterAccess))).all():
        if a.token and not is_sealed(a.token):
            a.token = seal(a.token, "cluster.token")
            n += 1
    for ch in (await db.scalars(select(NotifyChannel))).all():
        if any(ch.config.get(k) and not is_sealed(str(ch.config[k])) for k in CHANNEL_SECRETS):
            ch.config = seal_channel(ch.type, unseal_channel(ch.type, ch.config))
            n += 1
    for u in (await db.scalars(select(User).where(User.totp_secret != ""))).all():
        if not is_sealed(u.totp_secret):
            u.totp_secret = seal(u.totp_secret, "user.totp_secret")
            n += 1
    if n:
        log.info("encrypted %d stored secrets", n)
    return n
