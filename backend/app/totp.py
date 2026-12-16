"""TOTP (RFC 6238) на стандартной библиотеке."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def random_secret() -> str:
    """Base32-секрет на 20 байт без padding, как ждут приложения-аутентификаторы."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    pad = "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10**digits)).zfill(digits)


def code_at(secret_b32: str, now: float) -> str:
    return _hotp(secret_b32, int(now // 30))


def matched_counter(
    secret_b32: str, code: str, *, window: int = 1, now: float | None = None
) -> int | None:
    """Номер совпавшего 30-секундного шага (допуск ±window) или None.

    Вызывающий сравнивает его с последним принятым и отвергает <=, так один код
    нельзя предъявить дважды.
    """
    if not secret_b32 or not code:
        return None
    code = code.strip()
    if len(code) != 6 or not code.isdigit():
        return None
    step = int((time.time() if now is None else now) // 30)
    try:
        for w in range(-window, window + 1):
            if hmac.compare_digest(_hotp(secret_b32, step + w), code):
                return step + w
    except (ValueError, TypeError):
        return None
    return None


def provisioning_uri(secret_b32: str, account: str, issuer: str = "Kaskan") -> str:
    label = quote(f"{issuer}:{account}")
    return (
        f"otpauth://totp/{label}?secret={secret_b32}"
        f"&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"
    )
