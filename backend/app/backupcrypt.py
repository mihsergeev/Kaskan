"""Потоковое шифрование бэкапов: AES-256-GCM по блокам.

Дамп базы шифруется на лету, открытый файл на диск не попадает:

    pg_dump -Fc | python -m app.backupcrypt seal  > kaskan-....dump.sealed
    python -m app.backupcrypt open < kaskan-....dump.sealed | pg_restore ...

Ключ - 32 байта в hex (64 символа). Он идет ПЕРВОЙ строкой stdin, а не в
аргументах или окружении: так его не видно в списке процессов и в
docker inspect. Скрипты ops/ подают его из файла ключа.

Формат: заголовок (магия, отпечаток ключа, случайная часть nonce), затем
блоки «длина + шифротекст». Nonce блока - случайная часть + номер блока,
в AAD - заголовок и признак последнего блока. Поэтому переставить блоки,
подменить их из другого файла или обрезать файл незаметно нельзя: без
последнего блока open завершается ошибкой.
"""

import hashlib
import os
import struct
import sys
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"KSKB1\n"
CHUNK = 1 << 20  # 1 МиБ открытого текста на блок
TAG = 16
MAX_BLOCK = CHUNK + TAG
HEADER_LEN = len(MAGIC) + 8 + 8


class BackupCryptError(Exception):
    pass


def parse_key(text: str) -> bytes:
    text = text.strip()
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise BackupCryptError("ключ должен быть 64 hex-символами") from None
    if len(key) != 32:
        raise BackupCryptError("ключ должен быть 64 hex-символами")
    return key


def key_id(key: bytes) -> bytes:
    """Отпечаток ключа в заголовке: чужой ключ видно сразу, а не по ошибке расшифровки."""
    return hashlib.sha256(b"kaskan-backup-key-id\0" + key).digest()[:8]


def _read_exact(src: BinaryIO, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        part = src.read(n - len(buf))
        if not part:
            break
        buf += part
    return buf


def seal(src: BinaryIO, dst: BinaryIO, key: bytes) -> int:
    """Шифрует поток. Возвращает число байт открытого текста."""
    aead = AESGCM(key)
    base = os.urandom(8)
    header = MAGIC + key_id(key) + base
    dst.write(header)
    total, counter = 0, 0
    block = _read_exact(src, CHUNK)
    while True:
        nxt = _read_exact(src, CHUNK) if len(block) == CHUNK else b""
        last = not nxt
        nonce = base + struct.pack(">I", counter)
        ct = aead.encrypt(nonce, block, header + (b"\x01" if last else b"\x00"))
        dst.write(struct.pack(">I", len(ct)) + ct)
        total += len(block)
        counter += 1
        if counter >= 2**32 - 1:
            raise BackupCryptError("слишком большой поток")
        if last:
            break
        block = nxt
    dst.flush()
    return total


def open_(src: BinaryIO, dst: BinaryIO, key: bytes) -> int:
    """Расшифровывает поток. Ошибка - если файл подменен, обрезан или ключ не тот."""
    header = _read_exact(src, HEADER_LEN)
    if len(header) != HEADER_LEN or not header.startswith(MAGIC):
        raise BackupCryptError("это не зашифрованный бэкап Kaskan")
    if header[len(MAGIC):len(MAGIC) + 8] != key_id(key):
        raise BackupCryptError("бэкап зашифрован другим ключом")
    base = header[len(MAGIC) + 8:]
    aead = AESGCM(key)
    total, counter = 0, 0
    while True:
        raw = _read_exact(src, 4)
        if len(raw) != 4:
            raise BackupCryptError("файл обрезан: нет последнего блока")
        (size,) = struct.unpack(">I", raw)
        if size < TAG or size > MAX_BLOCK:
            raise BackupCryptError("поврежденный блок")
        ct = _read_exact(src, size)
        if len(ct) != size:
            raise BackupCryptError("файл обрезан")
        nonce = base + struct.pack(">I", counter)
        try:
            pt = aead.decrypt(nonce, ct, header + b"\x01")
            last = True
        except Exception:  # noqa: BLE001 - не последний блок или подмена
            try:
                pt = aead.decrypt(nonce, ct, header + b"\x00")
                last = False
            except Exception:  # noqa: BLE001
                raise BackupCryptError("блок не прошел проверку: файл поврежден или подменен") from None
        dst.write(pt)
        total += len(pt)
        counter += 1
        if last:
            if src.read(1):
                raise BackupCryptError("данные после последнего блока")
            break
    dst.flush()
    return total


def _read_key_line(src: BinaryIO) -> bytes:
    line = b""
    while not line.endswith(b"\n"):
        ch = src.read(1)
        if not ch:
            break
        line += ch
        if len(line) > 200:
            break
    return parse_key(line.decode("ascii", "replace"))


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("seal", "open"):
        print("usage: python -m app.backupcrypt seal|open  (первая строка stdin - ключ)", file=sys.stderr)
        return 2
    src, dst = sys.stdin.buffer, sys.stdout.buffer
    try:
        key = _read_key_line(src)
        (seal if argv[1] == "seal" else open_)(src, dst, key)
    except BackupCryptError as exc:
        print(f"backupcrypt: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
