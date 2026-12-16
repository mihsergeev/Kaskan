"""Бэкапы: шифрование потока и статус со сторожем."""

import io
import json
import os
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import backup, backupcrypt
from app.config import get_settings
from app.models import Alert
from app.sessions import utcnow

KEY = bytes(range(32))


def _seal(data: bytes, key: bytes = KEY) -> bytes:
    out = io.BytesIO()
    backupcrypt.seal(io.BytesIO(data), out, key)
    return out.getvalue()


def _open(data: bytes, key: bytes = KEY) -> bytes:
    out = io.BytesIO()
    backupcrypt.open_(io.BytesIO(data), out, key)
    return out.getvalue()


@pytest.mark.parametrize("size", [0, 1, backupcrypt.CHUNK - 1, backupcrypt.CHUNK, backupcrypt.CHUNK * 2 + 5])
def test_roundtrip(size):
    data = os.urandom(size)
    sealed = _seal(data)
    assert data not in sealed or size < 16  # короткая строка может случайно встретиться в шифротексте
    assert _open(sealed) == data


def test_tamper_truncate_and_wrong_key():
    data = os.urandom(backupcrypt.CHUNK * 2 + 10)
    sealed = _seal(data)
    with pytest.raises(backupcrypt.BackupCryptError, match="другим ключом"):
        _open(sealed, bytes(32))
    broken = bytearray(sealed)
    broken[len(broken) // 2] ^= 1
    with pytest.raises(backupcrypt.BackupCryptError):
        _open(bytes(broken))
    # обрезка ровно по границе блока: без последнего блока файл не принимается
    first_block = backupcrypt.HEADER_LEN + 4 + backupcrypt.CHUNK + backupcrypt.TAG
    with pytest.raises(backupcrypt.BackupCryptError, match="обрезан"):
        _open(sealed[:first_block])
    with pytest.raises(backupcrypt.BackupCryptError, match="после последнего"):
        _open(sealed + b"x")
    with pytest.raises(backupcrypt.BackupCryptError, match="не зашифрованный"):
        _open(b"PGDMP plain dump")


def test_cli_reads_key_from_first_line(monkeypatch, capsysbinary):
    data = b"pg_dump output"
    stdin = io.BytesIO(KEY.hex().encode() + b"\n" + data)
    out = io.BytesIO()

    class Std:
        def __init__(self, buf):
            self.buffer = buf

    monkeypatch.setattr("sys.stdin", Std(stdin))
    monkeypatch.setattr("sys.stdout", Std(out))
    assert backupcrypt.main(["x", "seal"]) == 0
    monkeypatch.setattr("sys.stdin", Std(io.BytesIO(KEY.hex().encode() + b"\n" + out.getvalue())))
    out2 = io.BytesIO()
    monkeypatch.setattr("sys.stdout", Std(out2))
    assert backupcrypt.main(["x", "open"]) == 0
    assert out2.getvalue() == data
    monkeypatch.setattr("sys.stdin", Std(io.BytesIO(b"short\n")))
    assert backupcrypt.main(["x", "seal"]) == 1


@pytest.fixture
def backups(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    return tmp_path


def _status(path, **kw):
    doc = {"at": utcnow().isoformat(), "ok": True, "file": "kaskan-20261124-031700.dump.sealed", "size": 5000,
           "detail": "", "keep": 14, "offsite": "off"} | kw
    (path / "status.json").write_text(json.dumps(doc))


async def test_status_endpoint(admin, backups):
    st = (await admin.get("/api/system/backup")).json()
    assert st["configured"] is False and st["stale"] is True
    (backups / "kaskan-20261124-031700.dump.sealed").write_bytes(b"x" * 5000)
    (backups / "notes.txt").write_text("ignored")
    _status(backups)
    st = (await admin.get("/api/system/backup")).json()
    assert st["configured"] and st["ok"] and not st["stale"] and st["keep"] == 14
    assert [f["name"] for f in st["files"]] == ["kaskan-20261124-031700.dump.sealed"]


async def test_watch_alerts_and_recovers(factory, backups):
    async with factory() as db:
        assert await backup.watch(db) == "off"  # бэкапы не настроены - тишина
    _status(backups, at=(utcnow() - timedelta(hours=60)).isoformat())
    async with factory() as db:
        assert await backup.watch(db) == "bad"
        await db.commit()
        assert await backup.watch(db) == "bad"  # повтор не чаще раза в сутки
        await db.commit()
        rows = (await db.scalars(select(Alert).where(Alert.kind == "backup"))).all()
        assert len(rows) == 1 and rows[0].severity == "high" and "48" in rows[0].text_ru
    _status(backups, ok=False, detail="pg_dump: connection refused")
    async with factory() as db:
        await db.execute(Alert.__table__.delete())
        assert await backup.watch(db) == "bad"
        await db.commit()
        alert = await db.scalar(select(Alert).where(Alert.kind == "backup"))
        assert "не удался" in alert.text_ru and "connection refused" in alert.text_ru
    _status(backups)
    async with factory() as db:
        assert await backup.watch(db) == "ok"
        await db.commit()
        rows = (await db.scalars(select(Alert).where(Alert.kind == "backup").order_by(Alert.id))).all()
        assert rows[-1].severity == "info" and "снова в порядке" in rows[-1].text_ru
        assert await backup.watch(db) == "ok"
        await db.commit()
        assert len((await db.scalars(select(Alert).where(Alert.kind == "backup"))).all()) == len(rows)


def test_status_skips_file_removed_by_rotation(monkeypatch, tmp_path):
    """ops/backup.sh удаляет старые файлы: файл пропал между чтением каталога и stat - статус
    показывается по остальным, а не падает (раньше FileNotFoundError ронял API и сторожа)."""
    from pathlib import Path

    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    (tmp_path / "kaskan-20261202-031700.dump.sealed").write_bytes(b"x")
    phantom = tmp_path / "kaskan-20261201-031700.dump.sealed"
    real_iterdir = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: iter([*real_iterdir(self), phantom]))
    monkeypatch.setattr(Path, "is_file", lambda self: True)  # проверка прошла до удаления
    st = backup.read_status()
    assert [f.name for f in st.files] == ["kaskan-20261202-031700.dump.sealed"]
