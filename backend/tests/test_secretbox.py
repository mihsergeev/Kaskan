"""Этап 10: шифрование секретов в базе."""

import os

import pytest
from sqlalchemy import select

from app import secretbox
from app.collector.service import SSH_KEY_SETTING, ssh_keypair
from app.models import AppSetting, ClusterAccess, NotifyChannel, User
from tests.conftest import make_asset


def test_roundtrip_and_context():
    sealed = secretbox.seal("s3cr3t-value", "cluster.token")
    assert sealed.startswith("enc:v1:") and "s3cr3t" not in sealed
    assert secretbox.seal("s3cr3t-value", "cluster.token") != sealed  # случайный nonce
    assert secretbox.unseal(sealed, "cluster.token") == "s3cr3t-value"
    assert secretbox.seal(sealed, "cluster.token") == sealed  # повторно не шифруется
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(sealed, "user.totp_secret")  # перестановка в другое поле не работает
    assert secretbox.unseal("legacy-plain", "cluster.token") == "legacy-plain"
    assert secretbox.unseal("", "x") == "" and secretbox.seal("", "x") == ""


def test_wrong_key(monkeypatch):
    sealed = secretbox.seal("value", "ctx")
    monkeypatch.setenv("KASKAN_SECRET_KEY", "another-key-another-key-another-key-0000")
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(sealed, "ctx")
    monkeypatch.setenv("KASKAN_SECRET_KEY", "short")
    with pytest.raises(secretbox.SecretError):
        secretbox.seal("value", "ctx")
    assert not secretbox.configured()


async def test_migrate_encrypts_legacy_plaintext(app, admin, factory):
    a = await make_asset(admin, kind="cluster", target="https://192.0.2.20:6443")
    async with factory() as db:
        _, pub = await ssh_keypair(db)
        row = await db.get(AppSetting, SSH_KEY_SETTING)
        assert row.value.startswith("enc:v1:")  # новый ключ сразу зашифрован
        plain_key = secretbox.unseal(row.value, "setting.ssh_private_key")
        # записи «до шифрования»
        row.value = plain_key
        db.add(ClusterAccess(asset_id=a["id"], token="legacy.cluster.token", ca_pem=""))
        db.add(NotifyChannel(name="old", type="telegram", config={"token": "123456789:" + "B" * 35, "chat_id": "1"}))
        user = (await db.scalars(select(User))).first()
        user.totp_secret = "JBSWY3DPEHPK3PXP"
        await db.commit()
        assert await secretbox.migrate(db) == 4
        await db.commit()
        assert await secretbox.migrate(db) == 0  # повторно нечего
        access = await db.get(ClusterAccess, a["id"])
        ch = (await db.scalars(select(NotifyChannel))).first()
        assert access.token.startswith("enc:v1:") and ch.config["token"].startswith("enc:v1:")
        assert ch.config["bot"] == "123456789"
        assert (await db.get(User, user.id)).totp_secret.startswith("enc:v1:")
        assert (await ssh_keypair(db)) == (plain_key, pub)
        await db.rollback()
    assert os.environ["KASKAN_SECRET_KEY"]
