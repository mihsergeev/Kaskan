"""Модульные проверки без базы."""

from types import SimpleNamespace

from app import ratelimit, totp
from app.bootstrap import password_problem
from app.clientip import client_ip
from app.security import hash_password, verify_password

SECRET = "JBSWY3DPEHPK3PXP"


def test_totp_window_and_format():
    now = 1_800_000_000.0
    step = int(now // 30)
    assert totp.matched_counter(SECRET, totp.code_at(SECRET, now), now=now) == step
    assert totp.matched_counter(SECRET, totp.code_at(SECRET, now - 30), now=now) == step - 1
    assert totp.matched_counter(SECRET, totp.code_at(SECRET, now + 30), now=now) == step + 1
    assert totp.matched_counter(SECRET, totp.code_at(SECRET, now - 90), now=now) is None
    for bad in ("", "12345", "1234567", "12a456", " "):
        assert totp.matched_counter(SECRET, bad, now=now) is None


def test_totp_rfc6238_vector():
    # RFC 6238, приложение B: секрет "12345678901234567890", T=59 -> 94287082 (8 цифр)
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp._hotp(secret, 59 // 30, digits=8) == "94287082"


def test_password_hashing():
    h = hash_password("Correct-horse-1")
    assert h.startswith("$argon2id$")
    assert verify_password("Correct-horse-1", h)
    assert not verify_password("Correct-horse-2", h)
    assert not verify_password("x", "not-a-hash")


def _req(peer: str, xff: str | None):
    headers = {"x-forwarded-for": xff} if xff is not None else {}
    return SimpleNamespace(client=SimpleNamespace(host=peer), headers=headers)


def test_client_ip_counts_only_own_proxies():
    assert client_ip(_req("10.0.0.2", "6.6.6.6, 203.0.113.7"), hops=1) == "203.0.113.7"
    assert client_ip(_req("10.0.0.2", "6.6.6.6, 203.0.113.7, 10.0.0.9"), hops=2) == "203.0.113.7"
    assert client_ip(_req("10.0.0.2", "6.6.6.6"), hops=0) == "10.0.0.2"
    assert client_ip(_req("10.0.0.2", None), hops=1) == "10.0.0.2"
    assert client_ip(_req("10.0.0.2", "garbage"), hops=1) == "10.0.0.2"


def test_ratelimit_lockout_and_expiry():
    ratelimit.reset_all()
    key = "login:198.51.100.1"
    locked_flags = [ratelimit.record_failure(key, now=100.0 + i) for i in range(ratelimit.MAX_FAILURES)]
    assert locked_flags[-1] is True and not any(locked_flags[:-1])
    assert ratelimit.is_locked(key, now=120.0)
    assert not ratelimit.is_locked(key, now=110.0 + ratelimit.LOCKOUT)
    ratelimit.reset_all()


def test_ratelimit_ipv6_prefix_and_full_table(monkeypatch):
    ratelimit.reset_all()
    # адреса одной /64 - один ключ
    for i in range(ratelimit.MAX_FAILURES):
        ratelimit.record_failure(f"login:2001:db8:1:2::{i + 1:x}", now=100.0 + i)
    assert ratelimit.is_locked("login:2001:db8:1:2::ffff", now=120.0)
    assert not ratelimit.is_locked("login:2001:db8:1:3::1", now=120.0)
    # полная таблица вытесняет незаблокированных, а не закрывает вход всем
    monkeypatch.setattr(ratelimit, "_MAX_KEYS", 5)
    for i in range(10):
        ratelimit.record_failure(f"login:198.51.100.{i}", now=130.0)
    assert not ratelimit.is_locked("login:203.0.113.7", now=131.0)
    assert ratelimit.is_locked("login:2001:db8:1:2::1", now=131.0)  # блокировка пережила наплыв
    ratelimit.reset_all()


def test_bootstrap_password_policy():
    s = SimpleNamespace(admin_user="admin", admin_password="")
    assert password_problem(s)
    for weak in ("short", "changeme", "Admin", "kaskan"):
        s.admin_password = weak
        assert password_problem(s)
    s.admin_password = "Long-enough-pass-1"
    assert password_problem(s) is None
