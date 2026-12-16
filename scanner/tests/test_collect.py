"""Сбор по SSH: аргументы ssh, предел отчета, сторож адресов.

Настоящий ssh не запускается: вместо него скрипт, который пишет свои
аргументы и отдает подготовленный вывод.
"""

import gzip
import os
import stat

import pytest

from kaskan_scanner import collect
from kaskan_scanner.guard import Guard, Refused
from kaskan_scanner.panel_errors import TargetError

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic\n-----END OPENSSH PRIVATE KEY-----"
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGthc2thbi1zeW50aGV0aWMtdGVzdC1rZXktMDAwMDAx"


def spec(ips=("192.0.2.10",), port=22):
    return {"id": 1, "kind": "collect", "max_seconds": 300, "targets": {"ips": list(ips)},
            "collect": {"user": "kaskan-audit", "port": port, "private_key": KEY,
                        "known_hosts": [f"192.0.2.10 {HOST_KEY}"]}}


def fake_ssh(tmp_path, monkeypatch, body: str) -> str:
    log = tmp_path / "argv.txt"
    script = tmp_path / "ssh"
    script.write_text("#!/bin/sh\n"
                      f'printf "%s\\n" "$@" > {log}\n'
                      + body)
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setattr(collect, "SSH_BIN", str(script))
    return str(log)


async def _noop(progress, message):
    return None


def test_ssh_argv_is_locked_down():
    argv = collect.ssh_argv("192.0.2.10", 2221, "kaskan-audit", "/tmp/k", "/tmp/kh")
    joined = " ".join(argv)
    for opt in ("StrictHostKeyChecking=yes", "UserKnownHostsFile=/tmp/kh", "GlobalKnownHostsFile=/dev/null",
                "IdentitiesOnly=yes", "IdentityAgent=none", "ForwardAgent=no", "ClearAllForwardings=yes",
                "ProxyCommand=none", "PermitLocalCommand=no", "BatchMode=yes", "PasswordAuthentication=no"):
        assert opt in joined
    assert argv[:3] == [collect.SSH_BIN, "-F", "/dev/null"] and "-T" in argv and "-n" in argv
    # последним идет только адрес: команду сервер задает сам
    assert argv[-1] == "kaskan-audit@192.0.2.10" and argv[argv.index("-p") + 1] == "2221"


async def test_collect_returns_report(tmp_path, monkeypatch):
    report = gzip.compress(b'{"schema":1}')
    (tmp_path / "report.gz").write_bytes(report)
    log = fake_ssh(tmp_path, monkeypatch, f"cat {tmp_path / 'report.gz'}\n")
    result = await collect.run(spec(), Guard(["192.0.2.10"]), _noop)
    assert result["report_gz"] == report and result["ip"] == "192.0.2.10"
    args = open(log).read().split("\n")
    key_path = args[args.index("-i") + 1]
    assert not os.path.exists(key_path)  # ключ удален после сбора


async def test_collect_errors(tmp_path, monkeypatch):
    fake_ssh(tmp_path, monkeypatch, 'echo "Host key verification failed." >&2\nexit 255\n')
    with pytest.raises(TargetError, match="Host key verification failed"):
        await collect.run(spec(), Guard(["192.0.2.10"]), _noop)
    # вывод не gzip (например, на сервере shell вместо коллектора) - не отчет
    fake_ssh(tmp_path, monkeypatch, "echo 'uid=0(root)'\n")
    with pytest.raises(TargetError, match="no report"):
        await collect.run(spec(), Guard(["192.0.2.10"]), _noop)


async def test_collect_output_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(collect, "MAX_REPORT", 1000)
    fake_ssh(tmp_path, monkeypatch, "head -c 5000 /dev/zero\n")
    with pytest.raises(TargetError, match="larger than limit"):
        await collect.run(spec(), Guard(["192.0.2.10"]), _noop)


async def test_collect_guard(tmp_path, monkeypatch):
    fake_ssh(tmp_path, monkeypatch, "exit 0\n")
    with pytest.raises(Refused):
        await collect.run(spec(ips=("192.0.2.99",)), Guard(["192.0.2.10"]), _noop)
    with pytest.raises(Refused):
        await collect.run(spec(ips=("127.0.0.1",)), Guard(["127.0.0.1"]), _noop)
