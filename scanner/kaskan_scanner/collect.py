"""Сбор коллектором по SSH.

На сервере ключ панели ограничен принудительной командой
(restrict,command="sudo -n .../kaskan-agent collect --stdout --mode ssh"),
поэтому сканер ничего не передает в команде: что бы он ни попросил, сервер
выполнит только сбор и вернет сжатый отчет в stdout.

Ключ хоста проверяется строго по ключам, которые прислал установщик
(StrictHostKeyChecking=yes, свой known_hosts), конфиги ssh не читаются,
агент, форвардинги и прокси выключены.
"""

import asyncio
import os
import tempfile
import time

from kaskan_scanner import tools
from kaskan_scanner.guard import Guard
from kaskan_scanner.panel_errors import TargetError
from kaskan_scanner.text import clean

SSH_BIN = "/usr/bin/ssh"
MAX_REPORT = 64 * 1024 * 1024
MAX_STDERR = 8192


def ssh_argv(ip: str, port: int, user: str, key: str, known_hosts: str, connect_timeout: int = 20) -> list[str]:
    opts = {
        "BatchMode": "yes",
        "StrictHostKeyChecking": "yes",
        "UserKnownHostsFile": known_hosts,
        "GlobalKnownHostsFile": "/dev/null",
        "IdentitiesOnly": "yes",
        "IdentityAgent": "none",
        "PreferredAuthentications": "publickey",
        "PasswordAuthentication": "no",
        "KbdInteractiveAuthentication": "no",
        "ForwardAgent": "no",
        "ForwardX11": "no",
        "ClearAllForwardings": "yes",
        "PermitLocalCommand": "no",
        "ProxyCommand": "none",
        "ProxyJump": "none",
        "UpdateHostKeys": "no",
        "ConnectTimeout": str(connect_timeout),
        "ServerAliveInterval": "30",
        "ServerAliveCountMax": "4",
        "LogLevel": "ERROR",
    }
    argv = [SSH_BIN, "-F", "/dev/null", "-T", "-n", "-i", key, "-p", str(port)]
    for k, v in opts.items():
        argv += ["-o", f"{k}={v}"]
    # без команды: на сервере все равно выполняется только принудительная
    argv.append(f"{user}@{ip}")
    return argv


async def run_ssh(argv: list[str], limit_s: float) -> tuple[int, bytes, str]:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LC_ALL": "C"},  # noqa: S108 - /tmp контейнера (tmpfs)
        start_new_session=True,
    )
    out = bytearray()
    err = bytearray()

    async def read_out() -> None:
        while chunk := await proc.stdout.read(65536):
            out.extend(chunk)
            if len(out) > MAX_REPORT:
                proc.kill()
                raise ValueError("report larger than limit")

    async def read_err() -> None:
        while chunk := await proc.stderr.read(4096):
            if len(err) < MAX_STDERR:
                err.extend(chunk[: MAX_STDERR - len(err)])

    try:
        await asyncio.wait_for(asyncio.gather(read_out(), read_err(), proc.wait()), limit_s)
    except (TimeoutError, ValueError, asyncio.CancelledError):
        # при отмене задачи ssh тоже останавливается, а не остается висеть после ее закрытия
        await tools.stop(proc)
        raise
    return proc.returncode or 0, bytes(out), clean(err.decode("utf-8", "replace"), 400)


async def run(spec: dict, guard: Guard, report) -> dict:
    c = spec["collect"]
    port, user = int(c["port"]), str(c["user"])
    if not user.replace("-", "").replace("_", "").isalnum():
        raise ValueError("bad ssh user")
    limit_s = max(60, spec.get("max_seconds", 1200) - 90)
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="kaskan-ssh-", dir="/tmp") as tmp:
        key = os.path.join(tmp, "id")
        kh = os.path.join(tmp, "known_hosts")
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(c["private_key"].strip() + "\n")
        fd = os.open(kh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(c["known_hosts"]) + "\n")
        for ip in spec["targets"]["ips"]:
            guard.check(ip)
            await report(10, f"ssh {user}@{ip}:{port}")
            started = time.monotonic()
            try:
                code, out, err = await run_ssh(ssh_argv(ip, port, user, key, kh), limit_s)
            except TimeoutError:
                errors.append(f"{ip}: timeout")
                continue
            except ValueError as exc:
                errors.append(f"{ip}: {exc}")
                continue
            if code == 0 and out[:2] == b"\x1f\x8b":
                await report(90, f"report {len(out)} bytes")
                return {"report_gz": out, "ip": ip, "bytes": len(out),
                        "ssh_seconds": round(time.monotonic() - started, 1)}
            errors.append(f"{ip}: exit {code}: {err or 'no report in output'}")
    # ни один адрес не отдал отчет (таймаут, отказ SSH, нет отчета): итог проверки, не сбой сканера
    raise TargetError("; ".join(errors)[:400] or "no address")
