"""Версия Windows по сети (winver.py): X.224 и CredSSP до NTLM CHALLENGE без входа, строгий разбор недоверенного
ответа (битые и урезанные X.224, DER, NTLM), сопоставление NT-версии и версии IIS с выпуском, находка edge.os_eol -
одна на адрес, RDP важнее IIS, сбой RDP по времени не закрывает прежнюю находку. Ответы и адреса синтетические."""

import asyncio
import json
import socket
import ssl
import struct
import warnings
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kaskan_scanner import external, winver
from kaskan_scanner.guard import Guard

GUARD = Guard(["127.0.0.1"], allow_loopback=True)
IP = "192.0.2.10"
# имена из target info ответа: в результат и находку они попасть не должны
NAMES = ("EXAMPLE", "SRV-LEGACY-01", "example.invalid")


def confirm(selected: int | None = winver.PROTOCOL_HYBRID, kind: int = 0x02) -> bytes:
    """X.224 Connection Confirm; selected None - старый сервер без данных согласования."""
    if selected is None:
        return bytes([3, 0, 0, 11, 6, 0xD0, 0, 0, 0x12, 0x34, 0])
    return bytes([3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0]) + struct.pack("<BBHI", kind, 0, 8, selected)


def challenge(version: tuple[int, int, int] = (6, 0, 6002), flags: int = 0xE28A8215, name_offset: int = 56) -> bytes:
    """NTLM CHALLENGE с TargetName и target info (имена домена и хоста) после поля Version."""
    tname = NAMES[0].encode("utf-16-le")
    info = b"".join(struct.pack("<HH", av, len(v.encode("utf-16-le"))) + v.encode("utf-16-le")
                    for av, v in zip((2, 1, 4), NAMES, strict=True)) + b"\x00\x00\x00\x00"
    ver = bytes(version[:2]) + struct.pack("<H", version[2]) + b"\x00\x00\x00\x0f"
    head = (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(tname), len(tname), name_offset)
            + struct.pack("<I", flags) + b"\x11" * 8 + b"\x00" * 8
            + struct.pack("<HHI", len(info), len(info), 56 + len(tname)) + ver)
    assert len(head) == 56
    return head + tname + info


def error_reply(code: bytes = b"\xc0\x00\x00\x6d") -> bytes:
    body = bytes([0xA0, 3, 2, 1, 6, 0xA4, 2 + len(code), 2, len(code)]) + code
    return bytes([0x30, len(body)]) + body


# ---------------------------------------------------------------- X.224
def test_request_bytes():
    req = winver.X224_REQUEST
    assert len(req) == 19 and req[:4] == b"\x03\x00\x00\x13" and req[5] == 0xE0
    assert struct.unpack("<BBHI", req[11:]) == (1, 0, 8, winver.PROTOCOL_SSL | winver.PROTOCOL_HYBRID)


@pytest.mark.parametrize(("data", "expect"), [
    (confirm(2), winver.Negotiation("hybrid", 2)),
    (confirm(1), winver.Negotiation("ssl", 1)),
    (confirm(0), winver.Negotiation("rdp", 0)),
    (confirm(None), winver.Negotiation("rdp", 0)),
    (confirm(0x40), winver.Negotiation("other", 0x40)),
    (confirm(2, kind=0x03), winver.Negotiation("failure", failure=2)),
])
def test_parse_confirm(data, expect):
    assert winver.parse_confirm(data) == expect


@pytest.mark.parametrize("data", [
    b"",
    confirm(2)[:10],  # урезан
    confirm(2)[:15],  # урезаны данные согласования
    b"SSH-2.0-OpenSSH_9.6\r\n",
    b"HTTP/1.1 400 Bad Request\r\n\r\n",
    bytes([3, 0, 0, 20]) + confirm(2)[4:],  # длина TPKT не та
    confirm(2)[:4] + bytes([13]) + confirm(2)[5:],  # LI не та
    confirm(2)[:5] + b"\xe0" + confirm(2)[6:],  # не Connection Confirm
    confirm(2)[:11] + struct.pack("<BBHI", 2, 0, 9, 2),  # длина RDP_NEG_RSP не 8
    confirm(2)[:11] + struct.pack("<BBHI", 7, 0, 8, 2),  # неизвестный тип
    bytes([3, 0, 0x02, 0x10]) + b"\x00" * 524,  # длиннее MAX_PDU
])
def test_parse_confirm_rejects_garbage(data):
    assert winver.parse_confirm(data) is None


# ---------------------------------------------------------------- CredSSP и NTLM
def test_ts_request_is_ntlm_negotiate_with_version():
    msg = winver.ts_request(winver.NTLM_NEGOTIATE)
    # как у nmap rdp-ntlm-info: TSRequest {version, negoTokens {{negoToken: NTLM NEGOTIATE}}}
    assert msg == bytes.fromhex("3037a003020106a130302e302ca02a0428") + winver.NTLM_NEGOTIATE
    token = winver.NTLM_NEGOTIATE
    assert len(token) == 40 and token[:12] == b"NTLMSSP\x00\x01\x00\x00\x00"
    assert struct.unpack_from("<I", token, 12)[0] & winver.NEGOTIATE_VERSION
    assert winver.parse_ts_request(msg).token == token


def test_parse_ts_request_and_challenge():
    token = challenge()
    reply = winver.ts_request(token, version=3)
    assert reply[1] == 0x81  # длинная форма длины DER
    got = winver.parse_ts_request(reply)
    assert got.token == token and got.error is None
    assert winver.ntlm_version(got.token) == (6, 0, 6002)
    assert winver.ntlm_version(challenge((6, 1, 7601))) == (6, 1, 7601)
    assert winver.parse_ts_request(error_reply()).error == 0xC000006D
    assert winver.parse_ts_request(error_reply(b"\x00\xc0\x00\x00\x6d")).error == 0xC000006D


@pytest.mark.parametrize("data", [
    b"",
    b"\x30",
    winver.ts_request(challenge())[:-5],  # урезан
    b"\x31" + winver.ts_request(challenge())[1:],  # не SEQUENCE
    b"\x30\x80" + winver.ts_request(challenge())[3:],  # неопределенная длина
    b"\x30\x84\x00\x00\x00\x10" + b"\x00" * 16,  # длина в 4 байтах
    bytes.fromhex("3005a003020106"),  # без negoTokens
    bytes.fromhex("300ba0030201 06a104 3002 3000".replace(" ", "")),  # пустой NegoDataItem
    bytes.fromhex("3010a003020106a1093007 3005a0030500 00".replace(" ", "")),  # negoToken не OCTET STRING
    bytes.fromhex("3009a003020106a1023005"),  # внутренняя длина за концом
    bytes.fromhex("3009a003020106a4020200"),  # пустой errorCode
    bytes.fromhex("300fa003020106a408020600c00000006d"),  # errorCode длиннее 5 байт
    b"\x30\x40" + b"\xa0\x00" * 32,  # слишком много полей
])
def test_parse_ts_request_rejects_garbage(data):
    with pytest.raises(ValueError):
        winver.parse_ts_request(data)


def test_parse_ts_request_too_long():
    data = b"\x30\x82" + struct.pack(">H", winver.MAX_TSREQUEST) + b"\x00" * winver.MAX_TSREQUEST
    with pytest.raises(ValueError, match="too long"):
        winver.parse_ts_request(data)


@pytest.mark.parametrize("token", [
    b"",
    challenge()[:55],  # урезан до поля Version
    b"NTLMSSX\x00" + challenge()[8:],
    challenge()[:8] + struct.pack("<I", 1) + challenge()[12:],  # не CHALLENGE
    challenge(flags=0xE28A8215 & ~winver.NEGOTIATE_VERSION),  # Version не заявлен
    challenge(name_offset=48),  # данные полей с 48: поля Version в сообщении нет
    challenge((0, 0, 0)),
    challenge((6, 0, 0)),
    challenge((99, 1, 7601)),
])
def test_ntlm_version_rejects(token):
    assert winver.ntlm_version(token) is None


# ---------------------------------------------------------------- выпуски
@pytest.mark.parametrize(("nt", "name", "eol"), [
    ((5, 2, 3790), "Windows Server 2003 / Windows XP x64", "2015-07-14"),
    ((6, 0, 6000), "Windows Vista", "2017-04-11"),
    ((6, 0, 6001), "Windows Server 2008 SP1 / Windows Vista SP1", "2020-01-14"),
    ((6, 0, 6002), "Windows Server 2008 SP2 / Windows Vista SP2", "2020-01-14"),
    ((6, 0, 6003), "Windows Server 2008 SP2 / Windows Vista SP2", "2020-01-14"),
    ((6, 1, 7600), "Windows Server 2008 R2 RTM / Windows 7 RTM", "2020-01-14"),
    ((6, 1, 7601), "Windows Server 2008 R2 SP1 / Windows 7 SP1", "2020-01-14"),
    ((6, 2, 9200), "Windows Server 2012 / Windows 8", "2023-10-10"),
    ((6, 3, 9600), "Windows Server 2012 R2 / Windows 8.1", "2023-10-10"),
])
def test_nt_release(nt, name, eol):
    rel = winver.nt_release(*nt)
    assert rel is not None and (rel.name, rel.eol) == (name, eol)


def test_nt_release_esu_and_supported():
    assert "2023-01-10" in winver.nt_release(6, 1, 7601).esu and "2024-01-09" in winver.nt_release(6, 0, 6002).esu
    assert "2026-10-13" in winver.nt_release(6, 3, 9600).esu
    # 10.0 - Windows 10/11 и Server 2016-2025: по одной версии клиент и сервер не различить
    for build in (14393, 17763, 20348, 26100, 10240):
        assert winver.nt_release(10, 0, build) is None
    assert winver.nt_release(6, 4, 9841) is None


@pytest.mark.parametrize(("version", "name"), [
    ("6.0", "Windows Server 2003 / Windows XP x64"),
    ("7.0", "Windows Server 2008 / Windows Vista"),
    ("7.5", "Windows Server 2008 R2 / Windows 7"),
    ("8.0", "Windows Server 2012 / Windows 8"),
    ("8.5", "Windows Server 2012 R2 / Windows 8.1"),
    ("10.0", None),
    ("", None),
    ("7", None),
    ("x.5", None),
])
def test_iis_release(version, name):
    rel = winver.iis_release(version)
    assert (rel.name if rel else None) == name


# ---------------------------------------------------------------- находка
def test_finding_from_rdp_wins_over_iis():
    items = [{"port": 443, "scheme": "https", "svc": {"product": "iis", "version": "7.5",
                                                      "evidence": "server: Microsoft-IIS/7.5"}},
             {"port": 3389, "service": "rdp", "rdp": {"protocol": "hybrid", "version": "6.0.6002"}}]
    out = winver.findings(IP, items, "www.example.invalid")
    assert len(out) == 1
    f = out[0]
    assert (f["source"], f["rule_id"], f["severity"], f["location"]) == ("edge", "edge.os_eol", "high", f"{IP}:3389")
    assert f["title"] == "Windows Server 2008 SP2 / Windows Vista SP2 is out of support"
    assert "Windows 6.0 build 6002" in f["evidence"] and "2020-01-14" in f["evidence"] and "no login" in f["evidence"]
    assert f["references"] == ["https://learn.microsoft.com/lifecycle/products/windows-server-2008"]
    assert "VPN" in f["remediation"] and f["description"]


def test_finding_rdp_2008_r2_and_ipv6():
    items = [{"port": 3390, "rdp": {"protocol": "hybrid", "version": "6.1.7601"}}]
    f = winver.findings("2001:db8::10", items)[0]
    assert f["title"] == "Windows Server 2008 R2 SP1 / Windows 7 SP1 is out of support"
    assert f["location"] == "[2001:db8::10]:3390"


def test_finding_from_iis_is_marked_less_certain():
    items = [{"port": 80, "scheme": "http", "svc": {"product": "nginx", "version": "1.24.0"},
              "services": [{"product": "iis", "version": "8.5",
                            "evidence": "error page: <title>IIS 8.5 Detailed Error"}]}]
    f = winver.findings(IP, items)[0]
    assert f["title"] == "Windows Server 2012 R2 / Windows 8.1 is likely out of support (IIS 8.5)"
    assert f["location"] == f"http://{IP}:80" and f["severity"] == "high"
    assert "inferred from the web server" in f["evidence"] and "RDP did not give the version" in f["evidence"]
    assert "2026-10-13" in f["evidence"]


def test_iis_behind_nat_when_rdp_is_supported():
    items = [{"port": 3389, "rdp": {"protocol": "hybrid", "version": "10.0.20348"}},
             {"port": 443, "scheme": "https", "svc": {"product": "iis", "version": "7.5", "evidence": "server: x"}}]
    f = winver.findings(IP, items, "www.example.invalid")[0]
    assert f["location"] == "https://www.example.invalid:443"
    assert f["title"].startswith("Windows Server 2008 R2 / Windows 7 is likely") and "behind NAT" in f["evidence"]


@pytest.mark.parametrize("items", [
    [{"port": 3389, "rdp": {"protocol": "hybrid", "version": "10.0.17763"}}],
    [{"port": 443, "scheme": "https", "svc": {"product": "iis", "version": "10.0"}}],
    [{"port": 443, "scheme": "https", "svc": {"product": "iis", "version": ""}}],
    [{"port": 3389, "rdp": {"protocol": "ssl"}}],
    [{"port": 3389, "rdp": {"protocol": "hybrid", "version": "6.0"}}],
    [{"port": 3389, "rdp": {"protocol": "hybrid", "version": "6.0.6002.1"}}],
    [{"port": 3389, "rdp": {"protocol": "hybrid", "version": "a.b.c"}}],
    [{"port": 3389, "rdp": "6.0.6002"}],
    # RDP не ответил вовремя: по IIS на этот раз не судим
    [{"port": 3389, "rdp": {"error": "time limit", "complete": False}},
     {"port": 443, "scheme": "https", "svc": {"product": "iis", "version": "7.5"}}],
])
def test_no_finding(items):
    assert winver.findings(IP, items) == []


def test_complete():
    assert winver.complete([{"port": 80}, {"port": 3389, "rdp": {"protocol": "ssl"}}])
    assert winver.complete([{"port": 3389, "rdp": {"protocol": "hybrid", "error": "CredSSP error 0xc000006d"}}])
    assert not winver.complete([{"port": 3389, "rdp": {"protocol": "hybrid", "error": "time limit",
                                                       "complete": False}}])


# ---------------------------------------------------------------- проба на локальном сервере
def _tls_ctx(tmp_path) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rdp.example.invalid")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return ctx


class Rdp:
    """Сервер RDP: Connection Confirm, TLS, ответ CredSSP. Записывает, что прислал клиент (после ответа - тоже)."""

    def __init__(self, ctx, cc: bytes = confirm(), reply: bytes | None = None, hang: bool = False):
        self.ctx, self.cc, self.reply, self.hang = ctx, cc, reply, hang
        self.got: list[bytes] = []
        self.after: list[bytes] = []

    async def handler(self, reader, writer):
        try:
            req = await reader.readexactly(19)
            if req != winver.X224_REQUEST:
                return  # приветствие, TLS и GET / других проб - не RDP-запрос
            self.got.append(req)
            writer.write(self.cc)
            await writer.drain()
            if self.cc != confirm(winver.PROTOCOL_HYBRID):
                return
            await writer.start_tls(self.ctx)
            self.got.append(await winver._read_der(reader))
            if self.hang:
                await asyncio.sleep(1)
                return
            writer.write(self.reply if self.reply is not None else winver.ts_request(challenge(), 3))
            await writer.drain()
            if self.reply is None:  # что клиент пришлет после CHALLENGE (должен только закрыть соединение)
                self.after.append(await asyncio.wait_for(reader.read(4096), 2))
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, TimeoutError, ValueError):
            pass
        finally:
            writer.close()


async def _serve(rdp: Rdp):
    server = await asyncio.start_server(rdp.handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def test_probe_reads_version_without_login(tmp_path):
    rdp = Rdp(_tls_ctx(tmp_path))
    server, port = await _serve(rdp)
    async with server:
        out = await winver.probe(GUARD, "127.0.0.1", port)
    assert out == {"protocol": "hybrid", "version": "6.0.6002"}
    # только два сообщения: X.224 Connection Request и NTLM NEGOTIATE; AUTHENTICATE нет, соединение закрыто
    assert rdp.got == [winver.X224_REQUEST, winver.ts_request(winver.NTLM_NEGOTIATE)]
    assert rdp.after == [b""]
    assert not any(n in json.dumps(out) for n in NAMES)


async def test_probe_speaks_tls10_like_server_2008(tmp_path):
    """RDP на Server 2008 SP2 и 2008 R2 без обновлений умеет только TLS 1.0 (шифры AES-CBC с SHA-1)."""
    ctx = _tls_ctx(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0")
    rdp = Rdp(ctx, reply=winver.ts_request(challenge((6, 1, 7601)), 2))
    server, port = await _serve(rdp)
    async with server:
        out = await winver.probe(GUARD, "127.0.0.1", port)
    assert out == {"protocol": "hybrid", "version": "6.1.7601"}
    # без пустой записи перед данными: CredSSP настоящего Server 2008 R2 (6.1.7601) отвечает на нее alert
    # internal_error, а CPython в TLS 1.0 с CBC шлет ее по умолчанию (проверено на стенде 12.12)
    assert winver._tls_ctx().options & winver.OP_DONT_INSERT_EMPTY_FRAGMENTS


@pytest.mark.parametrize(("cc", "expect"), [
    (confirm(winver.PROTOCOL_SSL), {"protocol": "ssl"}),
    (confirm(None), {"protocol": "rdp"}),
    (confirm(2, kind=0x03), {"protocol": "failure", "failure": 2}),
])
async def test_probe_without_nla_gives_no_version(tmp_path, cc, expect):
    rdp = Rdp(_tls_ctx(tmp_path), cc)
    server, port = await _serve(rdp)
    async with server:
        assert await winver.probe(GUARD, "127.0.0.1", port) == expect
    assert rdp.got == [winver.X224_REQUEST]  # TLS и CredSSP не начинались


@pytest.mark.parametrize(("reply", "error"), [
    (error_reply(), "CredSSP error 0xc000006d"),
    (winver.ts_request(challenge(flags=0xE08A8215)), "no NTLM version"),
    (winver.ts_request(b"garbage"), "no NTLM version"),
    (b"\x30\x84\x00\x00\x00\x01\x00", "ValueError: DER: unsupported length"),
    (b"\x04\x02ab", "ValueError: not a TSRequest"),
])
async def test_probe_bad_credssp_reply(tmp_path, reply, error):
    server, port = await _serve(Rdp(_tls_ctx(tmp_path), reply=reply))
    async with server:
        out = await winver.probe(GUARD, "127.0.0.1", port)
    assert out["protocol"] == "hybrid" and out["error"].startswith(error) and "version" not in out
    assert out.get("complete", True)  # ответ получен: прежняя находка закрывается по нему


async def test_probe_dropped_mid_credssp_is_incomplete(tmp_path):
    """Ответ урезан, соединение оборвано посреди CredSSP (перегруженный сервер): результат на этот раз неизвестен,
    прежняя находка edge.os_eol не закрывается (иначе она мигала бы)."""
    server, port = await _serve(Rdp(_tls_ctx(tmp_path), reply=winver.ts_request(challenge())[:40]))
    async with server:
        out = await winver.probe(GUARD, "127.0.0.1", port)
    assert out["protocol"] == "hybrid" and out["error"].startswith("IncompleteReadError")
    assert out["complete"] is False and not winver.complete([{"port": port, "rdp": out}])


async def test_probe_time_limit_keeps_previous_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(winver, "STEP_TIMEOUT", 0.3)
    server, port = await _serve(Rdp(_tls_ctx(tmp_path), hang=True))
    async with server:
        out = await winver.probe(GUARD, "127.0.0.1", port)
    assert out == {"protocol": "hybrid", "error": "time limit", "complete": False}
    assert not winver.complete([{"port": port, "rdp": out}])


async def test_probe_not_rdp():
    async def ssh(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6\r\n")
        await writer.drain()
        writer.close()

    async def huge(reader, writer):
        await reader.read(64)
        writer.write(b"\x03\x00\xff\xff" + b"\x00" * 64)  # TPKT длиннее MAX_PDU
        await writer.drain()
        writer.close()

    for handler in (ssh, huge):
        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        async with server:
            assert await winver.probe(GUARD, "127.0.0.1", server.sockets[0].getsockname()[1]) is None


async def test_probe_silent_port(monkeypatch):
    monkeypatch.setattr(winver, "CC_TIMEOUT", 0.3)

    async def silent(reader, writer):
        await asyncio.sleep(1)
        writer.close()

    server = await asyncio.start_server(silent, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert await winver.probe(GUARD, "127.0.0.1", port) is None
        # молчит, а это 3389 (открыт по скану портов): перегружен или сеть - результат неизвестен, покрытие неполное
        monkeypatch.setattr(winver, "RDP_PORTS", frozenset({port}))
        out = await winver.probe(GUARD, "127.0.0.1", port)
        assert out == {"error": "no answer to the RDP connection request", "complete": False}


async def test_probe_rdp_port_reset_is_incomplete(monkeypatch):
    async def reset(reader, writer):
        await reader.read(64)
        writer.transport.abort()  # RST вместо Connection Confirm

    server = await asyncio.start_server(reset, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert await winver.probe(GUARD, "127.0.0.1", port) is None
        monkeypatch.setattr(winver, "RDP_PORTS", frozenset({port}))
        assert (await winver.probe(GUARD, "127.0.0.1", port))["complete"] is False


async def test_probe_rdp_port_without_connection(monkeypatch):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert await winver.probe(GUARD, "127.0.0.1", port) is None
    monkeypatch.setattr(winver, "RDP_PORTS", frozenset({port}))
    # порт был открыт по скану портов, а соединения нет: результат неизвестен, прежняя находка остается
    assert await winver.probe(GUARD, "127.0.0.1", port) == {"error": "no connection", "complete": False}


# ---------------------------------------------------------------- inspect_port
async def test_inspect_rdp_port_skips_other_probes(tmp_path, monkeypatch):
    rdp = Rdp(_tls_ctx(tmp_path))
    server, port = await _serve(rdp)
    monkeypatch.setattr(winver, "RDP_PORTS", frozenset({port}))
    async with server:
        item, extra = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert item == {"port": port, "service": "rdp", "rdp": {"protocol": "hybrid", "version": "6.0.6002"}}
    assert extra == [] and len(rdp.got) == 2
    f = winver.findings("127.0.0.1", [item])[0]
    assert f["title"] == "Windows Server 2008 SP2 / Windows Vista SP2 is out of support"
    assert not any(n in json.dumps([item, f]) for n in NAMES)


async def test_inspect_rdp_on_odd_silent_port(tmp_path):
    """RDP на нестандартном порту молчит, TLS и GET / не понимает: служба не узнана - пробуем рукопожатие RDP."""
    rdp = Rdp(_tls_ctx(tmp_path), reply=winver.ts_request(challenge((6, 1, 7601)), 3))
    server, port = await _serve(rdp)
    async with server:
        item, _ = await external.inspect_port(GUARD, "127.0.0.1", port, None, None, None)
    assert item["service"] == "rdp" and item["rdp"] == {"protocol": "hybrid", "version": "6.1.7601"}
    assert "http" not in item and "scheme" not in item and "svc" not in item
