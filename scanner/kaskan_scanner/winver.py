"""Версия Windows по сети и находка «Windows вне поддержки» (внешний скан, источник edge, правило edge.os_eol).

RDP - на порту 3389 и на молчащих портах, где служба не узнана. Как nmap rdp-ntlm-info: только начало рукопожатия,
без входа:
1. X.224 Connection Request с RDP_NEG_REQ (requestedProtocols = PROTOCOL_SSL | PROTOCOL_HYBRID). Ответ - X.224
   Connection Confirm: RDP_NEG_RSP с выбранным протоколом, RDP_NEG_FAILURE или (старые серверы) без согласования.
2. Сервер выбрал HYBRID (CredSSP, NLA): TLS без проверки сертификата (RDP на Server 2008 и 2008 R2 без обновлений
   умеет только TLS 1.0), затем TSRequest (DER) с NTLM NEGOTIATE (флаг NEGOTIATE_VERSION).
3. Ответный TSRequest несет NTLM CHALLENGE: из него берется только поле Version (major, minor, build). Имена домена
   и хоста из target info не читаются и не хранятся. AUTHENTICATE не отправляется: входа нет, соединение закрывается.
Сервер выбрал SSL или стандартную безопасность RDP (NLA не требуется, Server 2003) - версии нет.
Ответ - недоверенный ввод: размеры ограничены (MAX_PDU, MAX_TSREQUEST), DER разбирается строго, у каждого шага свой
таймаут и общий BUDGET.

Запасной признак - версия IIS (fingerprint, svc iis): IIS 5.0-8.5 выходит только с одним выпуском Windows
(IIS_NT); IIS 10.0 - любой Windows с 2016, версию ОС не дает. Уверенность ниже, чем у RDP: заголовок Server может
прийти с сервера за прокси или NAT, это сказано в названии и доказательстве находки.

NT-версия -> выпуск (nt_release): клиент и сервер одной версии по сети не различить (6.1 - и Windows 7, и Server
2008 R2), поэтому в названии оба. 10.0 (Windows 10/11 и Server 2016-2025) находку не дает.

Находка edge.os_eol (high) - одна на адрес. Версия по RDP важнее IIS; IIS - только если RDP версию не дал или дал
поддерживаемую (тогда IIS на этом адресе - другой сервер за NAT). RDP не ответил вовремя - покрытие edge неполное
(прежняя находка не закрывается, complete), и запасной признак по IIS на этом адресе не используется. На порту 3389
неполным результатом считаются и молчание или обрыв на запросе X.224, и обрыв посреди TLS / CredSSP; «не RDP»
(None) там - только ответ, который не TPKT.
"""

import asyncio
import contextlib
import ssl
import struct
import warnings
from dataclasses import dataclass

from kaskan_scanner import fingerprint
from kaskan_scanner.findings import make
from kaskan_scanner.guard import Guard
from kaskan_scanner.text import clean

SOURCE = "edge"
RULE = "edge.os_eol"
RDP_PORTS = frozenset({3389})
CC_TIMEOUT = 4.0  # ответ X.224: сервер RDP отвечает сразу
STEP_TIMEOUT = 6.0  # рукопожатие TLS, ответ CredSSP
BUDGET = 15.0  # вся проба порта
MAX_PDU = 512  # X.224 Connection Confirm - 19 байт
MAX_TSREQUEST = 16 * 1024  # NTLM CHALLENGE с target info - обычно меньше 1 КБ
MAX_FIELDS = 16

PROTOCOL_RDP, PROTOCOL_SSL, PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX = 0, 1, 2, 8
PROTOCOLS = {PROTOCOL_RDP: "rdp", PROTOCOL_SSL: "ssl", PROTOCOL_HYBRID: "hybrid", PROTOCOL_HYBRID_EX: "hybrid_ex"}

X224_REQUEST = bytes([
    0x03, 0x00, 0x00, 0x13,  # TPKT: версия 3, длина 19
    0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00,  # X.224 CR: LI 14, код CR, DST-REF, SRC-REF, класс 0
    0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,  # RDP_NEG_REQ: PROTOCOL_SSL | PROTOCOL_HYBRID
])
NEGOTIATE_VERSION = 0x02000000
# UNICODE, OEM, REQUEST_TARGET, SIGN, SEAL, LM_KEY, NTLM, ALWAYS_SIGN, EXTENDED_SESSIONSECURITY, VERSION, 128,
# KEY_EXCH, 56 - как у nmap rdp-ntlm-info
NEGOTIATE_FLAGS = 0xE20882B7
NTLM_NEGOTIATE = (b"NTLMSSP\x00" + struct.pack("<II", 1, NEGOTIATE_FLAGS) + b"\x00" * 16
                  + bytes([10, 0]) + struct.pack("<H", 17763) + b"\x00\x00\x00\x0f")  # Version клиента, ревизия 15
CREDSSP_VERSION = 6
OP_DONT_INSERT_EMPTY_FRAGMENTS = getattr(ssl, "OP_DONT_INSERT_EMPTY_FRAGMENTS", 0x800)  # SSL_OP_ в OpenSSL 3


# ---------------------------------------------------------------- X.224
@dataclass(frozen=True)
class Negotiation:
    protocol: str  # rdp, ssl, hybrid, hybrid_ex, other, failure
    selected: int = -1
    failure: int = 0


def parse_confirm(data: bytes) -> Negotiation | None:
    """X.224 Connection Confirm целиком (TPKT); None - это не ответ сервера RDP."""
    if len(data) < 11 or len(data) > MAX_PDU or data[0] != 3 or data[1] != 0:
        return None
    if struct.unpack_from(">H", data, 2)[0] != len(data) or data[4] + 5 != len(data) or data[5] & 0xF0 != 0xD0:
        return None
    neg = data[11:]
    if not neg:
        return Negotiation("rdp", PROTOCOL_RDP)  # сервер без согласования: стандартная безопасность RDP
    if len(neg) != 8:
        return None
    kind, _flags, size, value = struct.unpack("<BBHI", neg)
    if size != 8:
        return None
    if kind == 0x02:  # RDP_NEG_RSP
        return Negotiation(PROTOCOLS.get(value, "other"), value)
    if kind == 0x03:  # RDP_NEG_FAILURE
        return Negotiation("failure", failure=value)
    return None


# ---------------------------------------------------------------- CredSSP (DER)
def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    if n < 0x100:
        return bytes([tag, 0x81, n]) + body
    return bytes([tag, 0x82]) + struct.pack(">H", n) + body


def ts_request(token: bytes, version: int = CREDSSP_VERSION) -> bytes:
    """TSRequest {version [0], negoTokens [1] SEQUENCE OF {negoToken [0] OCTET STRING}}."""
    item = _der(0x30, _der(0xA0, _der(0x04, token)))
    return _der(0x30, _der(0xA0, _der(0x02, bytes([version]))) + _der(0xA1, _der(0x30, item)))


def _tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(тег, начало и конец значения) элемента DER в data[pos:end]; ValueError - битый элемент."""
    if end - pos < 2:
        raise ValueError("DER: truncated")
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        size = first
    elif first in (0x81, 0x82):
        n = first & 0x7F
        if end - pos < n:
            raise ValueError("DER: truncated length")
        size = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    else:
        raise ValueError("DER: unsupported length")
    if size > end - pos:
        raise ValueError("DER: length past the end")
    return tag, pos, pos + size


def _expect(data: bytes, pos: int, end: int, tag: int) -> tuple[int, int]:
    got, start, stop = _tlv(data, pos, end)
    if got != tag:
        raise ValueError(f"DER: tag 0x{got:02x} instead of 0x{tag:02x}")
    return start, stop


@dataclass(frozen=True)
class CredSSP:
    token: bytes = b""  # первый negoToken (NTLM)
    error: int | None = None  # errorCode сервера (NTSTATUS)


def parse_ts_request(data: bytes) -> CredSSP:
    """Ответ сервера CredSSP; ValueError - не TSRequest или битый DER."""
    if len(data) > MAX_TSREQUEST:
        raise ValueError("TSRequest: too long")
    start, end = _expect(data, 0, len(data), 0x30)
    fields: dict[int, tuple[int, int]] = {}
    pos, count = start, 0
    while pos < end:
        count += 1
        if count > MAX_FIELDS:
            raise ValueError("TSRequest: too many fields")
        tag, a, b = _tlv(data, pos, end)
        fields.setdefault(tag, (a, b))
        pos = b
    if 0xA4 in fields:  # errorCode [4] INTEGER
        a, b = _expect(data, *fields[0xA4], 0x02)
        if not 1 <= b - a <= 5:
            raise ValueError("TSRequest: bad errorCode")
        return CredSSP(error=int.from_bytes(data[a:b], "big") & 0xFFFFFFFF)
    if 0xA1 not in fields:
        raise ValueError("TSRequest: no negoTokens")
    a, b = _expect(data, *fields[0xA1], 0x30)  # SEQUENCE OF
    a, b = _expect(data, a, b, 0x30)  # первый NegoDataItem
    a, b = _expect(data, a, b, 0xA0)  # negoToken [0]
    a, b = _expect(data, a, b, 0x04)  # OCTET STRING
    return CredSSP(token=data[a:b])


def ntlm_version(token: bytes) -> tuple[int, int, int] | None:
    """(major, minor, build) из NTLM CHALLENGE; None - не CHALLENGE, нет поля Version или оно не похоже на правду."""
    if len(token) < 56 or token[:8] != b"NTLMSSP\x00" or struct.unpack_from("<I", token, 8)[0] != 2:
        return None
    if not struct.unpack_from("<I", token, 20)[0] & NEGOTIATE_VERSION:
        return None
    # данные TargetName и TargetInfo идут после Version: смещение непустого поля меньше 56 - поля Version нет
    for at in (12, 40):
        size, _max, offset = struct.unpack_from("<HHI", token, at)
        if size and offset < 56:
            return None
    major, minor, build = token[48], token[49], struct.unpack_from("<H", token, 50)[0]
    if not 5 <= major <= 10 or minor > 9 or not build:
        return None
    return major, minor, build


# ---------------------------------------------------------------- проба
def _tls_ctx() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # сертификат RDP самоподписанный, он не нужен
    # CPython в TLS 1.0 с CBC шлет перед данными пустую запись (защита от BEAST), CredSSP на Server 2008 R2 отвечает
    # на нее alert internal_error (проверено на 6.1.7601, 12.12). Секретов проба не передает - пустые записи не нужны
    ctx.options |= OP_DONT_INSERT_EMPTY_FRAGMENTS
    with warnings.catch_warnings(), contextlib.suppress(ValueError, ssl.SSLError):
        warnings.simplefilter("ignore", DeprecationWarning)
        # RDP на Server 2008 SP2 и 2008 R2 без обновлений - только TLS 1.0 с шифрами того времени
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


class _NotRdp(Exception):
    pass


async def _read_der(reader: asyncio.StreamReader) -> bytes:
    head = await asyncio.wait_for(reader.readexactly(2), STEP_TIMEOUT)
    if head[0] != 0x30:
        raise ValueError("not a TSRequest")
    extra = b""
    if head[1] < 0x80:
        size = head[1]
    elif head[1] in (0x81, 0x82):
        extra = await asyncio.wait_for(reader.readexactly(head[1] & 0x7F), STEP_TIMEOUT)
        size = int.from_bytes(extra, "big")
    else:
        raise ValueError("DER: unsupported length")
    if 2 + len(extra) + size > MAX_TSREQUEST:
        raise ValueError("TSRequest: too long")
    return head + extra + await asyncio.wait_for(reader.readexactly(size), STEP_TIMEOUT)


async def _handshake(guard: Guard, ip: str, port: int, out: dict) -> None:
    try:
        reader, writer = await fingerprint._open(guard, ip, port)
    except (OSError, TimeoutError) as exc:
        if port in RDP_PORTS:  # порт открыт по скану портов: ответ на этот раз неизвестен
            out.update(error="no connection", complete=False)
            return
        raise _NotRdp from exc
    try:
        writer.write(X224_REQUEST)
        await writer.drain()
        try:
            head = await asyncio.wait_for(reader.readexactly(4), CC_TIMEOUT)
            if head[0] != 3 or head[1] != 0 or not 11 <= int.from_bytes(head[2:4], "big") <= MAX_PDU:
                raise _NotRdp
            rest = await asyncio.wait_for(reader.readexactly(int.from_bytes(head[2:4], "big") - 4), CC_TIMEOUT)
        except (OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
            if port in RDP_PORTS:
                # 3389 открыт по скану портов, но молчит или оборвал соединение (перегружен): ответ на этот раз
                # неизвестен, а не «не RDP» - иначе находка закрывалась бы и открывалась снова
                out.update(error="no answer to the RDP connection request", complete=False)
                return
            raise _NotRdp from exc  # молчит или закрыл соединение: не RDP
        neg = parse_confirm(head + rest)
        if neg is None:
            raise _NotRdp
        out["protocol"] = neg.protocol
        if neg.protocol == "failure":
            out["failure"] = neg.failure
        if neg.selected != PROTOCOL_HYBRID:
            return  # NLA не выбран: NTLM недоступен без входа
        await asyncio.wait_for(writer.start_tls(_tls_ctx()), STEP_TIMEOUT)
        writer.write(ts_request(NTLM_NEGOTIATE))
        await writer.drain()
        reply = parse_ts_request(await _read_der(reader))
        if reply.error is not None:
            out["error"] = f"CredSSP error 0x{reply.error:08x}"
            return
        version = ntlm_version(reply.token)
        if version is None:
            out["error"] = "no NTLM version"
            return
        out["version"] = f"{version[0]}.{version[1]}.{version[2]}"
    finally:
        writer.close()


async def probe(guard: Guard, ip: str, port: int, *, budget: float = BUDGET) -> dict | None:
    """Рукопожатие RDP до NTLM CHALLENGE (без входа). None - на порту не RDP. Иначе {"protocol": rdp | ssl | hybrid
    | failure..., "version": "6.0.6002"}; "error" - что не так, "complete": False - сбой по времени или соединению,
    результат на этот раз неизвестен (прежние находки не закрываются)."""
    out: dict = {}
    try:
        async with asyncio.timeout(budget):
            await _handshake(guard, ip, port, out)
    except _NotRdp:
        return None
    except TimeoutError:
        if not out and port not in RDP_PORTS:
            return None
        out.update(error="time limit", complete=False)
    except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLEOFError, ssl.SSLZeroReturnError) as exc:
        # RDP подтвержден ответом X.224, а соединение оборвалось посреди TLS / CredSSP: результат на этот раз
        # неизвестен (перегрузка, сеть) - прежняя находка не закрывается
        out.update(error=clean(f"{type(exc).__name__}: {exc}", 120), complete=False)
    except (OSError, ssl.SSLError, ValueError) as exc:
        # RDP подтвержден ответом X.224, дальше сервер ответил не так (alert TLS, ошибка CredSSP, разбор):
        # результат есть, версии нет
        out["error"] = clean(f"{type(exc).__name__}: {exc}", 120)
    return out


def complete(items: list[dict]) -> bool:
    """Пробы RDP на портах адреса прошли без сбоя по времени или соединению."""
    return all((i.get("rdp") or {}).get("complete", True) for i in items if isinstance(i.get("rdp"), dict))


# ---------------------------------------------------------------- выпуски
@dataclass(frozen=True)
class Release:
    name: str
    eol: str  # конец расширенной поддержки (серверного выпуска)
    esu: str = ""  # платные обновления после нее
    ref: str = ""


_ESU_2008 = "paid ESU until 2023-01-10, on Azure until 2024-01-09"
_ESU_2012 = "paid ESU until 2026-10-13"
_LIFECYCLE = "https://learn.microsoft.com/lifecycle/products/"


def nt_release(major: int, minor: int, build: int | None = None) -> Release | None:
    """Выпуск Windows вне поддержки по NT-версии; None - поддерживается или неизвестен (10.0 - Windows 10/11 и Server
    2016-2025 по одной версии не различить)."""
    if (major, minor) == (5, 0):
        return Release("Windows 2000", "2010-07-13")
    if (major, minor) == (5, 1):
        return Release("Windows XP", "2014-04-08")
    if (major, minor) == (5, 2):
        return Release("Windows Server 2003 / Windows XP x64", "2015-07-14")
    if (major, minor) == (6, 0):
        if build == 6000:  # Server 2008 вышел сразу со сборкой 6001
            return Release("Windows Vista", "2017-04-11")
        sp = {6001: " SP1", 6002: " SP2", 6003: " SP2"}.get(build or 0, "")
        return Release(f"Windows Server 2008{sp} / Windows Vista{sp}", "2020-01-14", _ESU_2008,
                       _LIFECYCLE + "windows-server-2008")
    if (major, minor) == (6, 1):
        sp = {7600: " RTM", 7601: " SP1"}.get(build or 0, "")
        return Release(f"Windows Server 2008 R2{sp} / Windows 7{sp}", "2020-01-14", _ESU_2008,
                       _LIFECYCLE + "windows-server-2008-r2")
    if (major, minor) == (6, 2):
        return Release("Windows Server 2012 / Windows 8", "2023-10-10", _ESU_2012, _LIFECYCLE + "windows-server-2012")
    if (major, minor) == (6, 3):
        return Release("Windows Server 2012 R2 / Windows 8.1", "2023-10-10", _ESU_2012,
                       _LIFECYCLE + "windows-server-2012-r2")
    return None


# версия IIS -> NT-версия Windows, с которой она выходит (IIS 10.0 - Windows 10/11 и Server 2016-2025)
IIS_NT = {"5.0": (5, 0), "5.1": (5, 1), "6.0": (5, 2), "7.0": (6, 0), "7.5": (6, 1), "8.0": (6, 2), "8.5": (6, 3)}


def iis_release(version: str) -> Release | None:
    nt = IIS_NT.get(".".join((version or "").split(".")[:2]))
    return nt_release(*nt) if nt else None


def _nt(version: object) -> tuple[int, int, int] | None:
    parts = str(version or "").split(".")
    if len(parts) != 3 or not all(p.isdigit() and len(p) <= 5 for p in parts):
        return None
    major, minor, build = (int(p) for p in parts)
    return major, minor, build


# ---------------------------------------------------------------- находка
DESCRIPTION = (
    "Microsoft no longer releases security updates for this Windows version: new flaws in RDP, SMB, the TCP/IP stack "
    "and IIS stay open, and old Windows servers on the internet are attacked massively (BlueKeep, CVE-2019-0708, in "
    "RDP of Windows 7, Server 2008 R2 and older). The version is read from the network: from the RDP handshake (the "
    "NTLM challenge, without login) or from the IIS version, which ships with one Windows release only.")
REMEDIATION = (
    "Move the services to a supported Windows Server (2019, 2022 or 2025) and decommission the old server; until then "
    "close RDP and the other ports from outside and allow access only over VPN.")


def _support(rel: Release) -> str:
    return f"out of support since {rel.eol}" + (f", {rel.esu}" if rel.esu else "")


def findings(ip: str, items: list[dict], hostname: str | None = None) -> list[dict]:
    """Находка edge.os_eol на адрес по записям его портов (item["rdp"], службы iis) - не больше одной."""
    ports = sorted((i for i in items if isinstance(i, dict) and isinstance(i.get("port"), int)),
                   key=lambda i: i["port"])
    host = f"[{ip}]" if ":" in ip else ip
    for item in ports:
        rdp = item.get("rdp")
        nt = _nt(rdp.get("version")) if isinstance(rdp, dict) else None
        if nt is None or (rel := nt_release(*nt)) is None:
            continue
        return [make(SOURCE, RULE, f"{rel.name} is out of support", "high", f"{host}:{item['port']}",
                     evidence=f"RDP on port {item['port']}: Windows {nt[0]}.{nt[1]} build {nt[2]} from the NTLM "
                              f"challenge of the CredSSP handshake (no login) - {rel.name}, {_support(rel)}; the "
                              "client and server editions share this version number",
                     description=DESCRIPTION, remediation=REMEDIATION, references=[rel.ref] if rel.ref else [])]
    if not complete(ports):
        return []  # RDP на этот раз не ответил: по IIS не судим, прежняя находка остается
    rdp_ok = any(_nt((i.get("rdp") or {}).get("version")) for i in ports if isinstance(i.get("rdp"), dict))
    why = ("RDP on this address reports a supported Windows, so this web server is likely another machine behind NAT"
           if rdp_ok else "RDP did not give the version")
    for item in ports:
        services = [item.get("svc"), *(item.get("services") or [])]
        iis = next((s for s in services if isinstance(s, dict) and s.get("product") == "iis"
                    and iis_release(str(s.get("version") or ""))), None)
        if iis is None:
            continue
        version = clean(str(iis["version"]), 20)
        rel = iis_release(version)
        scheme = "https" if item.get("scheme") == "https" else "http"
        where = f"{scheme}://{hostname}:{item['port']}" if hostname else f"{scheme}://{host}:{item['port']}"
        return [make(SOURCE, RULE, f"{rel.name} is likely out of support (IIS {version})", "high", where,
                     evidence=f"{clean(str(iis.get('evidence') or ''), 120) or f'IIS {version}'} - IIS {version} "
                              f"ships only with {rel.name}, {_support(rel)}; the Windows version is inferred from the "
                              f"web server (it may stand behind a proxy or NAT); {why}",
                     description=DESCRIPTION, remediation=REMEDIATION, references=[rel.ref] if rel.ref else [])]
    return []
