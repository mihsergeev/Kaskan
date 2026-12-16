"""Разбор и нормализация целей.

Один объект должен иметь одно написание: «Example.COM», «https://example.com/»
и «example.com» - это один сайт. Нормализованная форма хранится в assets.target.

  site     https://host[:port]   (по умолчанию https, путь отбрасывается)
  cluster  https://host[:port]   (API Kubernetes)
  host     IP-адрес или имя хоста
  network  подсеть в виде CIDR
"""

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    """Недопустимая цель. Текст - машинный код для интерфейса."""


@dataclass(frozen=True)
class Parsed:
    kind: str
    target: str  # нормализованная строка для базы
    host: str | None = None  # имя или IP (для site/host/cluster)
    port: int | None = None
    scheme: str | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    @property
    def ip(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
        if self.host is None:
            return None
        try:
            return ipaddress.ip_address(self.host)
        except ValueError:
            return None


def normalize_hostname(raw: str) -> str:
    host = raw.strip().rstrip(".").lower()
    if not host or len(host) > 253:
        raise TargetError("bad_hostname")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("bad_hostname") from None
    labels = host.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise TargetError("bad_hostname")
    if labels[-1].isdigit():
        raise TargetError("bad_hostname")
    return host


def _host(raw: str) -> str:
    """IP (с нормализацией) или имя хоста."""
    raw = raw.strip()
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        return normalize_hostname(raw)


def _url(raw: str, default_port: int | None) -> Parsed:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise TargetError("bad_scheme")
    if parts.username or parts.password:
        raise TargetError("credentials_in_url")
    if not parts.hostname:
        raise TargetError("bad_hostname")
    host = _host(parts.hostname)
    try:
        port = parts.port
    except ValueError:
        raise TargetError("bad_port") from None
    std = 443 if parts.scheme == "https" else 80
    if port is None:
        port = default_port or std
    shown_host = f"[{host}]" if ":" in host else host
    target = f"{parts.scheme}://{shown_host}" + ("" if port == std else f":{port}")
    return Parsed(kind="", target=target, host=host, port=port, scheme=parts.scheme)


def parse(kind: str, raw: str) -> Parsed:
    if not raw or len(raw) > 255 or any(c.isspace() for c in raw.strip()):
        raise TargetError("bad_target")
    if kind == "site":
        p = _url(raw, None)
        return Parsed("site", p.target, p.host, p.port, p.scheme)
    if kind == "cluster":
        p = _url(raw, 6443 if ":" not in raw.split("://")[-1] else None)
        return Parsed("cluster", p.target, p.host, p.port, p.scheme)
    if kind == "host":
        host = _host(raw)
        return Parsed("host", host, host)
    if kind == "network":
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            raise TargetError("bad_network") from None
        return Parsed("network", str(net), network=net)
    raise TargetError("bad_kind")


def parse_asset(asset) -> Parsed:
    return parse(asset.kind, asset.target)
