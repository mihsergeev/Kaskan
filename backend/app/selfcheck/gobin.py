"""Модули Go из бинарника коллектора: тот же buildinfo, что читает `go version -m`.

Компилятор Go (1.18+) кладет в бинарник секцию .go.buildinfo: заголовок из 32 байт с меткой
"\\xff Go buildinf:", затем две строки с длиной в varint - версия Go и modinfo (строки
path/mod/dep/=>, обрамленные 16-байтными метками). Разбор офлайн и без запуска бинарника:
так панель видит зависимости ровно тех сборок, которые раздает (app/collector/dist.py).
"""

from dataclasses import dataclass, field

MAGIC = b"\xff Go buildinf:"
HEADER = 32
FLAG_INLINE = 0x2  # Go 1.18+: строки лежат прямо за заголовком
MAX_STRING = 1 << 20


@dataclass
class BuildInfo:
    go: str = ""
    path: str = ""
    main: tuple[str, str] = ("", "")
    deps: dict[str, str] = field(default_factory=dict)


def _varstr(data: bytes, pos: int) -> tuple[bytes, int]:
    n = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise ValueError("bad_buildinfo")
        b = data[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        if b < 0x80:
            break
        shift += 7
    if n > MAX_STRING or pos + n > len(data):
        raise ValueError("bad_buildinfo")
    return data[pos:pos + n], pos + n


def parse(data: bytes) -> BuildInfo:
    start = 0
    while (i := data.find(MAGIC, start)) >= 0:
        start = i + 1
        if i + HEADER > len(data) or not data[i + 15] & FLAG_INLINE:
            continue  # формат до Go 1.18 или метка в строке кода, а не в секции
        try:
            version, pos = _varstr(data, i + HEADER)
            mod, _ = _varstr(data, pos)
        except ValueError:
            continue
        if not version.startswith(b"go"):
            continue
        info = BuildInfo(go=version.decode("utf-8", "replace"))
        # метки по краям modinfo двоичные: срезаются до декодирования
        if len(mod) >= 33 and mod[-17:-16] == b"\n":
            _modinfo(info, mod[16:-16].decode("utf-8", "replace"))
        return info
    raise ValueError("no_buildinfo")


def _modinfo(info: BuildInfo, text: str) -> None:
    last = ""
    for line in text.splitlines():
        parts = line.split("\t")
        if parts[0] == "path" and len(parts) > 1:
            info.path = parts[1]
        elif parts[0] == "mod" and len(parts) > 2:
            info.main = (parts[1], parts[2])
        elif parts[0] == "dep" and len(parts) > 2:
            last = parts[1]
            info.deps[last] = parts[2]
        elif parts[0] == "=>" and len(parts) > 2 and last:
            # replace: в бинарнике собрана замена, уязвимость ищем у нее
            del info.deps[last]
            last = parts[1]
            info.deps[last] = parts[2]


def _go_version(go: str) -> str:
    """go1.27.4 (или go1.27.4 X:boringcrypto) -> 1.27.4."""
    return go.split()[0].removeprefix("go") if go else ""


def cyclonedx(infos: list[BuildInfo], name: str, version: str, timestamp: str) -> dict:
    """CycloneDX в том виде, как его пишет Trivy для бинарников Go: модули и stdlib.

    Без случайных полей (serialNumber, текущее время): одинаковые сборки дают одинаковый SBOM,
    и самопроверка не пишет новый снимок без изменений."""
    comps: dict[str, dict] = {}

    def add(path: str, ver: str, cpe: str = "") -> None:
        if not path or not ver or ver == "(devel)":
            return
        purl = f"pkg:golang/{path}@{ver}"
        comp = {"bom-ref": purl, "type": "library", "name": path, "version": ver, "purl": purl,
                "properties": [{"name": "aquasecurity:trivy:PkgType", "value": "gobinary"}]}
        if cpe:
            comp["cpe"] = cpe
        comps[purl] = comp

    for info in infos:
        go = _go_version(info.go)
        if go:
            add("stdlib", f"v{go}", f"cpe:2.3:a:golang:go:{go}:-:*:*:*:*:*:*")
        add(*info.main)
        for path, ver in info.deps.items():
            add(path, ver)
    meta: dict = {"component": {"type": "application", "name": name, "version": version}}
    if timestamp:
        meta["timestamp"] = timestamp
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": meta,
            "components": [comps[k] for k in sorted(comps)]}
