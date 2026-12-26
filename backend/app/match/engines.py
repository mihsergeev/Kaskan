"""Grype и Trivy: второе и третье мнение по тому же SBOM.

Оба запускаются без сети, с готовыми базами из тома vulndb (их качает сервис
feeds), с пределом времени и вывода. SBOM пришел с сервера - это недоверенный
ввод, поэтому движки работают в отдельном контейнере matcher без выхода наружу.
"""

import asyncio
import contextlib
import json
import os
from pathlib import Path

from app.match import versions
from app.match.names import srpm_name
from app.match.osv_engine import Match, vuln_id_of

VULNDB = Path(os.environ.get("KASKAN_VULNDB_DIR", "/vulndb"))
GRYPE_TEMPLATE = Path(__file__).with_name("grype.tmpl")
TRIVY_TEMPLATE = Path(__file__).with_name("trivy.tpl")
MAX_OUTPUT = 128 * 1024 * 1024
TIMEOUT = 600
# Мягкий предел кучи Go для Grype и Trivy: у кучи ближе к пределу сборщик мусора работает чаще,
# и процесс не раздувается до лимита контейнера matcher (память у них общая). Не жесткий предел:
# если живых данных больше, движок не падает, а тратит больше CPU на сборку мусора.
GOMEMLIMIT = os.environ.get("KASKAN_ENGINE_GOMEMLIMIT", "1GiB")

TRIVY_TYPES = {
    "python-pkg": "python", "pip": "python", "pipenv": "python", "poetry": "python",
    "node-pkg": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm",
    "gobinary": "go-module", "gomod": "go-module",
    "jar": "java-archive", "pom": "java-archive", "gradle": "java-archive",
    "rust-binary": "rust-crate", "cargo": "rust-crate",
    "gemspec": "gem", "bundler": "gem", "composer": "php-composer",
}
# Класс os-pkgs Trivy: тип результата (семейство ОС) -> тип пакета. Не Alpine и не Debian/Ubuntu - пакеты rpm
# (redhat, centos, rocky, alma, oracle, amazon, fedora, photon, cbl-mariner, azurelinux, sles, opensuse.*, slem):
# раньше все они шли как deb, и одна CVE пакета RHEL у Grype и Trivy становилась двумя находками.
TRIVY_APK_OS = {"alpine", "wolfi", "chainguard", "minimos"}
TRIVY_DEB_OS = {"debian", "ubuntu", "echo"}
# Пакеты ОС, место находки которых - исходный пакет без версии (как у OSV): rpm:glibc, а не rpm:glibc-common@2.34-100
OS_PKG_TYPES = ("deb", "apk", "rpm")
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
            "negligible": "info", "unknown": "", "": ""}


class EngineError(RuntimeError):
    pass


_TYPE_COMPARE = {"deb": versions.dpkg_compare, "apk": versions.apk_compare, "rpm": versions.rpm_compare,
                 "python": versions.pep440_compare,
                 "npm": versions.semver_compare, "go-module": versions.semver_compare}


def pick_fix(fixes: list[str], installed: str, ptype: str) -> str:
    """Ближайшая версия с исправлением выше установленной. Движки перечисляют
    исправления для всех веток (1.25.8, 1.26.1): нужна та, что подходит нам."""
    compare = _TYPE_COMPARE.get(ptype, versions.natural_compare)
    norm = (lambda v: v.removeprefix("go").removeprefix("v")) if ptype == "go-module" else (lambda v: v)
    above = [f for f in fixes if f and compare(norm(f), norm(installed)) > 0]
    best = ""
    for f in above:
        if not best or compare(norm(f), norm(best)) < 0:
            best = f
    return best


def db_dir(engine: str) -> Path:
    return VULNDB / engine / "current"


def db_version(engine: str) -> str:
    """Метка версии базы: имя каталога, на который указывает current."""
    link = db_dir(engine)
    try:
        return os.path.basename(os.readlink(link))[:64]
    except OSError:
        return ""


async def _run(argv: list[str], env: dict, limit_s: int = TIMEOUT) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp",  # noqa: S108
             **({"GOMEMLIMIT": GOMEMLIMIT} if GOMEMLIMIT else {}), **env},
    )
    out = bytearray()
    err = bytearray()

    async def read_out() -> None:
        while chunk := await proc.stdout.read(1 << 16):
            out.extend(chunk)
            if len(out) > MAX_OUTPUT:
                proc.kill()
                raise EngineError("output larger than limit")

    async def read_err() -> None:
        while chunk := await proc.stderr.read(1 << 14):
            if len(err) < 4000:
                err.extend(chunk)

    try:
        await asyncio.wait_for(asyncio.gather(read_out(), read_err(), proc.wait()), limit_s)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        await proc.wait()
        raise EngineError("timeout") from None
    if proc.returncode != 0:
        raise EngineError(f"exit {proc.returncode}: {err.decode('utf-8', 'replace').strip()[-300:]}")
    return bytes(out)


# ---------------------------------------------------------------- Grype
async def run_grype(sbom_path: str) -> list[Match]:
    if not db_version("grype"):
        raise EngineError("no grype db")
    # свой шаблон: строка JSON на совпадение с нужными полями (полный JSON Grype
    # на сервере с ядром Linux вырастает за сотню мегабайт)
    out = await _run(["grype", f"sbom:{sbom_path}", "-o", "template", "-t", str(GRYPE_TEMPLATE), "--quiet"], {
        "GRYPE_DB_CACHE_DIR": str(db_dir("grype")),
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        # база старше 10 дней - ошибка, а не тихие устаревшие результаты
        "GRYPE_DB_MAX_ALLOWED_BUILT_AGE": "240h",
    })
    # строка за строкой: разобранные словари не копятся рядом с результатом
    found: list[Match] = []
    for line in out.splitlines():
        if line.strip() and (m := _grype_match(json.loads(line))) is not None:
            found.append(m)
    return found


# ---------------------------------------------------------------- Grype: пачка образов
# Каждый запуск Grype (0.121) дважды хэширует всю базу (3.8 ГБ на 12.2026): LoadVulnerabilityDB
# зовет Status(), Reader() - еще раз, хэш безусловный, validate-by-hash-on-start только прячет
# ошибку. Это 7.5 ГБ чтения на запуск через кэш страниц контейнера matcher: база больше лимита
# (3 ГБ), кэш вытесняется целиком, и при запуске на каждый образ (100 образов на сервере
# кластера) matcher часами упирался в лимит (PSI full, major faults; рабочая панель, 12.12).
# Поэтому образы идут в Grype пачками: один SBOM CycloneDX из компонентов нескольких образов,
# bom-ref с префиксом образа. Grype берет выпуск ОС из purl пакета (distro=debian-12), а не из
# SBOM целиком: находки по образам те же, что при отдельных запусках (Debian 10 и 13, Alpine,
# SBOM от Syft и от Trivy вместе - замер на 0.121.3 12.12.2026, tests/test_match_batch.py). Память
# Grype растет с числом компонентов (~31 КБ на компонент): пачка ограничена их числом.
BATCH_COMPONENTS = int(os.environ.get("KASKAN_GRYPE_BATCH_COMPONENTS", "8000"))
BATCH_PREFIX = "kimg"


def _count_components(comps) -> int:
    n = 0
    for c in comps or []:
        if isinstance(c, dict):
            n += 1 + _count_components(c.get("components"))
    return n


def _prefix_components(comps, pre: str, counter: list[int]) -> list:
    out = []
    for c in comps or []:
        if not isinstance(c, dict):
            continue
        c = dict(c)
        ref = c.get("bom-ref")
        if not isinstance(ref, str) or not ref:
            counter[0] += 1
            ref = f"noref{counter[0]}"
        c["bom-ref"] = pre + ref
        if "components" in c:
            c["components"] = _prefix_components(c["components"], pre, counter)
        out.append(c)
    return out


class GrypeBatch:
    """SBOM пачки образов в файле: компоненты пишутся сразу (в памяти - один SBOM образа),
    зависимости - во второй файл, в конце они сливаются. Ключ образа в пачке - его номер."""

    def __init__(self, tmp: str):
        self.path = os.path.join(tmp, "batch.cdx.json")
        self._deps_path = os.path.join(tmp, "batch.deps.json")
        self.keys: list[int] = []
        self.components = 0
        self._wrote = False
        self._out = self._deps = None

    def add(self, key: int, doc: dict) -> None:
        if self._out is None:
            self._out = open(self.path, "w", encoding="utf-8")  # noqa: SIM115 - закрывается в close()
            self._deps = open(self._deps_path, "w", encoding="utf-8")  # noqa: SIM115
            self._out.write('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[')
        pre = f"{BATCH_PREFIX}{key}-"
        comps = _prefix_components(doc.get("components"), pre, [0])
        self.components += _count_components(comps)
        for c in comps:
            if self._wrote:
                self._out.write(",")
            self._wrote = True
            json.dump(c, self._out, separators=(",", ":"), ensure_ascii=False)
        for d in doc.get("dependencies") or []:
            if isinstance(d, dict) and isinstance(d.get("ref"), str):
                dep = {"ref": pre + d["ref"],
                       "dependsOn": [pre + r for r in d.get("dependsOn") or [] if isinstance(r, str)]}
                self._deps.write(("," if self._deps.tell() else "") + json.dumps(dep, separators=(",", ":")))
        self.keys.append(key)

    def close(self) -> None:
        if self._out is None:
            return
        self._deps.close()
        self._out.write('],"dependencies":[')
        with open(self._deps_path, encoding="utf-8") as deps:
            while chunk := deps.read(1 << 20):
                self._out.write(chunk)
        self._out.write("]}")
        self._out.close()
        os.unlink(self._deps_path)
        self._out = None

    def remove(self) -> None:
        self.close()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)


def split_batch(raws, keys) -> dict[int, list[dict]]:
    """Совпадения Grype пачки (сырые словари) по ключам SBOM в пачке. Совпадение без ключа - ошибка
    (раскладывать его некуда, пачка тогда повторяется по одному SBOM)."""
    found: dict[int, list[dict]] = {k: [] for k in keys}
    for raw in raws:
        aid = str((raw.get("artifact") or {}).get("id") or "")
        key, sep, _ = aid.removeprefix(BATCH_PREFIX).partition("-")
        if not aid.startswith(BATCH_PREFIX) or not sep or not key.isdecimal() or int(key) not in found:
            raise EngineError(f"batch: match without image key ({aid[:60]})")
        found[int(key)].append(raw)
    return found


async def _grype_batch_out(batch: GrypeBatch, output: list[str]) -> bytes:
    if not db_version("grype"):
        raise EngineError("no grype db")
    batch.close()
    return await _run(["grype", f"sbom:{batch.path}", *output, "--quiet"], {
        "GRYPE_DB_CACHE_DIR": str(db_dir("grype")),
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_DB_MAX_ALLOWED_BUILT_AGE": "240h",
    })


async def run_grype_batch(batch: GrypeBatch) -> dict[int, list[Match]]:
    """Grype по SBOM пачки образов (свой шаблон, строка на совпадение): совпадения по ключам образов."""
    out = await _grype_batch_out(batch, ["-o", "template", "-t", str(GRYPE_TEMPLATE)])
    raws = (json.loads(line) for line in out.splitlines() if line.strip())
    return {k: [m for raw in v if (m := _grype_match(raw)) is not None]
            for k, v in split_batch(raws, batch.keys).items()}


async def run_grype_batch_json(batch: GrypeBatch) -> dict[int, list[dict]]:
    """Grype по SBOM пачки служб: полный JSON (условие версии и ссылки CVE нужны для отбора,
    app/match/services.py), сырые совпадения по ключам. SBOM служб - десятки компонентов."""
    out = await _grype_batch_out(batch, ["-o", "json"])
    return split_batch(json.loads(out).get("matches") or [], batch.keys)


def parse_grype(doc: dict) -> list[Match]:
    return [m for raw in doc.get("matches") or [] if (m := _grype_match(raw)) is not None]


def _grype_match(m: dict) -> Match | None:
    v = m.get("vulnerability") or {}
    a = m.get("artifact") or {}
    ptype = str(a.get("type") or "")
    name = str(a.get("name") or "")
    version = str(a.get("version") or "")
    if not name or not v.get("id"):
        return None
    related = [str(r.get("id")) for r in m.get("relatedVulnerabilities") or [] if r.get("id")]
    upstream = next((str(u.get("name")) for u in a.get("upstreams") or [] if u.get("name")), "")
    os_pkg = ptype in OS_PKG_TYPES
    # upstream - исходный пакет: Source у deb, имя из SOURCERPM у rpm (glibc для glibc-common), без версии
    src = upstream or name
    key = f"{ptype}:{src}" if os_pkg else f"{ptype}:{name}@{version}"
    fix = v.get("fix") or {}
    fixes = [str(x) for x in fix.get("versions") or []]
    cvss = None
    for c in v.get("cvss") or []:
        score = ((c or {}).get("metrics") or {}).get("baseScore")
        if isinstance(score, (int, float)):
            cvss = max(cvss or 0.0, float(score))
    return Match(
        engine="grype", vuln_id=vuln_id_of(str(v["id"]), related), pkg_key=key,
        name=src if os_pkg else name, version=version, type=ptype, fix=pick_fix(fixes, version, ptype),
        fix_state=str(fix.get("state") or ""), severity=SEVERITY.get(str(v.get("severity") or "").lower(), ""),
        cvss=cvss, aliases=[str(v["id"]), *related],
    )


# ---------------------------------------------------------------- Trivy
async def run_trivy(sbom_path: str, binary_to_source: dict[str, str] | None = None) -> list[Match]:
    if not db_version("trivy"):
        raise EngineError("no trivy db")
    # свой шаблон: строка JSON на уязвимость с нужными полями (trivy.tpl), как у Grype
    out = await _run([
        "trivy", "sbom", sbom_path, "--format", "template", "--template", f"@{TRIVY_TEMPLATE}", "--quiet",
        "--scanners", "vuln",
        "--cache-dir", str(db_dir("trivy")), "--skip-db-update", "--skip-java-db-update",
        "--offline-scan", "--cache-backend", "memory", "--disable-telemetry",
    ], {"TRIVY_NO_PROGRESS": "true"})
    found: list[Match] = []
    for line in out.splitlines():
        if line.strip():
            v = json.loads(line)
            if (m := _trivy_match(str(v.get("Class") or ""), str(v.get("Type") or ""), v, binary_to_source)):
                found.append(m)
    return found


def parse_trivy(doc: dict, binary_to_source: dict[str, str] | None = None) -> list[Match]:
    """Полный JSON Trivy (--format json): тесты и разбор чужих отчетов."""
    out: list[Match] = []
    for res in doc.get("Results") or []:
        cls = str(res.get("Class") or "")
        rtype = str(res.get("Type") or "")
        for v in res.get("Vulnerabilities") or []:
            if (m := _trivy_match(cls, rtype, v, binary_to_source)) is not None:
                out.append(m)
    return out


def trivy_os_type(rtype: str) -> str:
    """Тип пакета ОС по типу результата Trivy (семейству ОС): apk, deb или rpm."""
    r = rtype.lower()
    if r in TRIVY_APK_OS:
        return "apk"
    if r in TRIVY_DEB_OS:
        return "deb"
    return "rpm"


def _trivy_match(cls: str, rtype: str, v: dict, binary_to_source: dict[str, str] | None) -> Match | None:
    os_pkg = cls == "os-pkgs"
    name = str(v.get("PkgName") or "")
    version = str(v.get("InstalledVersion") or "")
    vid = str(v.get("VulnerabilityID") or "")
    if not name or not vid:
        return None
    if os_pkg:
        ptype = trivy_os_type(rtype)
        src = (binary_to_source or {}).get(name) or ""
        if src and ptype == "rpm":
            # агент пишет SOURCERPM с версией (glibc-2.34-100.el9), Trivy и Grype - имя без нее
            src = srpm_name(src)
        src = src or str(v.get("SrcName") or "") or name
        key = f"{ptype}:{src}"
    else:
        ptype = TRIVY_TYPES.get(rtype, rtype)
        src = name
        key = f"{ptype}:{name}@{version}"
    fixes = [f.strip() for f in str(v.get("FixedVersion") or "").split(",") if f.strip()]
    cvss = None
    for c in (v.get("CVSS") or {}).values():
        for k in ("V3Score", "V40Score", "V2Score"):
            if isinstance((c or {}).get(k), (int, float)):
                cvss = max(cvss or 0.0, float(c[k]))
                break
    # шаблон печатает и нулевой статус («unknown»), полный JSON его опускает
    status = str(v.get("Status") or "")
    status = "" if status == "unknown" else status
    return Match(
        engine="trivy", vuln_id=vuln_id_of(vid, list(v.get("VendorIDs") or [])), pkg_key=key,
        name=src, version=version, type=ptype, fix=pick_fix(fixes, version, ptype),
        fix_state="fixed" if fixes else status, severity=SEVERITY.get(str(v.get("Severity") or "").lower(), ""),
        cvss=cvss, aliases=[vid],
    )
