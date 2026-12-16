"""Программы Windows (тип windows-program: раздел Uninstall реестра) против CVE из NVD по CPE.

Агент Windows присылает программы как есть: DisplayName, DisplayVersion, Publisher. Названия и версии в
Uninstall у каждого поставщика свои («Mozilla Firefox (x64 ru)», «7-Zip 23.01 (x64)», «Python 3.12.1 (64-bit)»
с DisplayVersion 3.12.1150.0), а CPE в NVD - свои. Поэтому сопоставляется только проверенный список популярных
продуктов (PRODUCTS): у каждого - образец названия, обязательная часть имени издателя, CPE vendor:product
и правило версии. Программа не из списка не сопоставляется вовсе: угадывание CPE по названию дает больше
ложных находок, чем пользы.

Сопоставление - как у служб внешнего скана (app/match/services.py): синтетический SBOM CycloneDX с компонентом
на (продукт, версия) и CPE, Grype ищет по диапазонам NVD своей базы (namespace nvd:cpe), записи NVD без
ограниченного диапазона версий отбрасываются (services.bounded). Совпадение пишется для программы: место -
windows-program:<DisplayName> (без версии: обновление до еще уязвимой версии не плодит находки), движок grype.

Не сопоставляются:
- Microsoft Office, .NET, SQL Server - их исправления в MSRC (app/match/msrc.py);
- Visual C++ 2005-2013: в NVD у visual_c++ версии вида «2008-sp1_redistribution_pkg», а диапазон
  visual_c++_redistributable «>= 10.0.0» шире бюллетеня Microsoft, 2010-2013 обновить до 14.x нельзя;
- Acrobat и Reader классического трека (2020, 2024: 24.001.30xxx): у acrobat_reader и acrobat в NVD свежие CVE
  записаны без редакции с границей непрерывного трека («< 26.001.21662»), а данные classic неполные - классический
  выпуск получал бы чужие CVE;
- Zoom с DisplayVersion из номера сборки («6.3.60501») - с границами «< 6.3.11» не сравнить;
- Java 8 других поставщиков (Temurin 8, Corretto 8): в NVD у них нет своих CPE, а oracle:jre - другой продукт;
- Veeam Agent, Veeam ONE, FortiClient EMS - серверы и агенты с другими CPE и названиями, по данным панелей их нет;
- Apache Tomcat: в NVD его диапазоны записаны для maven (target_software maven, ограничения типа maven) - Grype
  по CPE программы их не применяет, Tomcat 9.0.85 получал 3 CVE вместо десятков.

Разрядность: агент сообщает вид реестра (WOW6432Node - x86), а установщики Burn (Visual C++) и PowerShell 7
пишутся в 32-битный вид при 64-битной программе. У таких продуктов разрядность берется из названия
(«(x64)», «-x64»): иначе x64 и x86 одной версии слились бы в одну находку с неверной разрядностью.
"""

import asyncio
import hashlib
import json
import logging
import re
import sqlite3
from dataclasses import dataclass

from app.match import engines, services
from app.match.osv_engine import Match

log = logging.getLogger("kaskan.match.winapps")

TYPE = "windows-program"
_VERSION = re.compile(r"^\d{1,6}(?:\.\d{1,9}){0,4}(?:[a-z]|_\d{1,4})?$")


def _parts(n: int):
    """Первые n чисел версии: 0.80.0.0 -> 0.80 (n=2)."""
    def f(version: str, _m: re.Match) -> str:
        m = re.match(r"^(\d+(?:\.\d+)*)", version)
        return ".".join(m.group(1).split(".")[:n]) if m else ""
    return f


def _as_is(version: str, _m: re.Match) -> str:
    return version.strip()


def _from_name(version: str, m: re.Match) -> str:
    """Версия из названия: «Python 3.12.1 (64-bit)» -> 3.12.1 (DisplayVersion у Python - 3.12.1150.0)."""
    return m.group("v") if "v" in m.groupdict() and m.group("v") else ""


def _no_release(version: str, _m: re.Match) -> str:
    """16.1-1 (выпуск установщика EDB) -> 16.1."""
    return version.strip().split("-", 1)[0]


def _vc14(version: str, m: re.Match) -> str:
    """Visual C++ 2015-2022: 14.27.29016.0 -> 14.27.29016; другая основная версия - не этот продукт."""
    v = _parts(3)(version, m)
    return v if v.startswith("14.") else ""


def _ad(version: str, _m: re.Match) -> str:
    """AnyDesk: DisplayVersion «ad 9.0.4» -> 9.0.4."""
    return _parts(3)(re.sub(r"^ad\s+", "", version.strip(), flags=re.I), _m)


def _java8(version: str, m: re.Match) -> str:
    """Java 8 Update 391 -> 1.8.0_391: так версии Java 8 записаны в NVD (тип jvm в базе Grype)."""
    return f"1.8.0_{int(m.group('u'))}"


def _acrobat(version: str, _m: re.Match) -> str:
    """Acrobat и Reader непрерывного трека: 25.001.20432 (третье число 2xxxx). Классический трек (2020, 2024:
    24.001.30xxx) - нет: см. описание модуля."""
    m = re.match(r"^(\d{2})\.(\d{3})\.(2\d{4})(?:\.\d+)?$", version.strip())
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}" if m else ""


def _zoom(version: str, _m: re.Match) -> str:
    """Zoom: «6.3.11 (60501)» -> 6.3.11. «6.3.60501» (номер сборки вместо исправления у части установщиков)
    с границами NVD «< 6.3.11» не сравнить - такая версия не берется."""
    m = re.match(r"^(\d+\.\d+\.\d{1,3})(?:\.\d+)?(?:\s*\(\d+\))?$", version.strip())
    return m.group(1) if m else ""


@dataclass(frozen=True)
class Product:
    key: str
    name: re.Pattern
    publisher: str  # часть имени издателя в нижнем регистре, варианты через «|»; "" - не проверяется
    # (vendor, product[, sw_edition]) CPE 2.3, product уже экранирован как в NVD. sw_edition Grype сравнивает
    # строго: запись NVD без редакции с ней уже не совпадает
    cpes: tuple[tuple[str, ...], ...]
    version: object  # (DisplayVersion, совпадение названия) -> версия для CPE или ""
    arch_in_name: bool = False  # разрядность из названия, а не из вида реестра (см. описание модуля)
    # исправление Grype должно быть этой линии, иначе совпадение отбрасывается (у Java 8 в NVD есть границы
    # «< 3.1.25» - Grype сравнивает их с 1.8.0_391 как с 3.x)
    fix_line: re.Pattern | None = None


def _p(key, name, publisher, cpes, version=_as_is, arch_in_name=False, fix_line=None) -> Product:
    return Product(key, re.compile(name, re.I), publisher, tuple(cpes), version, arch_in_name,
                   re.compile(fix_line) if fix_line else None)


# Проверенный список: образцы - по названиям из Uninstall реальных установщиков (x64 и x86).
PRODUCTS: tuple[Product, ...] = (
    _p("chrome", r"^Google Chrome$", "google", [("google", "chrome")]),
    _p("firefox_esr", r"^Mozilla Firefox ESR\b", "mozilla", [("mozilla", "firefox_esr")]),
    _p("firefox", r"^Mozilla Firefox\b(?! ESR)", "mozilla", [("mozilla", "firefox")]),
    _p("thunderbird", r"^Mozilla Thunderbird\b", "mozilla", [("mozilla", "thunderbird")]),
    _p("edge", r"^Microsoft Edge$", "microsoft", [("microsoft", "edge_chromium")]),
    _p("7zip", r"^7-Zip \d", "igor pavlov", [("7-zip", "7-zip")], _parts(2)),
    _p("notepadpp", r"^Notepad\+\+", "notepad++", [("notepad-plus-plus", "notepad\\+\\+")], _parts(3)),
    _p("putty", r"^PuTTY release \d", "simon tatham", [("putty", "putty")], _parts(2)),
    _p("winrar", r"^WinRAR \d", "win.rar", [("rarlab", "winrar")], _parts(2)),
    _p("winscp", r"^WinSCP \d", "martin prikryl", [("winscp", "winscp")], _parts(3)),
    _p("filezilla", r"^FileZilla Client\b|^FileZilla \d", "", [("filezilla-project", "filezilla_client")],
       _parts(3)),
    _p("filezilla_server", r"^FileZilla Server\b", "", [("filezilla-project", "filezilla_server")], _parts(3)),
    _p("openssl", r"^OpenSSL \d", "shining light", [("openssl", "openssl")]),
    _p("python", r"^Python (?P<v>3\.\d{1,2}\.\d{1,2}) \((?:64|32)-bit\)$", "python software foundation",
       [("python", "python")], _from_name),
    _p("nodejs", r"^Node\.js$", "node.js foundation", [("nodejs", "node.js")], _parts(3)),
    _p("postgresql", r"^PostgreSQL \d+", "postgresql global development group",
       [("postgresql", "postgresql")], _no_release),
    _p("mysql", r"^MySQL Server \d", "oracle", [("oracle", "mysql")], _parts(3)),
    _p("mariadb", r"^MariaDB \d", "mariadb", [("mariadb", "mariadb")], _parts(3)),
    _p("apache_httpd", r"^Apache HTTP Server\b", "apache software foundation", [("apache", "http_server")],
       _parts(3)),
    _p("nginx", r"^nginx\b", "nginx", [("f5", "nginx"), ("nginx", "nginx")], _parts(3)),
    _p("php", r"^PHP (?P<v>\d+\.\d+\.\d+)\b", "", [("php", "php")], _from_name),
    _p("openjdk_temurin", r"^Eclipse Temurin (?:JDK|JRE) with Hotspot (?P<v>(?:1[1-9]|[2-9]\d)\.\d+\.\d+)",
       "eclipse adoptium", [("oracle", "openjdk")], _from_name),
    _p("openjdk_microsoft", r"^Microsoft Build of OpenJDK with Hotspot (?P<v>(?:1[1-9]|[2-9]\d)\.\d+\.\d+)",
       "microsoft", [("oracle", "openjdk")], _from_name),
    _p("oracle_jdk", r"^Java\(TM\) SE Development Kit (?P<v>(?:1[1-9]|[2-9]\d)\.\d+\.\d+)", "oracle",
       [("oracle", "jdk")], _from_name),
    _p("git", r"^Git$", "the git development community", [("git-scm", "git")], _parts(3)),
    _p("vlc", r"^VLC media player$", "videolan", [("videolan", "vlc_media_player")], _parts(3)),
    _p("wireshark", r"^Wireshark \d", "wireshark", [("wireshark", "wireshark")], _parts(3)),
    _p("libreoffice", r"^LibreOffice \d", "document foundation", [("libreoffice", "libreoffice")], _parts(3)),
    _p("teamviewer", r"^TeamViewer\b", "teamviewer", [("teamviewer", "teamviewer")], _parts(3)),
    _p("keepass", r"^KeePass Password Safe 2\.", "dominik reichl", [("keepass", "keepass")], _parts(2)),
    _p("openvpn", r"^OpenVPN (?P<v>\d+\.\d+\.\d+)", "openvpn", [("openvpn", "openvpn")], _from_name),
    # «VMware Tools», DisplayVersion 11.2.5.17337674 (последнее число - сборка), издатель VMware, Inc.
    # (после покупки - Broadcom). Версия целиком: в NVD бывают границы из 4 чисел («< 13.0.5.0»), и Grype
    # считает 13.0.5 меньше 13.0.5.0 - исправленная 13.0.5 получала бы CVE-2025-41244 (обратная сторона:
    # «<= 11.3.5» у CVE-2022-22977 не задевает 11.3.5.18557794, но у 11.3.5 и без нее 6 CVE). CVE Tools для
    # Linux и macOS в NVD - с узлом платформы: их отбрасывает drop_other_platforms
    _p("vmware_tools", r"^VMware Tools$", "vmware|broadcom", [("vmware", "tools")]),
    # PowerShell 7 (MSI): «PowerShell 7-x64», с 7.6 - «PowerShell 7.6.11.0-x64»; предварительные выпуски
    # («PowerShell 7-preview-x64») не берутся: в NVD они - 7.7.0-preview5, по DisplayVersion так не сравнить
    _p("powershell", r"^PowerShell 7(?:\.\d+){0,3}-(?:x64|x86|arm64)$", "microsoft", [("microsoft", "powershell")],
       _parts(3), arch_in_name=True),
    # Visual C++ 2015-2022 (14.x, одна версия на разрядность): CVE-2024-43590 в установщике, NVD
    # visual_c++_redistributable < 14.40.33816
    _p("vcredist", r"^Microsoft Visual C\+\+ (?:20(?:15|17|19|22)(?:-20(?:19|22))?|v14) Redistributable\b",
       "microsoft", [("microsoft", "visual_c\\+\\+_redistributable")], _vc14, arch_in_name=True),
    # Java 8 Oracle: «Java 8 Update 391 (64-bit)», DisplayVersion 8.0.3910.13; в NVD - jre 1.8.0_391 (тип jvm).
    # JDK 8 - «Java SE Development Kit 8 Update 391 (64-bit)». Исправление - только линии 1.8.0_N
    _p("oracle_jre8", r"^Java 8 Update (?P<u>\d{1,3})(?: \((?:64|32)-bit\))?$", "oracle", [("oracle", "jre")],
       _java8, fix_line=r"^1\.8\.0_\d+$"),
    _p("oracle_jdk8", r"^Java(?:\(TM\))? SE Development Kit 8 Update (?P<u>\d{1,3})(?: \((?:64|32)-bit\))?$",
       "oracle", [("oracle", "jdk")], _java8, fix_line=r"^1\.8\.0_\d+$"),
    # Acrobat Reader и Acrobat (с 2022 один установщик: «Adobe Acrobat (64-bit)» бывает и Reader), непрерывный
    # трек. В NVD свежие CVE - у acrobat_reader_dc/acrobat_dc с редакцией continuous и у acrobat_reader/acrobat без
    # редакции; у _dc с редакцией: иначе совпадают и записи классического трека. У записей без редакции бывают и
    # границы classic («< 24.001.30159»): совпадение с исправлением не непрерывного трека отбрасывается
    _p("acrobat", r"^Adobe Acrobat(?: Reader)?(?: DC)?(?: \((?:64|32)-bit\))?(?: - [A-Za-z ]{2,30})?$", "adobe",
       [("adobe", "acrobat_reader_dc", "continuous"), ("adobe", "acrobat_reader"),
        ("adobe", "acrobat_dc", "continuous"), ("adobe", "acrobat")], _acrobat,
       fix_line=r"^\d{2}\.\d{3}\.2\d{4}$"),
    # AnyDesk: DisplayVersion «ad 9.0.4», издатель philandro Software GmbH, позже AnyDesk Software GmbH
    _p("anydesk", r"^AnyDesk$", "anydesk|philandro", [("anydesk", "anydesk")], _ad),
    # FortiClient и бесплатный FortiClient VPN: 7.4.0.1658 -> 7.4.0 (границы NVD - три числа, «<= 7.2.4»
    # иначе не задевал бы 7.2.4.0972). Записи для Linux и macOS - с target_software, их отбрасывает фильтр платформ
    _p("forticlient", r"^FortiClient(?: VPN)?$", "fortinet", [("fortinet", "forticlient")], _parts(3)),
    # Veeam Backup & Replication: сервер и консоль, 12.3.1.1139 целиком (в NVD границы с номером сборки:
    # «< 12.3.2.4934»)
    _p("veeam_br", r"^Veeam Backup & Replication (?:Server|Console)$", "veeam",
       [("veeam", "veeam_backup_\\&_replication")]),
    # Zoom Workplace (раньше Zoom): «6.3.11 (60501)»
    _p("zoom", r"^Zoom(?: Workplace)?(?: \((?:64|32)-bit\))?$", "zoom",
       [("zoom", "workplace_desktop"), ("zoom", "zoom")], _zoom),
)


# продукты, которые ставятся рядом разными ветками (Python 3.11 и 3.12, JDK 17 и 21): в месте находки - ветка
# (сколько первых чисел версии), иначе две установки сливались бы в одну находку
LINES = {"python": 2, "php": 2, "mysql": 2, "mariadb": 2, "postgresql": 1, "nodejs": 1, "openjdk_temurin": 1,
         "openjdk_microsoft": 1, "oracle_jdk": 1}
_NAME_ARCH = re.compile(r"\b(x64|x86|arm64)\b", re.I)
_ARCH = {"x64": "x64", "amd64": "x64", "x86_64": "x64", "x86": "x86", "i386": "x86", "i686": "x86", "arm64": "arm64",
         "aarch64": "arm64"}


@dataclass
class Program:
    name: str  # DisplayName
    version: str  # DisplayVersion
    publisher: str
    product: str = ""  # ключ PRODUCTS
    cpe_version: str = ""
    arch: str = ""  # x64 | x86 | arm64 | "" (агент не сообщил)

    @property
    def key(self) -> str:
        """Место находки: windows-program:<продукт>[-<ветка>][ (<разрядность>)] - без версии и названия
        (в DisplayName часто есть версия): обновление до еще уязвимой версии не закрывает и не открывает
        находки заново."""
        line = ".".join(self.cpe_version.split(".")[:LINES[self.product]]) if self.product in LINES else ""
        return f"{TYPE}:{self.product}" + (f"-{line}" if line else "") + (f" ({self.arch})" if self.arch else "")


def identify(name: str, version: str, publisher: str, arch: str = "") -> Program | None:
    """Программа из проверенного списка с версией для CPE, иначе None."""
    name, version, pub = (name or "").strip(), (version or "").strip(), (publisher or "").strip().lower()
    for p in PRODUCTS:
        m = p.name.search(name)
        if m is None or (p.publisher and not any(x in pub for x in p.publisher.split("|"))):
            continue
        v = p.version(version, m)
        if not v or not _VERSION.match(v):
            return None
        if p.arch_in_name and (a := _NAME_ARCH.search(name)):
            arch = a.group(1)
        return Program(name=name, version=version, publisher=publisher, product=p.key, cpe_version=v,
                       arch=_ARCH.get((arch or "").strip().lower(), ""))
    return None


def programs(rows) -> list[Program]:
    """Программы из пакетов снимка (osv_engine.Pkg или строки host_packages): тип windows-program,
    source - издатель."""
    out = []
    for r in rows:
        if getattr(r, "type", "") != TYPE:
            continue
        p = identify(r.name, r.version, getattr(r, "source", ""), getattr(r, "arch", "") or "")
        if p is not None:
            out.append(p)
    return out


_BY_KEY = {p.key: p for p in PRODUCTS}


def sbom(progs: list[Program]) -> bytes | None:
    """CycloneDX: компонент на (продукт, версия, CPE), имя компонента - winapp:<ключ продукта>."""
    comps = []
    for key, version in sorted({(p.product, p.cpe_version) for p in progs}):
        for vendor, prod, *edition in _BY_KEY[key].cpes:
            comps.append({"bom-ref": f"winapp-{len(comps)}", "type": "application", "name": f"winapp:{key}",
                          "version": version,
                          "cpe": services.cpe(vendor, prod, version, sw_edition=edition[0] if edition else "*")})
    if not comps:
        return None
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
                       "metadata": {"component": {"type": "application", "name": "kaskan-windows-programs"}},
                       "components": comps}).encode()


def to_matches(found: list[Match], progs: list[Program]) -> list[Match]:
    """Совпадения Grype по компонентам -> совпадения программ сервера."""
    by: dict[tuple[str, str], list[Program]] = {}
    for p in progs:
        by.setdefault((f"winapp:{p.product}", p.cpe_version), []).append(p)
    out: dict[tuple[str, str], Match] = {}
    for m in found:
        line = (prod := _BY_KEY.get(m.name.removeprefix("winapp:"))) and prod.fix_line
        if line and m.fix and not line.match(m.fix):
            continue
        for p in by.get((m.name, m.version), []):
            key = (p.key, m.vuln_id)
            prev = out.get(key)
            if prev is not None and (prev.fix or not m.fix):
                continue
            out[key] = Match(engine="grype", vuln_id=m.vuln_id, pkg_key=p.key, name=p.name, version=p.version,
                             type=TYPE, fix=m.fix, fix_state="fixed" if m.fix else m.fix_state, severity=m.severity,
                             cvss=m.cvss, aliases=list(m.aliases))
    return list(out.values())


# ---------------------------------------------------------------- CVE не для Windows
# Grype сопоставляет по CPE продукта и не смотрит на платформенный узел конфигурации NVD (AND: chrome < X и
# cpe:2.3:o:google:android, vulnerable=false): Chrome на Windows получал CVE Chrome для Android и iOS (9 из 81 на
# Windows 11, 12.12.2026). Узел есть в базе Grype (qualifiers.platform_cpes записи NVD), по ней и решаем; если
# узла нет, а описание явно про мобильную или другую ОС («Google Chrome on Android», «Firefox for iOS») -
# тоже не Windows. Сомнение - находка остается.
_PLATFORM = r"(?:Android|iOS|iPadOS|Mac|macOS|OS X|Linux|Chrome\s?OS|ChromeOS)"
_ONLY_ON = re.compile(rf"\b(?:on|for)\s+(?:on\s+)?{_PLATFORM}\b", re.I)
_PLATFORM_WORD = re.compile(rf"\b{_PLATFORM}\b|\bFocus\b", re.I)
_AFFECTS = re.compile(r"\baffects\s+(.+?)(?:\.(?:\s|$)|$)", re.I)


# target_software записи NVD - другая ОС или браузер (расширение); неизвестное (maven, node.js) - остается
_OTHER_TARGET = re.compile(r"linux|iphone|ipad|\bios\b|mac|android|chrome|firefox|edge|safari|unix|solaris|aix|bsd",
                           re.I)


def _windows_cpe(cpe: str) -> bool:
    parts = cpe.split(":")
    return len(parts) > 4 and "windows" in parts[4].lower()


def windows_applies(records: list[dict], description: str) -> bool:
    """False - CVE не про Windows. records - записи NVD базы Grype для CPE продукта (ranges, qualifiers;
    target_software CPE записи - в ключе _target_sw), description - описание CVE."""
    def applies(rec: dict) -> bool:
        # FortiClient, Zoom, AnyDesk: платформа - в target_software CPE (windows, linux, iphone_os, macos), а у
        # расширений Acrobat - chrome и edge; Grype по CPE программы с «*» берет и их
        if _OTHER_TARGET.search(str(rec.get("_target_sw") or "")):
            return False
        platforms = (rec.get("qualifiers") or {}).get("platform_cpes") or []
        return not platforms or any(_windows_cpe(str(c)) for c in platforms)

    if records and not any(applies(r) for r in records):
        return False
    text = description or ""
    if not _ONLY_ON.search(text) or "windows" in text.lower() or "desktop" in text.lower():
        return True
    # «This vulnerability affects Firefox < 133 and Firefox for iOS < 133» - есть и десктоп: остается.
    # «fixed in Firefox 156» у Mozilla - номер версии без платформы, а не список продуктов
    for m in _AFFECTS.finditer(text):
        items = re.split(r",\s*(?:and\s+)?|\s+and\s+|\s+or\s+", m.group(1))
        if any(i.strip() and not _PLATFORM_WORD.search(i) for i in items):
            return True
    return False


def _grype_db() -> str | None:
    found = sorted(engines.db_dir("grype").glob("*/vulnerability.db"))
    return str(found[-1]) if found else None


# CVE передаются одним JSON-параметром (json_each): запрос - постоянная строка
_DESC_SQL = ("SELECT v.name, b.value FROM vulnerability_handles v JOIN blobs b ON b.id = v.blob_id "
             "WHERE v.provider_id = 'nvd' AND v.name IN (SELECT value FROM json_each(?))")
_CPE_SQL = ("SELECT v.name, c.vendor, c.product, b.value, c.target_software FROM vulnerability_handles v "
            "JOIN affected_cpe_handles a ON a.vulnerability_id = v.id JOIN cpes c ON c.id = a.cpe_id "
            "JOIN blobs b ON b.id = a.blob_id "
            "WHERE v.provider_id = 'nvd' AND v.name IN (SELECT value FROM json_each(?))")


def _cpe_key(vendor: object, product: object) -> tuple[str, str]:
    return str(vendor).lower(), str(product).lower().replace("\\", "")


def nvd_records(path: str, ids: set[str], cpes: set[tuple[str, str]]) -> dict[str, tuple[list[dict], str]]:
    """Из базы Grype (SQLite, схема v6): CVE -> (записи NVD для CPE продуктов, описание). Только чтение."""
    out: dict[str, tuple[list[dict], str]] = {}
    want = {_cpe_key(v, p) for v, p in cpes}
    arg = (json.dumps(sorted(ids)),)
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        for name, blob in con.execute(_DESC_SQL, arg):
            desc = str((json.loads(blob) or {}).get("description") or "")
            out[name] = (out.get(name, ([], ""))[0], desc)
        for name, vendor, product, blob, target in con.execute(_CPE_SQL, arg):
            if _cpe_key(vendor, product) in want:
                recs, desc = out.get(name, ([], ""))
                recs.append({**(json.loads(blob) or {}), "_target_sw": target or ""})
                out[name] = (recs, desc)
    finally:
        con.close()
    return out


async def drop_other_platforms(found: list[Match]) -> list[Match]:
    """Совпадения Grype без CVE, которые по NVD или описанию не про Windows. База Grype не читается -
    совпадения как есть (предупреждение в журнале)."""
    path = _grype_db()
    if not found or path is None:
        return found
    ids = {m.vuln_id for m in found if m.vuln_id.startswith("CVE-")}
    cpes = {c[:2] for m in found if (p := _BY_KEY.get(m.name.removeprefix("winapp:"))) for c in p.cpes}
    try:
        recs = await asyncio.to_thread(nvd_records, path, ids, cpes)
    except (sqlite3.Error, OSError, ValueError) as exc:
        log.warning("windows programs: platform check skipped: %s", exc)
        return found
    keep = []
    for m in found:
        records, desc = recs.get(m.vuln_id, ([], ""))
        if windows_applies(records, desc):
            keep.append(m)
    return keep


# ---------------------------------------------------------------- записи CNA (CVE List)
# NVD разбирает CVE с опозданием, а часть не разбирает вовсе: у CVE-2025-22230, CVE-2025-22247 и CVE-2025-41246
# (VMware Tools для Windows, исправлены в 12.5.1 / 12.5.2 / 12.5.4 и 13.0.5) CPE-конфигурации в NVD нет, и Grype
# их не видит - VMware Tools 11.2.5 советовали обновить до 12.3.5. Диапазоны затронутых версий есть в записи
# CVE 5.x от самого поставщика (containers.cna.affected, фид cvelist, vulns.affected). Берутся только:
# - продукты из PRODUCTS по явной таблице CNA_NAMES (vendor, product записи в нижнем регистре), без поиска
#   по похожим названиям;
# - CVE, у которой в базе Grype нет записи NVD для CPE этого продукта (NVD разобрал CVE - решает его диапазон,
#   и так же не бывает повтора находки Grype);
# - запись affected, у которой в platforms есть Windows или нет ни одной ОС (пусто - все платформы), и описание
#   не только про другую ОС (windows_applies);
# - диапазоны с явной верхней границей: «12.x.x, 11.x.x .. <12.5.1», «0 .. <=7.12», «1.0.0.0 .. <156.0.4314.42».
#   Отдельные версии без границы («15.18.5.0», «see references») не берутся: у TeamViewer и Zoom так записано
#   то исправление, то затронутая версия. Ветка «11.x.x» без исправления берется, только если она ниже всех
#   веток с исправлением (CVE-2025-41246: «13.x.x.x .. <13.0.5.0», «12.x.x .. <12.5.4», «11.x.x»).
# Версии сравниваются по числам с точностью границы: версия программы обрезается или дополняется нулями до числа
# частей границы. Так VMware Tools 13.0.5.24915695 не меньше «13.0.5.0» (ловушка Grype: 13.0.5 < 13.0.5.0), а
# FortiClient 7.4.7.1736 входит в «<= 7.4.7». Версия программы - та же, что уходит в CPE для Grype.
CNA_NAMES: dict[str, frozenset[tuple[str, str]]] = {
    "vmware_tools": frozenset({("vmware", "tools"), ("vmware", "vmware tools"), ("n/a", "vmware tools"),
                               ("broadcom", "vmware tools")}),
    # у Chrome граница записана как «159.0.8154.58 .. <159.0.8154.58» - все версии ниже
    "chrome": frozenset({("google", "chrome")}),
    "edge": frozenset({("microsoft", "microsoft edge (chromium-based)")}),
    "firefox": frozenset({("mozilla", "firefox")}),
    "firefox_esr": frozenset({("mozilla", "firefox esr")}),
    # mcmilk/7-zip - это 7-Zip ZS (форк с zstd), не 7-Zip Игоря Павлова
    "7zip": frozenset({("7-zip", "7-zip"), ("ipavlov", "7-zip"), ("igor pavlov", "7-zip")}),
    "notepadpp": frozenset({("notepad-plus-plus", "notepad-plus-plus"), ("notepad-plus-plus", "notepad++")}),
    "putty": frozenset({("putty", "putty"), ("simon tatham", "putty")}),
    "winrar": frozenset({("rarlab", "winrar"), ("win.rar gmbh", "winrar")}),
    "winscp": frozenset({("winscp", "winscp")}),
    "keepass": frozenset({("keepass", "keepass")}),
    "wireshark": frozenset({("wireshark foundation", "wireshark")}),
    "vlc": frozenset({("videolan", "vlc media player"), ("videolan", "vlc")}),
    "libreoffice": frozenset({("the document foundation", "libreoffice")}),
    "openvpn": frozenset({("openvpn", "openvpn")}),
    "openssl": frozenset({("openssl", "openssl")}),
    "nodejs": frozenset({("nodejs", "node")}),
    "postgresql": frozenset({("n/a", "postgresql"), ("postgresql", "postgresql")}),
    "php": frozenset({("php group", "php")}),
    "powershell": frozenset({("microsoft", "powershell")} | {("microsoft", f"powershell 7.{n}") for n in range(10)}),
    # продукт CNA Fortinet для Windows отдельно от forticlientmac и forticlientlinux
    "forticlient": frozenset({("fortinet", "forticlientwindows")}),
    "anydesk": frozenset({("anydesk", "anydesk")}),
}
# не берутся: Python (CNA пишет «0 .. <3.16.0» - исправление в разрабатываемой ветке, хотя оно перенесено в
# выпуски), Thunderbird (ESR 128.x и обычный выпуск в Uninstall не различить, а границы у них разные)
CNA_LIMIT = 30000  # записей CVE на один запрос: Chrome - около 7000
CNA_VERSIONS = 128  # строк versions на продукт (feeds.parse: до 64 строк и исправления веток из changes)
_CNA_OS = re.compile(r"linux|mac|os x|osx|\bios\b|ipados|android|unix|freebsd|chrome ?os|solaris|\baix\b", re.I)


@dataclass(frozen=True)
class CnaEntry:
    """Запись affected одного продукта из записи CVE (feeds.parse._affected)."""
    cve: str
    product: str  # ключ PRODUCTS
    vendor_name: str  # как в записи: для пояснения в находке
    product_name: str
    versions: tuple[str, ...]  # строки feeds.parse._version_text
    platforms: tuple[str, ...]
    description: str
    default: str = ""  # defaultStatus записи (feeds.parse._affected): affected | unaffected | unknown | ""
    truncated: bool = False  # строки versions обрезаны при загрузке: «не затронута» по ним - не ответ


def cna_entries(rows) -> list[CnaEntry]:
    """(id, affected, description) записей CVE -> записи affected продуктов из CNA_NAMES."""
    by_name = {pair: key for key, pairs in CNA_NAMES.items() for pair in pairs}
    out = []
    for cve, affected, desc in rows:
        for a in affected if isinstance(affected, list) else []:
            if not isinstance(a, dict):
                continue
            vendor, product = str(a.get("vendor") or "").strip(), str(a.get("product") or "").strip()
            key = by_name.get((vendor.lower(), product.lower()))
            if key is None:
                continue
            out.append(CnaEntry(cve=str(cve), product=key, vendor_name=vendor[:100], product_name=product[:150],
                                versions=tuple(str(v)[:200] for v in (a.get("versions") or [])[:CNA_VERSIONS]),
                                platforms=tuple(str(p)[:40] for p in (a.get("platforms") or [])[:10]),
                                description=str(desc or "")[:4000], default=str(a.get("default") or "")[:24],
                                truncated=a.get("truncated") is True
                                or len(a.get("versions") or []) > CNA_VERSIONS))
    return out


def _like(word: str) -> str:
    return '%"product": "' + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + '"%'


async def cna_records(db, progs: list[Program]) -> tuple[list[CnaEntry], bool]:
    """Записи CNA для продуктов программ сервера (шаг чтения matcher). Один проход по vulns: отбор по тексту
    affected, точное сравнение vendor и product - в cna_entries. (записи, обрезано ли по CNA_LIMIT): сначала самые
    свежие CVE, порядок постоянный. Обрезано - находки программ по отброшенным записям не проверены, и прогон их не
    закрывает (service._read: место windows-program: в unchecked). Раньше limit без ORDER BY отбрасывал случайные
    записи, и их находки закрывались как исправленные."""
    from sqlalchemy import Text, or_, select

    from app.models import Vuln

    words = sorted({prod for p in progs for _v, prod in CNA_NAMES.get(p.product, ())})
    if not words:
        return [], False
    text_col = Vuln.affected.cast(Text)
    rows = await db.execute(select(Vuln.id, Vuln.affected, Vuln.description).where(
        Vuln.state == "PUBLISHED", or_(*[text_col.ilike(_like(w)) for w in words]))
        .order_by(Vuln.published.desc().nulls_first(), Vuln.id.desc()).limit(CNA_LIMIT + 1))
    rows = rows.all()
    cut = len(rows) > CNA_LIMIT
    if cut:
        log.warning("windows programs: CNA records cut at %d", CNA_LIMIT)
    return cna_entries(rows[:CNA_LIMIT]), cut


_NUM = re.compile(r"^v?(\d{1,9}(?:\.\d{1,9}){0,5})$")
_WILD = re.compile(r"^v?(\d{1,9}(?:\.\d{1,9}){0,4})(?:\.[x*y]){1,4}$")
_ENTRY = re.compile(r"^(?P<lo>.*?)(?: \.\. <(?P<eq>=?)(?P<hi>.*?))?(?: \((?P<st>[a-z ]{1,24})\))?$")
_ANY = ("", "0", "*", "unspecified", "n/a", "-")
Ver = tuple[int, ...]


def _num(v: str) -> Ver | None:
    m = _NUM.match(v.strip().lower())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _wild(v: str) -> Ver | None:
    """«12.x.x» -> (12,), «7.1.x» -> (7, 1); не шаблон ветки - None."""
    m = _WILD.match(v.strip().lower())
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def _vcmp(v: Ver, bound: Ver) -> int:
    """Сравнение с точностью границы: v обрезается или дополняется нулями до длины bound."""
    a = v[:len(bound)] + (0,) * (len(bound) - len(v))
    return (a > bound) - (a < bound)


def _lo(text: str) -> Ver | None:
    """Нижняя граница: «» / «0» / «unspecified» -> (); «12.x.x, 11.x.x» -> (11,); непонятно - None."""
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts or all(p.lower() in _ANY for p in parts):
        return ()
    vals = [_num(p) or _wild(p) for p in parts]
    return None if any(v is None for v in vals) else min(vals)


def _fmt(v: Ver) -> str:
    return ".".join(map(str, v))


def cna_hit(entries: tuple[str, ...] | list[str], version: str, default: str = "") -> tuple[bool, str]:
    """(затронута ли версия, версия исправления) по строкам versions записи CNA (feeds.parse._version_text).
    Сомнительное (текст вместо версий, граница «*», «<< 26.8.3») не считается затронутым. default - defaultStatus
    записи: affected (PHP: «8.1.* .. <8.1.29», «8.2.* .. <8.2.20») - версия ниже всех веток с исправлением
    затронута, как ветка «11.x.x» без исправления. Строка «(unknown)» - не «не затронута», просто не в счет."""
    v = _num(version)
    if v is None:
        return False, ""
    ranges: list[tuple[Ver, Ver, bool]] = []  # (lo, hi, включительно) затронутых
    branches: list[Ver] = []  # «11.x.x» без исправления
    for raw in entries:
        m = _ENTRY.match(str(raw).strip())
        if not m:
            continue
        lo_text, hi_text, st = m.group("lo"), (m.group("hi") or "").strip(), (m.group("st") or "affected").strip()
        inclusive = m.group("eq") == "="
        if st == "unaffected":
            lo = _lo(lo_text)
            if lo is None:
                continue
            if not m.group("hi"):
                if lo and _vcmp(v, lo) == 0:
                    return False, ""
                continue
            hi = None if hi_text in ("*", "") else (_num(hi_text) or (_wild(hi_text) if inclusive else None))
            if _vcmp(v, lo) >= 0 and (hi is None or _vcmp(v, hi) < 0 or (inclusive and _vcmp(v, hi) == 0)):
                return False, ""
            continue
        if st != "affected":
            continue
        if not m.group("hi"):
            if (b := _wild(lo_text)) is not None:
                branches.append(b)
            continue
        lo, hi = _lo(lo_text), _num(hi_text) or (_wild(hi_text) if inclusive else None)
        if lo is None or hi is None:
            continue
        if lo and lo == hi and not inclusive:
            lo = ()  # Chrome: «X .. <X» - все версии ниже X
        if lo and _vcmp(lo, hi) > 0:
            continue
        ranges.append((lo, hi, inclusive))
    hit = any(_vcmp(v, lo) >= 0 and (_vcmp(v, hi) < 0 or (inc and _vcmp(v, hi) == 0)) for lo, hi, inc in ranges)
    if not hit and ranges and all(lo for lo, _hi, _inc in ranges):
        floor = min(lo for lo, _hi, _inc in ranges)
        hit = any(_vcmp(b, floor) < 0 and _vcmp(v, b) == 0 for b in branches) or (
            default == "affected" and _vcmp(v, floor) < 0)
    if not hit:
        return False, ""
    fixes = sorted(hi for _lo_, hi, inc in ranges if not inc and _vcmp(v, hi) < 0)
    same = [f for f in fixes if f[:2] == v[:2]]
    return True, _fmt((same or fixes or [()])[0])


def _platform_ok(platforms: tuple[str, ...]) -> bool:
    """platforms записи affected: есть Windows или нет ни одной ОС (только разрядность, пусто) - да."""
    if not platforms or any("windows" in p.lower() for p in platforms):
        return True
    return not any(_CNA_OS.search(p) for p in platforms)


def nvd_cpes(path: str, ids: set[str]) -> dict[str, set[tuple[str, str]]]:
    """CVE -> CPE (vendor, product), для которых в базе Grype есть запись NVD. Только чтение."""
    out: dict[str, set[tuple[str, str]]] = {}
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
    try:
        for name, vendor, product, _blob, _target in con.execute(_CPE_SQL, (json.dumps(sorted(ids)),)):
            out.setdefault(name, set()).add(_cpe_key(vendor, product))
    finally:
        con.close()
    return out


def cna_decide(progs: list[Program], entries: list[CnaEntry], nvd: dict[str, set[tuple[str, str]]],
               known: set[tuple[str, str]]) -> tuple[list[Match], dict[tuple[str, str], str], set[str]]:
    """Совпадения программ по записям CNA, пояснения к ним ((место, CVE) -> текст) и места, где запись не дает
    ответа (строки versions обрезаны при загрузке, а версия в оставшихся не затронута: нужный диапазон мог не
    попасть в список) - их находки прогон не закрывает. nvd - CPE с записью NVD по CVE (nvd_cpes), known - (место,
    CVE), уже найденные Grype."""
    by_product: dict[str, list[CnaEntry]] = {}
    for e in entries:
        by_product.setdefault(e.product, []).append(e)
    out: dict[tuple[str, str], Match] = {}
    notes: dict[tuple[str, str], str] = {}
    unsure: set[str] = set()
    for p in progs:
        cpes = {_cpe_key(c[0], c[1]) for c in _BY_KEY[p.product].cpes}
        for e in by_product.get(p.product, ()):
            key = (p.key, e.cve)
            if key in known or key in out or cpes & nvd.get(e.cve, set()):
                continue
            if not _platform_ok(e.platforms) or not windows_applies([], e.description):
                continue
            hit, fix = cna_hit(e.versions, p.cpe_version, e.default)
            if not hit:
                if e.truncated:
                    unsure.add(p.key)
                continue
            out[key] = Match(engine="grype", vuln_id=e.cve, pkg_key=p.key, name=p.name, version=p.version, type=TYPE,
                             fix=fix, fix_state="fixed" if fix else "affected")
            where = f", platforms {', '.join(e.platforms)}" if e.platforms else ""
            notes[key] = (f"CVE record (CNA): {e.vendor_name} / {e.product_name}: {'; '.join(e.versions[:5])}"
                          f"{where}; NVD has no CPE configuration for it yet")[:600]
    return list(out.values()), notes, unsure


async def cna_match(progs: list[Program], entries: list[CnaEntry],
                    found: list[Match]) -> tuple[list[Match], dict[tuple[str, str], str], set[str]]:
    """Совпадения по записям CNA сверх найденного Grype (found - совпадения программ), см. cna_decide. Базы Grype
    нет или она не читается - ошибка движка (engines.EngineError): без нее не проверить, разобрал ли CVE NVD, а
    молча пустой ответ закрывал находки только по CNA (VMware Tools) как исправленные."""
    if not entries or not progs:
        return [], {}, set()
    path = _grype_db()
    if path is None:
        raise engines.EngineError("windows programs: CNA records not checked, no grype db")
    try:
        nvd = await asyncio.to_thread(nvd_cpes, path, {e.cve for e in entries})
    except (sqlite3.Error, OSError, ValueError) as exc:
        raise engines.EngineError(f"windows programs: CNA records not checked: {exc}"[:300]) from None
    return cna_decide(progs, entries, nvd, {(m.pkg_key, m.vuln_id) for m in found})


def doc_key(doc: bytes) -> str:
    """Ключ SBOM программ в результатах Grype, посчитанных заранее (service.prefetch)."""
    return hashlib.sha256(doc).hexdigest()


async def match(progs: list[Program], ready: dict[str, list] | None = None) -> list[Match]:
    """Совпадения программ из проверенного списка. Без таких программ Grype не запускается. ready - совпадения
    Grype, посчитанные заранее одним запуском на несколько объектов (doc_key -> services.parse_grype)."""
    doc = sbom(progs)
    if doc is None:
        return []
    found = (ready or {}).get(doc_key(doc))
    if found is None:
        try:
            found = await services.run_grype(doc)
        except ValueError as exc:
            raise engines.EngineError(f"windows programs: {exc}"[:300]) from None
    return to_matches(await drop_other_platforms(found), progs)
