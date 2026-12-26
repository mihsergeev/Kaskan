"""Сравнение версий по правилам экосистем.

dpkg (Debian, Ubuntu), rpm (RHEL и производные, SUSE) и apk (Alpine) - свои алгоритмы: неправильное сравнение
здесь сразу дает ложные «уязвимо» или, хуже, пропуски. PyPI - PEP 440 через
packaging, npm и Go - semver.
"""

import re
from functools import cmp_to_key
from typing import NamedTuple

from packaging.version import InvalidVersion, Version


def _cmp(a, b) -> int:
    return (a > b) - (a < b)


# ---------------------------------------------------------------- чья сборка пакета
# Одна классификация ревизии пакета deb или rpm на все сопоставление (build_origin): службы с версией от агента
# (services.agent_resolve: пакет дистрибутива - CVE ведут находки пакета ОС) и сторонние сборки без исправления от
# дистрибутива (thirdparty.py, ubuntu.judge). Раньше их было две, и они расходились: официальный MySQL APT
# (8.0.40-1ubuntu22.04) и Remi (.el9.remi) шли как пакеты дистрибутива, Debian ~deb12u1 и ~bpo12+1 в службах -
# как сторонние, PGDG и MariaDB.org не распознавались вовсе.
#
# Архив дистрибутива - только по белому списку форм ревизии (fullmatch), без сторонних меток:
# - Ubuntu: 2ubuntu7.21, 0.1build1, бэкпорты 1ubuntu0.1~24.04.1 и 3~ubuntu24.04.1, +esmN, Cloud Archive ~cloudN;
# - Debian: +deb12u3, ~deb12u1 (stable updates), ~bpo12+1 (backports), binNMU +bN после них;
# - RHEL и пересборки (Rocky, Alma): 14.el9_2.1, 1.el9, модули 1.module+el8.9.0+19500+abcdef12.
# Сторонняя сборка - по явным меткам: nginx.org (1~noble, .el9.ngx), sury.org, PPA, Remi, PGDG, MariaDB.org
# (+maria~ubu2204), CodeIT, Docker (~ubuntu.24.04~noble, ~debian.12~bookworm), MySQL APT (-1ubuntu22.04: номер
# выпуска Ubuntu с нулем, у ревизий Ubuntu так не бывает). Остальное (ревизия «1», «2+b1», локальная пересборка
# 2ubuntu7.21+local1, нативная версия) - не знаем: не пакет дистрибутива и не сторонний.
DISTRO, THIRD_PARTY = "distro", "third_party"
_ARCHIVE_FORMS = (
    ("Ubuntu", re.compile(r"[0-9][0-9.]*(?:(?:ubuntu|build)[0-9][0-9.]*)+(?:~(?:ubuntu)?[0-9][0-9.]*)*"
                          r"(?:~cloud[0-9]+)?(?:\+ubuntu[0-9][0-9.]*)?(?:\+esm[0-9][0-9.]*)?"
                          r"|[0-9][0-9.]*~ubuntu[0-9][0-9.]*(?:~cloud[0-9]+)?")),
    ("Debian", re.compile(r"[0-9][0-9.]*(?:\+b[0-9]+)?(?:[+~]deb[0-9]+u[0-9]+(?:\+b[0-9]+)?|~bpo[0-9]+\+[0-9]+)")),
    ("RHEL", re.compile(r"[0-9][0-9.]*\.el[0-9]+(?:_[0-9]+)*(?:\.[0-9]+)*"
                        r"|[0-9][0-9.]*\.module\+el[0-9][0-9.]*\+[0-9]+\+[0-9a-f]+(?:\.[0-9]+)*")),
)
# метки сторонних репозиториев - во всей версии (MariaDB.org: 1:10.11.9+maria~ubu2204 без ревизии)
_THIRD_PARTY_MARK = re.compile(r"sury|ppa|ngx|nginx|remi|pgdg|maria|~ubu\d|codeit|docker|~ubuntu\.|~debian\.", re.I)
# в ревизии: кодовое имя выпуска (nginx.org 1~noble, 1~bookworm), MySQL APT 1ubuntu22.04
_THIRD_PARTY_REV = re.compile(r"~(?!ubuntu\d|deb\d|bpo\d|cloud\d)[a-z]|^1ubuntu(?:1[4-9]|[23][0-9])\.(?:04|10)$", re.I)


class BuildOrigin(NamedTuple):
    """kind - DISTRO, THIRD_PARTY или "" (не знаем), distro - Ubuntu | Debian | RHEL у DISTRO."""

    kind: str = ""
    distro: str = ""


def build_origin(version: str) -> BuildOrigin:
    """Чья сборка пакета ОС по его версии: архив дистрибутива, сторонний репозиторий или не знаем."""
    v = version.strip()
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    rev = v.rpartition("-")[2] if "-" in v else ""
    if _THIRD_PARTY_MARK.search(v) or (rev and _THIRD_PARTY_REV.search(rev)):
        return BuildOrigin(THIRD_PARTY)
    for name, rx in _ARCHIVE_FORMS:
        if rev and rx.fullmatch(rev.lower()):
            return BuildOrigin(DISTRO, name)
    return BuildOrigin()


def third_party_build(version: str) -> bool:
    """Ревизия пакета явно не из архива дистрибутива (build_origin): решение трекера дистрибутива о его собственном
    пакете к такой сборке не относится (app/match/thirdparty.py). Нет признаков - не знаем: False."""
    return build_origin(version).kind == THIRD_PARTY


# ---------------------------------------------------------------- dpkg
def _dpkg_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_part(a: str, b: str) -> int:
    """Сравнение upstream или debian-ревизии (алгоритм verrevcmp из dpkg)."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = _cmp(a[i], b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdecimal() else 0
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, ""
    return epoch, up, rev


def dpkg_compare(a: str, b: str) -> int:
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return _cmp(ea, eb)
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# ---------------------------------------------------------------- rpm
def _rpm_segment(s: str, i: int, digits: bool) -> int:
    while i < len(s) and (s[i].isdigit() if digits else (s[i].isascii() and s[i].isalpha())):
        i += 1
    return i


def rpmvercmp(a: str, b: str) -> int:
    """Сравнение version или release по алгоритму rpmvercmp (rpm/rpmio/rpmvercmp.c): сегменты из цифр и букв,
    разделители не в счет, «~» меньше всего (1.0~rc1 < 1.0), «^» больше конца строки (1.0^git1 > 1.0)."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) or j < len(b):
        while i < len(a) and not (a[i].isascii() and a[i].isalnum()) and a[i] not in "~^":
            i += 1
        while j < len(b) and not (b[j].isascii() and b[j].isalnum()) and b[j] not in "~^":
            j += 1
        ca, cb = a[i] if i < len(a) else "", b[j] if j < len(b) else ""
        if ca == "~" or cb == "~":
            if ca != "~":
                return 1
            if cb != "~":
                return -1
            i, j = i + 1, j + 1
            continue
        if ca == "^" or cb == "^":
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != "^":
                return 1
            if cb != "^":
                return -1
            i, j = i + 1, j + 1
            continue
        if not (ca and cb):
            break
        digits = ca.isdigit()
        ei, ej = _rpm_segment(a, i, digits), _rpm_segment(b, j, digits)
        sa, sb = a[i:ei], b[j:ej]
        i, j = ei, ej
        if not sb:
            # сегменты разного вида: числовой старше буквенного
            return 1 if digits else -1
        if digits:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return _cmp(len(sa), len(sb))
        if sa != sb:
            return _cmp(sa, sb)
    if i >= len(a) and j >= len(b):
        return 0
    return -1 if i >= len(a) else 1


def _rpm_split(v: str) -> tuple[int, str, str]:
    """epoch:version-release; нет эпохи - 0, нет release - пусто."""
    v = v.strip()
    epoch = 0
    head, sep, rest = v.partition(":")
    if sep and head.isdecimal():
        epoch, v = int(head), rest
    ver, sep, rel = v.rpartition("-")
    return (epoch, ver, rel) if sep else (epoch, v, "")


def rpm_compare(a: str, b: str) -> int:
    """Версии пакетов rpm (RHEL, Rocky, Alma, Fedora, SUSE, Amazon): эпоха (нет - 0), version, release.
    release сравнивается, только если он есть у обеих: 2.34 против 2.34-100.el9 - равны, как у rpm."""
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return _cmp(ea, eb)
    return rpmvercmp(va, vb) or (rpmvercmp(ra, rb) if ra and rb else 0)


# ---------------------------------------------------------------- apk
_APK_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "": 0, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
_APK_RE = re.compile(r"^([0-9][0-9.]*)([a-z]?)((?:_[a-z]+[0-9]*)*)(?:-r([0-9]+))?$")


def _apk_key(v: str):
    m = _APK_RE.match(v.strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".") if x != ""]
    letter = m.group(2) or ""
    suffixes = []
    for s in re.findall(r"_([a-z]+)([0-9]*)", m.group(3) or ""):
        suffixes.append((_APK_SUFFIX.get(s[0], 0), int(s[1] or 0)))
    rev = int(m.group(4) or 0)
    return nums, letter, suffixes, rev


def apk_compare(a: str, b: str) -> int:
    ka, kb = _apk_key(a), _apk_key(b)
    if ka is None or kb is None:
        return natural_compare(a, b)
    na, nb = ka[0], kb[0]
    for x, y in zip(na, nb, strict=False):
        if x != y:
            return _cmp(x, y)
    if len(na) != len(nb):
        return _cmp(len(na), len(nb))
    if ka[1] != kb[1]:
        return _cmp(ka[1], kb[1])
    sa, sb = ka[2] or [(0, 0)], kb[2] or [(0, 0)]
    for x, y in zip(sa, sb, strict=False):
        if x != y:
            return _cmp(x, y)
    if len(sa) != len(sb):
        # лишний суффикс после общих: _p больше, _rc/_beta меньше
        extra = (sa if len(sa) > len(sb) else sb)[min(len(sa), len(sb))]
        sign = 1 if extra[0] > 0 else -1
        return sign if len(sa) > len(sb) else -sign
    return _cmp(ka[3], kb[3])


# ---------------------------------------------------------------- semver (npm, Go)
_SEMVER_RE = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def _semver_key(v: str):
    m = _SEMVER_RE.match(v.strip())
    if not m:
        return None
    core = tuple(int(x or 0) for x in m.group(1, 2, 3))
    pre = m.group(4)
    return core, pre


def _pre_cmp(a: str | None, b: str | None) -> int:
    if a == b:
        return 0
    if a is None:
        return 1  # релиз старше любой предварительной версии
    if b is None:
        return -1
    for x, y in zip(a.split("."), b.split("."), strict=False):
        if x == y:
            continue
        if x.isdecimal() and y.isdecimal():
            return _cmp(int(x), int(y))
        if x.isdecimal():
            return -1
        if y.isdecimal():
            return 1
        return _cmp(x, y)
    return _cmp(len(a.split(".")), len(b.split(".")))


def semver_compare(a: str, b: str) -> int:
    ka, kb = _semver_key(a), _semver_key(b)
    if ka is None or kb is None:
        return natural_compare(a, b)
    return _cmp(ka[0], kb[0]) or _pre_cmp(ka[1], kb[1])


# ---------------------------------------------------------------- PEP 440
def pep440_compare(a: str, b: str) -> int:
    try:
        return _cmp(Version(a), Version(b))
    except InvalidVersion:
        return natural_compare(a, b)


# ---------------------------------------------------------------- запасной вариант
def _natural_key(v: str) -> list:
    return [(0, int(p), "") if p.isdecimal() else (1, 0, p) for p in re.split(r"(\d+)", v) if p]


def natural_compare(a: str, b: str) -> int:
    return _cmp(_natural_key(a), _natural_key(b))


COMPARATORS = {
    "dpkg": dpkg_compare,
    "apk": apk_compare,
    "rpm": rpm_compare,
    "semver": semver_compare,
    "pep440": pep440_compare,
    "natural": natural_compare,
}


def comparator_for(ecosystem: str):
    eco = ecosystem.split(":", 1)[0]
    if eco in ("Debian", "Ubuntu"):
        return dpkg_compare
    if eco == "Alpine":
        return apk_compare
    if eco == "PyPI":
        return pep440_compare
    if eco in ("npm", "Go", "crates.io"):
        return semver_compare
    return natural_compare


def sort_versions(versions: list[str], compare) -> list[str]:
    return sorted(versions, key=cmp_to_key(compare))
