"""Где лежит зависимость приложения и что обновлять: путь из SBOM -> приложение.

Пакеты языков (модули Go, jar, wheel, node_modules) обновляются не сами по себе, а вместе с
тем, во что они собраны: модуль golang.org/x/net в /var/lib/k0s/bin/containerd чинится
обновлением k0s, а не «go get». Здесь только разбор пути (syft:location:0:path из SBOM, см.
collector/report.py sbom_packages), без базы:

- таблица известных путей: дистрибутивы Kubernetes (k0s, k3s, RKE2), Docker, containerd, runc,
  kubelet, snap, агент Kaskan;
- раскладки языков: node_modules -> корень проекта, venv и site-packages -> путь окружения,
  lock-файлы -> каталог проекта, jar -> файл;
- /opt/<app>/... -> <app>, /usr/local/bin/<x> -> <x>;
- неизвестный путь показывается как есть: имя приложения не выдумывается.

Владелец файла из пакета ОС в снимке не записан (dpkg -S агент не спрашивает). Поэтому пакет ОС
называется, только если путь из таблицы известных и на сервере стоит пакет-кандидат (docker-ce для
/usr/bin/dockerd), или бинарник из /usr/bin, /usr/sbin, /bin, /sbin назван так же, как пакет ОС, который стоит
на сервере (в том числе с «-» вместо «_»: /usr/sbin/zabbix_agent2 - пакет zabbix-agent2). Владелец остальных
путей не выдумывается.
"""

import re
from dataclasses import dataclass

# вид места: значок в интерфейсе
BINARY = "binary"  # исполняемый файл с вшитыми зависимостями (Go, Rust)
LIBRARY = "library"  # библиотека или окружение: jar, site-packages, venv
PROJECT = "project"  # проект с lock-файлом или node_modules
IMAGE = "image"  # образ контейнера (места пакетов образов, app/match/service.py)

# как обновлять (тексты задач в app/tasks.py)
DISTRO = "distro"  # дистрибутив Kubernetes: обновить его целиком
KASKAN = "kaskan"  # агент Kaskan: обновляется с выпуском панели
SNAP = "snap"  # snap refresh <name>
OS_PACKAGE = "ospkg"  # бинарник из пакета ОС: обновить пакет
ENV = "env"  # окружение Python: обновить пакеты в нем
SYSTEM_PYTHON = "syspy"  # каталог системного Python: обычно пакеты ОС python3-*
PROJECT_HINT = "project"  # проект: lock-файл, пересборка
NPM_GLOBAL = "npm_global"  # глобальный пакет npm
APP = "app"  # приложение, найденное по раскладке пути (/opt/<app>, /usr/local/bin/<x>)
PATH = "path"  # неизвестный путь: показываем как есть

MAX_PATH = 300


@dataclass(frozen=True)
class Where:
    kind: str  # binary | library | project
    key: str  # ключ приложения: одинаковый у всех путей одного приложения (k0s, /srv/shop)
    app: str  # имя приложения для заголовка: k0s, kaskan-agent, shop, или сам путь
    part: str = ""  # бинарник внутри приложения: containerd у k0s
    path: str = ""  # путь для показа: файл или корень проекта (окружения)
    hint: str = PATH
    os_packages: tuple[str, ...] = ()  # пакеты ОС, из которых приложение (только известные и стоящие)


@dataclass(frozen=True)
class _Known:
    pattern: re.Pattern
    key: str
    app: str
    hint: str
    packages: tuple[str, ...] = ()


def _k(rx: str, key: str, app: str, hint: str, packages: tuple[str, ...] = ()) -> _Known:
    return _Known(re.compile(rx), key, app, hint, packages)


_DOCKER_PKGS = ("docker-ce", "docker-ce-cli", "docker.io", "moby-engine", "moby-cli", "docker-compose-plugin",
                "docker-buildx-plugin", "docker-ce-rootless-extras")
_BIN = r"/(?:usr/(?:local/)?)?s?bin/"
# порядок важен: первое совпадение
KNOWN: tuple[_Known, ...] = (
    _k(r"^/var/lib/k0s/", "k0s", "k0s", DISTRO),
    _k(r"^/usr/(?:local/)?s?bin/k0s$", "k0s", "k0s", DISTRO),
    _k(r"^/var/lib/rancher/k3s/", "k3s", "k3s", DISTRO),
    _k(r"^/usr/(?:local/)?s?bin/k3s$", "k3s", "k3s", DISTRO),
    _k(r"^/var/lib/rancher/rke2/", "rke2", "RKE2", DISTRO),
    _k(r"^/(?:usr/(?:local/)?s?bin|opt/rke2/bin)/rke2$", "rke2", "RKE2", DISTRO),
    _k(r"^/usr/local/libexec/kaskan/kaskan-agent$", "kaskan-agent", "kaskan-agent", KASKAN),
    _k(r"^/usr/(?:local/)?(?:s?bin|libexec/docker(?:/cli-plugins)?)/(?:docker[\w.+-]*|dockerd)$", "docker",
       "Docker", OS_PACKAGE, _DOCKER_PKGS),
    _k(r"^/usr/(?:local/)?s?bin/(?:containerd(?:-shim[\w.+-]*|-stress)?|ctr)$", "containerd", "containerd",
       OS_PACKAGE, ("containerd.io", "containerd", "moby-containerd")),
    _k(r"^/usr/(?:local/)?s?bin/runc$", "runc", "runc", OS_PACKAGE, ("runc", "containerd.io", "moby-runc")),
    _k(r"^/usr/(?:local/)?s?bin/(?:kubelet|kubeadm|kubectl|kube-proxy)$", "kubernetes", "Kubernetes", OS_PACKAGE,
       ("kubelet", "kubeadm", "kubectl")),
    # snapd: десяток бинарников (/usr/bin/snap, /usr/lib/snapd/snap-exec, snapctl...) из одного пакета ОС
    _k(r"^/usr/(?:lib|libexec)/snapd/|^/usr/bin/snap(?:ctl)?$", "snapd", "snapd", OS_PACKAGE, ("snapd",)),
)

_ARCHIVE = re.compile(r"^(.+?\.(?:jar|war|ear|hpi|jpi|par|sar|nar|kar))(?:[!:/].*)?$", re.I)
_NODE = re.compile(r"^(.*?)/node_modules/((?:@[^/]+/)?[^/]+)")
_PY = re.compile(r"^(.*?)/(?:lib(?:64)?/python[\d.]*/)?((?:site|dist)-packages)/")
_PY_ENV = re.compile(r"^(.*?)/lib(?:64)?/python[\d.]*/(?:site|dist)-packages/")
_OPT = re.compile(r"^/opt/([^/]+)/")
_LIBEXEC = re.compile(r"^/usr/(?:local/)?libexec/([^/]+)/")
# /usr/lib/<пакет>/<бинарник>: все бинарники каталога - одно приложение (обычно один пакет ОС).
# Каталоги архитектур и интерпретаторов - не приложения
_USR_LIB = re.compile(r"^/usr/(?:lib|lib64|lib32)/([^/]+)/")
_NOT_APP_DIRS = re.compile(r"-linux-gnu|^python|^perl|^ruby|^node|^jvm$|^go(?:-[\d.]+)?$|^firmware$|^modules$")
_USER_BIN = re.compile(r"/(?:go|\.cargo|\.local)/bin/([^/]+)$")
_SNAP = re.compile(r"^/snap/([a-z0-9][a-z0-9-]{0,39})/")
_SYS_BIN = re.compile(r"^/(?:usr/)?s?bin/([^/]+)$")
_LOCAL_BIN = re.compile(r"^/usr/local/s?bin/([^/]+)$")
_GLOBAL_NODE = ("/usr/lib", "/usr/local/lib", "/usr/share", "/usr/lib64", "/usr/local/share", "/opt/homebrew/lib")
_SYSTEM_PREFIX = ("", "/usr")
LOCKFILES = frozenset({
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "composer.lock", "installed.json", "Gemfile.lock", "poetry.lock", "Pipfile.lock", "pdm.lock", "uv.lock",
    "requirements.txt", "go.mod", "go.sum", "Cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "gradle.lockfile", "packages.lock.json", "mix.lock", "pubspec.lock", "conan.lock", "Package.resolved",
})


# версия Go-тулчейна в SBOM: «go1.23.1»; движки сопоставления пишут ее и без «go» (stdlib@1.23.1)
GO_PREFIX_RE = "^go([0-9])"


def package_refs(ptype: str, name: str, version: str) -> list[str]:
    """Места находки (location до «@версии» включительно), которые означают этот пакет SBOM: сама версия и,
    у версии Go-тулчейна, она же без «go» - иначе находка stdlib@1.23.1 не нашла бы свой бинарник."""
    refs = [f"{ptype}:{name}@{version}"]
    m = re.match(GO_PREFIX_RE, version or "")
    if m:
        refs.append(f"{ptype}:{name}@{version[2:]}")
    return refs


def clean(path: str) -> str:
    """Путь одной строкой без управляющих символов, с ведущим «/», не длиннее MAX_PATH."""
    p = "".join(ch for ch in str(path or "") if ch.isprintable()).strip()
    if p and not p.startswith("/"):
        p = "/" + p
    return p[:MAX_PATH]


def _base(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


def _dir(path: str) -> str:
    d = path.rstrip("/").rsplit("/", 1)[0]
    return d or "/"


def _kind(path: str) -> str:
    """Вид неизвестного файла: без расширения - бинарник, иначе библиотека."""
    return BINARY if "." not in _base(path) else LIBRARY


def sys_bin_packages(name: str) -> tuple[str, ...]:
    """Имена пакета ОС, которым может принадлежать системный бинарник: само имя и с «-» вместо «_»
    (zabbix_agent2 - пакет zabbix-agent2). Пакет считается владельцем, только если он стоит на сервере."""
    dashed = name.replace("_", "-")
    return (name, dashed) if dashed != name else (name,)


def locate(path: str, os_packages: frozenset[str] | set[str] = frozenset()) -> Where | None:
    """Приложение, которое надо обновить, по пути пакета из SBOM. None - пути нет.

    os_packages - имена пакетов ОС на сервере: по ним называется пакет ОС для известных путей."""
    p = clean(path)
    if not p or p == "/":
        return None
    base = _base(p)
    for k in KNOWN:
        if k.pattern.search(p):
            installed = tuple(x for x in k.packages if x in os_packages)
            hint = k.hint if k.hint != OS_PACKAGE or installed else APP
            return Where(kind=BINARY, key=k.key, app=k.app, part="" if base == k.key else base, path=p, hint=hint,
                         os_packages=installed)
    m = _SNAP.match(p)
    if m:
        name = m.group(1)
        return Where(kind=BINARY, key=f"snap:{name}", app=name, part="" if base == name else base, path=p,
                     hint=SNAP)
    arch = _ARCHIVE.match(p)
    if arch:
        p = arch.group(1)
        base = _base(p)
    node, py, env = _NODE.match(p), _PY.match(p), _PY_ENV.match(p)
    m = _OPT.match(p)
    if m:
        app = m.group(1)
        root = f"/opt/{app}"
        if node:
            return Where(kind=PROJECT, key=root, app=app, path=node.group(1), hint=PROJECT_HINT)
        if py:
            return Where(kind=LIBRARY, key=root, app=app, path=env.group(1) if env else p[: py.end() - 1], hint=ENV)
        if base in LOCKFILES:
            return Where(kind=PROJECT, key=root, app=app, path=_dir(p), hint=PROJECT_HINT)
        return Where(kind=LIBRARY if arch else _kind(p), key=root, app=app, part="" if base == app else base,
                     path=p, hint=APP)
    if node:
        root, pkg = node.group(1) or "/", node.group(2)
        if root in _GLOBAL_NODE:
            key = f"{root}/node_modules/{pkg}"
            return Where(kind=PROJECT, key=key, app=pkg, path=key, hint=NPM_GLOBAL)
        return Where(kind=PROJECT, key=root, app=_base(root) or root, path=root, hint=PROJECT_HINT)
    if py:
        prefix = env.group(1) if env else py.group(1)
        site = p[: py.end() - 1]
        if prefix in _SYSTEM_PREFIX:
            return Where(kind=LIBRARY, key=site, app=site, path=site, hint=SYSTEM_PYTHON)
        if prefix == "/usr/local":
            return Where(kind=LIBRARY, key=site, app=site, path=site, hint=ENV)
        return Where(kind=LIBRARY, key=prefix, app=prefix, path=prefix, hint=ENV)
    if base in LOCKFILES:
        root = _dir(p)
        if base == "installed.json" and root.endswith("/vendor/composer"):
            root = root.removesuffix("/vendor/composer") or "/"
        return Where(kind=PROJECT, key=root, app=_base(root) or root, path=root, hint=PROJECT_HINT)
    if arch:
        return Where(kind=LIBRARY, key=p, app=base, path=p, hint=APP)
    m = _LOCAL_BIN.match(p) or _USER_BIN.search(p)
    if m:
        return Where(kind=BINARY, key=p, app=m.group(1), path=p, hint=APP)
    m = _SYS_BIN.match(p)
    if m:
        name = m.group(1)
        pkg = next((x for x in sys_bin_packages(name) if x in os_packages), "")
        if pkg:
            return Where(kind=BINARY, key=p, app=name, path=p, hint=OS_PACKAGE, os_packages=(pkg,))
        return Where(kind=BINARY, key=p, app=name, path=p, hint=APP)
    m = _USR_LIB.match(p)
    if m and not _NOT_APP_DIRS.search(m.group(1)):
        app = m.group(1)
        if app in os_packages:
            return Where(kind=_kind(p), key=f"ospkg:{app}", app=app, part=base, path=p, hint=OS_PACKAGE,
                         os_packages=(app,))
        return Where(kind=_kind(p), key=p.split(f"/{app}/", 1)[0] + f"/{app}", app=app, part=base, path=p, hint=APP)
    m = _LIBEXEC.match(p)
    if m:
        app = m.group(1)
        return Where(kind=_kind(p), key=p.split(f"/libexec/{app}/", 1)[0] + f"/libexec/{app}", app=app,
                     part=base, path=p, hint=APP)
    return Where(kind=_kind(p), key=p, app=p, path=p, hint=PATH)


def finding_ref(location: str) -> tuple[str, str, str] | None:
    """(тип, имя, версия) из места находки пакета языка «go-module:golang.org/x/net@v0.23.0».

    Имя может начинаться с «@» (npm @scope/pkg), поэтому версия - после последнего «@»."""
    ptype, sep, rest = (location or "").partition(":")
    if not sep or "@" not in rest[1:]:
        return None
    name, _, version = rest.rpartition("@")
    return (ptype, name, version) if ptype and name else None


def label(w: Where) -> str:
    """Короткое имя места: «k0s (containerd)», «shop», путь."""
    return f"{w.app} ({w.part})" if w.part and w.part != w.app else w.app
