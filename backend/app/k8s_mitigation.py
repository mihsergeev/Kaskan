"""Смягчение настройкой для уязвимостей Kubernetes без исправления кода.

Некоторые CVE Kubernetes не исправлены и не будут: защита - feature gate. Например, CVE-2025-1767
(том gitRepo) закрывается выключенным GitRepoVolumeDriver, CVE-2024-7598 (сетевые политики при
удалении namespace) - включенным OrderedNamespaceDeletion. Сканеры видят k8s.io/kubernetes нужной
версии и честно пишут «затронуто, исправления нет».

Карточка находки показывает, что известно о gate для этой версии, отдельно от исправления кода:
- locked: версия не ниже той, с которой gate закреплен в нужном положении (LockToDefault в
  pkg/features/kube_features.go): флагом его не переключить, защита в коде этой версии;
- default: положение по умолчанию нужное, но флаг --feature-gates может его изменить - проверьте
  флаги kubelet, kube-apiserver и kube-controller-manager;
- before: по умолчанию защиты нет;
- dirty: сборка из измененных исходников - вывод для чистого тега не переносится;
- unknown: версию не разобрать;
- other_component: версия найдена в другом компоненте (по имени бинарника), а gate работает не там.
  GitRepoVolumeDriver проверяет kubelet, OrderedNamespaceDeletion - kube-apiserver и контроллер
  namespace в kube-controller-manager. kubelet рабочего узла 1.36 ничего не говорит о control plane
  управляемого кластера другой версии, поэтому «закреплен» по нему не выдаем.

Это справка, не решение: находка остается открытой, статус меняет человек («Принять риск» с
причиной). Числа версий взяты из исходников Kubernetes (kube_features.go), не из версии находки.
"""

import posixpath
import re
from dataclasses import dataclass

from app.match.versions import semver_compare
from app.models import Finding

MODULE = "k8s.io/kubernetes"
LOCKED, DEFAULT, BEFORE, DIRTY, UNKNOWN = "locked", "default", "before", "dirty", "unknown"
OTHER = "other_component"
_VERSION = re.compile(r"v?(\d+\.\d+\.\d+)(?:-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")


@dataclass(frozen=True)
class Gate:
    gate: str
    # нужное для защиты положение: False - выключен, True - включен
    protective: bool
    default_since: str
    locked_since: str
    # компоненты, в которых gate работает (там его версия и флаги имеют значение)
    components: tuple[str, ...]


# kube_features.go (kubernetes 496e42aee60c, проверено 29.11.2026):
# GitRepoVolumeDriver: 1.33 Default false, Deprecated; 1.36 Default false, LockToDefault
# OrderedNamespaceDeletion: 1.33 Default true, Beta; 1.34 Default true, GA, LockToDefault
GATES: dict[str, Gate] = {
    "CVE-2025-1767": Gate("GitRepoVolumeDriver", False, "1.33.0", "1.36.0", ("kubelet",)),
    "CVE-2024-7598": Gate("OrderedNamespaceDeletion", True, "1.33.0", "1.34.0",
                          ("kube-apiserver", "kube-controller-manager")),
}
ALIASES = {"GO-2025-3521": "CVE-2025-1767", "GO-2025-3547": "CVE-2024-7598"}

# компонент по имени бинарника. Единый бинарник (k3s, hyperkube, kubelite MicroK8s) несет все сразу
COMPONENTS = frozenset({"kubelet", "kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy",
                        "kubectl", "kubeadm"})
BUNDLES = frozenset({"k3s", "hyperkube", "kubelite"})
MAX_PATHS = 5


def _components(paths: list[str], g: Gate) -> tuple[list[str], bool | None]:
    """Компоненты копий по именам бинарников и действует ли в них gate: True - хоть одна копия в
    нужном компоненте, False - все копии узнаны и все не там, None - компонент не определить."""
    names = [posixpath.basename(p) for p in paths]
    known = sorted({n for n in names if n in COMPONENTS or n in BUNDLES})
    if any(n in g.components or n in BUNDLES for n in known):
        return known, True
    if names and len(known) == len(set(names)):
        return known, False
    return known, None


def _module_version(location: str) -> str | None:
    """Версия k8s.io/kubernetes из места находки (go-module:... или image:...|go-module:...)."""
    tail = location.rsplit("|", 1)[-1]
    prefix = f"go-module:{MODULE}@"
    return tail[len(prefix):] if tail.startswith(prefix) else None


def _gate_for(f: Finding) -> tuple[str, Gate] | None:
    for vid in (f.rule_id, *(f.cves or [])):
        cve = ALIASES.get(vid, vid)
        if cve in GATES:
            return cve, GATES[cve]
    return None


def assess(f: Finding, paths: list[str] | None = None) -> dict | None:
    """Смягчение настройкой для находки или None, если для нее ничего не известно. paths - пути
    копий модуля (бинарников) из SBOM: по имени бинарника видно, в каком он компоненте."""
    if f.source not in ("pkg", "image"):
        return None
    version = _module_version(f.location or "")
    found = _gate_for(f)
    if version is None or found is None:
        return None
    cve, g = found
    found_in, applies = _components(paths or [], g)
    out = {"cve": cve, "gate": g.gate, "protective": g.protective, "version": version[:100],
           "default_since": g.default_since, "locked_since": g.locked_since,
           "gate_components": list(g.components), "components": found_in, "applies": applies,
           "paths": [p[:300] for p in (paths or [])[:MAX_PATHS]],
           "needs_review": bool(getattr(f, "needs_review", False))}
    if applies is False:
        return out | {"verdict": OTHER}
    m = _VERSION.fullmatch(version)
    if m is None:
        return out | {"verdict": UNKNOWN}
    if m.group(2) and "dirty" in m.group(2):
        return out | {"verdict": DIRTY}
    # предрелиз (v1.36.0-rc.1) младше выпуска: сравниваем с ним целиком, без +build
    core = version.split("+", 1)[0].removeprefix("v")
    if semver_compare(core, g.locked_since) >= 0:
        return out | {"verdict": LOCKED}
    if semver_compare(core, g.default_since) >= 0:
        return out | {"verdict": DEFAULT}
    return out | {"verdict": BEFORE}
