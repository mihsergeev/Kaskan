"""Смягчение настройкой для CVE Kubernetes без исправления (app/k8s_mitigation.py).

Синтетические находки. Проверяется: блокировка gate засчитывается только чистой сборке версии не
ниже LockToDefault; положение по умолчанию, предрелиз, dirty-сборка и непонятная версия остаются
на разборе; другие CVE и модули справку не получают; находка не меняет статус.
"""

from types import SimpleNamespace

from app import k8s_mitigation as km
from app.models import Finding, HostPackage, HostSnapshot
from app.sessions import utcnow
from tests.conftest import make_asset

GIT, NS = "CVE-2025-1767", "CVE-2024-7598"


def f(rule: str, location: str, source="pkg", cves=None):
    return SimpleNamespace(source=source, rule_id=rule, cves=cves if cves is not None else [rule], location=location)


def verdict(rule, version, **kw):
    out = km.assess(f(rule, f"go-module:k8s.io/kubernetes@{version}", **kw))
    return out and out["verdict"]


def test_verdicts_by_version():
    # gitRepo: по умолчанию выключен с 1.33, закреплен с 1.36
    assert verdict(GIT, "v1.36.7") == "locked"
    assert verdict(GIT, "v1.37.0") == "locked"
    assert verdict(GIT, "v1.35.4") == "default"
    assert verdict(GIT, "v1.33.0") == "default"
    assert verdict(GIT, "v1.32.9") == "before"
    # предрелиз 1.36 младше выпуска 1.36.0: блокировку не засчитываем
    assert verdict(GIT, "v1.36.0-rc.1") == "default"
    # OrderedNamespaceDeletion: по умолчанию с 1.33, закреплен с 1.34
    assert verdict(NS, "v1.34.0") == "locked"
    assert verdict(NS, "v1.33.5") == "default"
    # dirty-сборка не наследует вывод чистого тега, непонятная версия - неизвестно
    assert verdict(GIT, "v1.36.7+dirty") == "dirty"
    assert verdict(NS, "(devel)") == "unknown"


def test_scope():
    # бюллетень Go с тем же CVE и находка в образе контейнера
    assert verdict("GO-2025-3521", "v1.36.7", cves=["CVE-2025-1767"]) == "locked"
    assert verdict("GO-2025-3547", "v1.36.7", cves=[]) == "locked"
    img = f(NS, "image:kindest/node:v1.37.0@sha256:" + "a" * 64 + "|go-module:k8s.io/kubernetes@v1.37.0",
            source="image")
    assert km.assess(img)["verdict"] == "locked"
    # другой CVE того же модуля, другой модуль с тем же CVE, не пакет - справки нет
    assert km.assess(f("CVE-2099-000001", "go-module:k8s.io/kubernetes@v1.36.7")) is None
    assert km.assess(f(GIT, "go-module:k8s.io/client-go@v0.36.7")) is None
    assert km.assess(f(GIT, "go-module:k8s.io/kubernetes@v1.36.7", source="external")) is None
    out = km.assess(f(GIT, "go-module:k8s.io/kubernetes@v1.36.7"))
    assert out == {"cve": GIT, "gate": "GitRepoVolumeDriver", "protective": False, "version": "v1.36.7",
                   "default_since": "1.33.0", "locked_since": "1.36.0", "gate_components": ["kubelet"],
                   "components": [], "applies": None, "paths": [], "needs_review": False, "verdict": "locked"}


# Регрессия (ревью): kubelet рабочего узла 1.36 получал по CVE-2024-7598 «закреплен, примите риск», хотя
# OrderedNamespaceDeletion работает в kube-apiserver и kube-controller-manager, а control plane
# управляемого кластера может быть другой версии. Теперь компонент берется из имени бинарника.
def test_component_from_binary_path():
    def run(rule, paths, version="v1.36.7"):
        return km.assess(f(rule, f"go-module:k8s.io/kubernetes@{version}"), paths)

    # находка в kubelet, gate - в control plane: вердикта «закреплен» нет
    out = run(NS, ["/usr/bin/kubelet"])
    assert (out["verdict"], out["applies"], out["components"]) == ("other_component", False, ["kubelet"])
    assert out["gate_components"] == ["kube-apiserver", "kube-controller-manager"]
    assert out["paths"] == ["/usr/bin/kubelet"]
    # то же для gitRepo: gate в kubelet, находка в kube-apiserver
    assert run(GIT, ["/usr/local/bin/kube-apiserver"])["verdict"] == "other_component"
    # нужный компонент - вердикт по версии
    assert run(NS, ["/usr/local/bin/kube-controller-manager"])["verdict"] == "locked"
    out = run(GIT, ["/usr/bin/kubelet"])
    assert (out["verdict"], out["applies"]) == ("locked", True)
    # хоть одна копия в нужном компоненте - вывод о ней
    assert run(NS, ["/usr/bin/kubelet", "/usr/bin/kube-apiserver"])["applies"] is True
    # единый бинарник несет все компоненты
    assert run(NS, ["/usr/local/bin/k3s"])["verdict"] == "locked"
    # непонятное имя бинарника: компонент неизвестен, вердикт по версии, но applies None
    out = run(NS, ["/opt/tools/mybinary"])
    assert (out["verdict"], out["applies"]) == ("locked", None)
    assert run(NS, ["/usr/bin/kubelet", "/opt/tools/mybinary"])["applies"] is None
    # не тот компонент важнее версии: и до блокировки, и dirty - other_component
    assert run(NS, ["/usr/bin/kubectl"], "v1.30.0")["verdict"] == "other_component"
    # needs_review находки доходит до карточки (текст «на разборе» только тогда)
    rev = SimpleNamespace(source="pkg", rule_id=NS, cves=[NS], location="go-module:k8s.io/kubernetes@v1.36.7",
                          needs_review=True)
    assert km.assess(rev)["needs_review"] is True


async def test_card_shows_mitigation_and_keeps_finding_open(app, admin, factory):
    a = await make_asset(admin)
    async with factory() as db:
        rows = [Finding(asset_id=a["id"], fingerprint=str(i) * 64, source="pkg", rule_id=rule, title=rule,
                        severity="medium", status="open", location=loc, cves=[rule], priority="P4",
                        package="k8s.io/kubernetes")
                for i, (rule, loc) in enumerate([(GIT, "go-module:k8s.io/kubernetes@v1.36.7"),
                                                 (NS, "go-module:k8s.io/kubernetes@v1.36.7+dirty"),
                                                 ("CVE-2099-000001", "go-module:k8s.io/kubernetes@v1.36.7")])]
        db.add_all(rows)
        await db.commit()
        ids = [r.id for r in rows]
    locked, dirty, other = [(await admin.get(f"/api/findings/{i}")).json() for i in ids]
    assert locked["mitigation"]["verdict"] == "locked" and locked["status"] == "open"
    assert dirty["mitigation"]["verdict"] == "dirty" and dirty["status"] == "open"
    assert other["mitigation"] is None


async def test_card_uses_binary_paths(app, admin, factory):
    a = await make_asset(admin, "host", "192.0.2.86", "node-86")
    async with factory() as db:
        snap = HostSnapshot(asset_id=a["id"], mode="agent", collected_at=utcnow(), hostname="n86.example.invalid",
                            report={})
        db.add(snap)
        await db.flush()
        row = Finding(asset_id=a["id"], fingerprint="k8" * 32, source="pkg", rule_id=NS, title=NS,
                      severity="medium", status="open", location="go-module:k8s.io/kubernetes@v1.36.7", cves=[NS],
                      priority="P4", package="k8s.io/kubernetes")
        db.add_all([row, HostPackage(asset_id=a["id"], snapshot_id=snap.id, origin="sbom", type="go-module",
                                     name="k8s.io/kubernetes", version="v1.36.7", location="/usr/bin/kubelet")])
        await db.commit()
        fid = row.id
    m = (await admin.get(f"/api/findings/{fid}")).json()["mitigation"]
    assert m["verdict"] == "other_component" and m["components"] == ["kubelet"]
    assert m["paths"] == ["/usr/bin/kubelet"] and m["needs_review"] is False
