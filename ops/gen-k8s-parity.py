#!/usr/bin/env python3
"""Общий набор данных k8s-parity.json: сырые ответы API Kubernetes и снимок, который из них
делает сканер (kaskan_scanner.k8s.run). Тем же набором проверяются помощник в кластере
(collector/cluster_test.go) и прием на бэкенде. Данные синтетические.

    python3 ops/gen-k8s-parity.py   (нужен httpx; пишет три одинаковые копии)

Ожидаемый снимок считает сканер, руками его не правят. ops/check-consistency.py
проверяет, что копии совпадают."""

import asyncio
import gzip
import json
import sys
from pathlib import Path

import httpx

WT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WT / "scanner"))
from kaskan_scanner import k8s  # noqa: E402
from kaskan_scanner.guard import Guard  # noqa: E402

LONG = "x" * 300
CYR = "я" * 300


def pod(ns, name, spec, *, owners=None, phase="Running", extra_meta=None):
    meta = {"namespace": ns, "name": name, "uid": "00000000-0000-4000-8000-000000000001",
            "annotations": {"kubectl.kubernetes.io/last-applied-configuration": "{\"secret\":\"must-not-leak-annot\"}"},
            "managedFields": [{"manager": "kubectl", "fieldsV1": {"f:spec": {}}}]}
    if owners is not None:
        meta["ownerReferences"] = owners
    meta.update(extra_meta or {})
    return {"metadata": meta, "spec": spec, "status": {"phase": phase, "podIP": "192.0.2.50"}}


ENV = [
    {"name": "DB_PASSWORD", "value": "must-not-leak-1"},
    {"name": "STRIPE_API_KEY", "value": "must-not-leak-2"},
    {"name": "DATABASE_URL", "value": "postgres://app:must-not-leak-3@db.example.invalid/app"},
    {"name": "JWT_SECRET", "valueFrom": {"secretKeyRef": {"name": "jwt", "key": "secret"}}},
    {"name": "POSTGRES_PASSWORD_FILE", "value": "/run/secrets/db"},
    {"name": "AWS_ACCESS_KEY_ID", "value": "AKIAEXAMPLE"},
    {"name": "PUBLIC_KEY", "value": "ssh-ed25519 AAAA"},
    {"name": "AUTH_TOKEN", "value": "$(OTHER_VAR)"},
    {"name": "DISABLE_PASSWORD", "value": "true"},
    {"name": "SPACED_TOKEN", "value": "  TRUE  "},
    {"name": "PWD", "value": "/app"},
    {"name": "OLDPWD", "value": "/"},
    {"name": "LOG_LEVEL", "value": "debug"},
    {"name": "redis_pass", "value": "must-not-leak-4"},
    {"name": "Api_Key", "value": "must-not-leak-5"},
    {"name": "SENTRY_DSN", "value": "https://key:must-not-leak-6@sentry.example.invalid/1"},
    {"name": "EMPTY_SECRET", "value": ""},
    {"name": "NUM_TOKEN", "value": 12345},
    {"name": 7, "value": "must-not-leak-7"},
    {"name": "TOKEN\u0007BELL", "value": "must-not-leak-8"},
    {"value": "must-not-leak-9"},
    "not-an-object",
]

PODS_PAGE1 = [
    pod("default", "debug", {
        "serviceAccountName": "default", "nodeName": "node-1", "hostPID": True, "hostNetwork": True,
        "securityContext": {"runAsNonRoot": False, "seccompProfile": {"type": "RuntimeDefault"}},
        "automountServiceAccountToken": False,
        "initContainers": [{
            "name": "init", "image": "busybox:1.37",
            "securityContext": {"runAsUser": 0, "seccompProfile": {}},
            "volumeMounts": [{"name": "logs", "mountPath": "/l", "readOnly": True}],
        }],
        "containers": [{
            "name": "app", "image": "busybox", "env": ENV,
            "securityContext": {"privileged": True, "capabilities": {"add": ["CAP_SYS_ADMIN", "net_raw", "cap_chown"]},
                                "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": True,
                                "readOnlyRootFilesystem": True, "seccompProfile": {"type": "Unconfined"}},
            "resources": {"limits": {"memory": "256Mi", "cpu": "1", "ephemeral-storage": "1Gi"},
                          "requests": {"cpu": "100m"}},
            "volumeMounts": [{"name": "etc", "mountPath": "/host/etc"},
                             {"name": "logs", "mountPath": "/l", "readOnly": True}],
        }, {
            "name": "sidecar", "image": "registry.example.invalid/lib/proxy@sha256:" + "0" * 64,
            "securityContext": {"runAsUser": 1000.0, "allowPrivilegeEscalation": False},
            "volumeMounts": [{"name": "etc", "mountPath": "/e", "readOnly": True}],
            "env": [{"name": "PROXY_PASSWORD", "value": "must-not-leak-10"}],
        }],
        "volumes": [{"name": "etc", "hostPath": {"path": "/etc", "type": "Directory"}},
                    {"name": "logs", "hostPath": {"path": "/var/log"}},
                    {"name": "unmounted", "hostPath": {"path": "/var/run/docker.sock"}},
                    {"name": "tmp", "emptyDir": {}},
                    {"name": "cfg", "configMap": {"name": "app-config"}}],
    }, owners=[{"kind": "ReplicaSet", "name": "debug-7d9f", "uid": "u"}, {"kind": "Other", "name": "x"}]),
    pod("kube-system", "coredns-1", {
        "serviceAccountName": "coredns", "nodeName": "node-1",
        "containers": [{"name": "coredns", "image": "rancher/mirrored-coredns-coredns:1.12.0",
                        "securityContext": {"capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
                                            "readOnlyRootFilesystem": True, "allowPrivilegeEscalation": False}}],
    }, owners=[]),
]
PODS_PAGE2 = [
    pod("  spaced ns　 ", "ctl\u0000name\nwith\r\x7fcontrols\x85end " + LONG, {
        "nodeName": "node-2\t",
        "containers": [{"name": CYR, "image": "app:latest", "env": [{"name": "TOKEN", "value": "x"}]}],
    }, phase="Pending"),
    pod("apps", "web", {
        "automountServiceAccountToken": True,
        "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}, "runAsNonRoot": "yes"},
        "containers": [{"name": "web", "image": "web:1", "securityContext": {"runAsUser": "1000"}}],
    }, owners=[{"kind": "StatefulSet", "name": "web"}]),
    pod("apps", "bare", {}),
]

NODES = [
    {"metadata": {"name": "node-1", "labels": {"node-role.kubernetes.io/master": "true",
                                               "node-role.kubernetes.io/control-plane": "true",
                                               "kubernetes.io/hostname": "node-1"}},
     "status": {"nodeInfo": {"kubeletVersion": "v1.36.6+k3s1", "osImage": "Ubuntu 26.04 LTS",
                             "kernelVersion": "6.17.0-5-generic", "containerRuntimeVersion": "containerd://2.1.4",
                             "machineID": "must-not-leak-machine"},
                "addresses": [{"type": "InternalIP", "address": "192.0.2.11"}]}},
    {"metadata": {"name": "node-2"}, "status": {}},
]
NAMESPACES = [
    {"metadata": {"name": "default", "uid": "11111111-1111-4111-8111-111111111111"}},
    {"metadata": {"name": "kube-system", "uid": "22222222-2222-4222-8222-222222222222"}},
    {"metadata": {"name": "apps", "labels": {
        "pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/warn": "baseline",
        "pod-security.kubernetes.io/audit": "privileged\nx", "pod-security.kubernetes.io/enforce-version": "latest",
        "team": "secret-team-name"}}},
]
NETPOLS = [{"metadata": {"namespace": "apps", "name": "default-deny"}, "spec": {"podSelector": {}}}]
CRBS = [
    {"metadata": {"name": "ci-deployer-admin"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io",
                                                             "kind": "ClusterRole", "name": "cluster-admin"},
     "subjects": [{"kind": "ServiceAccount", "name": "ci-deployer", "namespace": "default"},
                  {"kind": "Group", "name": "system:masters"}]},
    {"metadata": {"name": "anon-view"}, "roleRef": {"kind": "ClusterRole", "name": "view"},
     "subjects": [{"kind": "User", "name": "system:anonymous"}]},
    {"metadata": {"name": "no-subjects"}, "roleRef": {"kind": "ClusterRole", "name": "edit"}, "subjects": None},
]
ROLES = [
    {"metadata": {"name": "cluster-admin"}, "rules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": ["*"]},
                                                      {"verbs": ["*"], "nonResourceURLs": ["*"]}]},
    {"metadata": {"name": "wild"}, "rules": [{"verbs": ["*"], "resources": ["*"], "apiGroups": [""]}]},
    {"metadata": {"name": "empty"}},
]
SAS = [
    {"metadata": {"namespace": "default", "name": "default"}},
    {"metadata": {"namespace": "default", "name": "ci-deployer"}, "automountServiceAccountToken": False,
     "secrets": [{"name": "must-not-leak-sa-secret"}]},
    {"metadata": {"namespace": "apps", "name": "web"}, "automountServiceAccountToken": True},
]

# маршруты: только namespace, name и имена хостов; пути, сервисы, аннотации и секреты TLS не попадают
INGRESSES = [
    {"metadata": {"namespace": "shop-prod", "name": "web", "annotations": {"note": "must-not-leak-ingress"}},
     "spec": {"ingressClassName": "traefik",
              "rules": [{"host": "Shop.Example.Invalid", "http": {"paths": [{"path": "/must-not-leak-path"}]}},
                        {"host": "shop.example.invalid"}, {"http": {}}, {"host": None}],
              "tls": [{"hosts": ["shop.example.invalid", "www.shop.example.invalid"],
                       "secretName": "must-not-leak-tls"}, {"secretName": "x"}]}},
    {"metadata": {"namespace": "apps", "name": "no-host"}, "spec": {"defaultBackend": {"service": {"name": "s"}}}},
]
HTTP_ROUTES_PAGE1 = [
    {"metadata": {"namespace": "shop-prod", "name": "admin"},
     "spec": {"parentRefs": [{"name": "eg", "namespace": "envoy-gateway-system"}],
              "hostnames": ["admin.shop.example.invalid", "link.shop.example.invalid"],
              "rules": [{"backendRefs": [{"name": "must-not-leak-backend", "port": 80}]}]}},
]
HTTP_ROUTES_PAGE2 = [
    {"metadata": {"namespace": "shop-rehearsal", "name": "partners"},
     "spec": {"hostnames": ["partners.sp-rehearsal.test", "*.wild.example.invalid", "  ctl\u0007name\n",
                            "partners.sp-rehearsal.test", "", LONG]}},
    {"metadata": {"namespace": "apps", "name": "any-host"}, "spec": {}},
]


def page(items, cont=""):
    return {"kind": "List", "apiVersion": "v1", "metadata": {"resourceVersion": "1", **({"continue": cont} if cont else {})},
            "items": items}


FIXTURE = {
    "comment": "Shared by collector/cluster_test.go, scanner/tests/test_k8s.py and backend/tests: raw "
               "Kubernetes API answers and the snapshot the scanner makes of them. The cluster helper must "
               "produce the same snapshot. Regenerate the expected part with the scanner, never by hand.",
    "version": {"major": "1", "minor": "36", "gitVersion": "v1.36.6+k3s1", "gitCommit": "abc",
                "platform": "linux/amd64", "goVersion": "go1.25"},
    "forbidden": ["role_bindings"],
    "pages": {
        "nodes": [page(NODES)],
        "namespaces": [page(NAMESPACES)],
        "pods": [page(PODS_PAGE1, "p1"), page(PODS_PAGE2)],
        "network_policies": [page(NETPOLS)],
        "cluster_role_bindings": [page(CRBS)],
        "role_bindings": [],
        "cluster_roles": [page(ROLES[:2], "p1"), page(ROLES[2:])],
        "service_accounts": [page(SAS)],
        "ingresses": [page(INGRESSES)],
        "http_routes": [page(HTTP_ROUTES_PAGE1, "p1"), page(HTTP_ROUTES_PAGE2)],
    },
}


def handler(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/version":
        return httpx.Response(200, json=FIXTURE["version"])
    kind = next(k for k, p in k8s.LISTS.items() if p == req.url.path)
    if kind in FIXTURE["forbidden"]:
        return httpx.Response(403, json={"kind": "Status", "code": 403})
    cont = req.url.params.get("continue") or ""
    idx = int(cont[1:]) if cont else 0
    return httpx.Response(200, json=FIXTURE["pages"][kind][idx])


async def main():
    real = httpx.AsyncClient
    k8s.httpx.AsyncClient = lambda **kw: real(transport=httpx.MockTransport(handler), **kw)

    async def noop(*_):
        return None

    spec = {"id": 1, "kind": "k8s", "targets": {"ips": ["192.0.2.20"]}, "asset": {"host": "192.0.2.20", "port": 6443},
            "k8s": {"token": "synthetic", "ca_pem": ""}}
    out = await k8s.run(spec, Guard(["192.0.2.20"]), noop)
    doc = json.loads(gzip.decompress(out["k8s_gz"]))
    assert "must-not-leak" not in json.dumps(doc), "leak"
    FIXTURE["expected"] = doc
    text = json.dumps(FIXTURE, indent=1, ensure_ascii=True) + "\n"
    for rel in ("collector/testdata/k8s-parity.json", "scanner/tests/k8s_parity.json", "backend/tests/k8s_parity.json"):
        p = WT / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        print(rel, len(text))


asyncio.run(main())
