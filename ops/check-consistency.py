#!/usr/bin/env python3
"""Версия панели живет в нескольких местах. Расхождение замечают только в работе:
не тот тег образа или не та версия в шапке. Проверяем, что все совпадают."""

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    versions = {
        "backend/pyproject.toml": tomllib.loads(read("backend/pyproject.toml"))["project"]["version"],
        "scanner/pyproject.toml": tomllib.loads(read("scanner/pyproject.toml"))["project"]["version"],
        "backend/app/config.py": re.search(r'^VERSION = "([^"]+)"', read("backend/app/config.py"), re.M).group(1),
        "frontend/package.json": json.loads(read("frontend/package.json"))["version"],
        ".env.example": re.search(r"^KASKAN_VERSION=(\S+)", read(".env.example"), re.M).group(1),
        # первый выпуск под "## [Unreleased]" (ops/release.py переносит туда заметки), с пред-выпуском: 1.1.0-rc1
        "CHANGELOG.md": re.search(r"^## \[(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\] - \d{4}-\d{2}-\d{2}$",
                                  read("CHANGELOG.md"), re.M).group(1),
    }
    first = re.search(r"^## .*$", read("CHANGELOG.md"), re.M)
    if not first or first.group(0) != "## [Unreleased]":
        print("CHANGELOG.md: первый раздел должен быть ## [Unreleased] (ops/release.py)", file=sys.stderr)
        return 1
    lock = json.loads(read("frontend/package-lock.json"))
    versions["frontend/package-lock.json"] = lock["version"]
    distinct = set(versions.values())
    for name, value in versions.items():
        print(f"{value:>10}  {name}")
    if len(distinct) != 1:
        print("версии расходятся", file=sys.stderr)
        return 1
    print(f"ok: {distinct.pop()}")
    return check_guides() | check_trivy() | check_signing_keys() | check_k8s_parity()


def check_signing_keys() -> int:
    """Ключи подписи сборок: установщик из релиза берет их из backend/app/collector, агент
    вшивает их из collector/ (go:embed, каталог модуля Go). Наборы должны совпадать."""
    def keys(rel: str) -> list[str]:
        return sorted(line.split("#", 1)[0].strip() for line in read(rel).splitlines()
                      if line.split("#", 1)[0].strip())

    backend, agent = keys("backend/app/collector/signing-keys.txt"), keys("collector/signing-keys.txt")
    if not backend or backend != agent:
        print("collector/signing-keys.txt и backend/app/collector/signing-keys.txt расходятся", file=sys.stderr)
        return 1
    print(f"ok: ключи подписи агента и установщика совпадают ({len(backend)})")
    return 0


K8S_PARITY = ("collector/testdata/k8s-parity.json", "scanner/tests/k8s_parity.json", "backend/tests/k8s_parity.json")


def check_k8s_parity() -> int:
    """Снимок кластера от сканера и от помощника в кластере проверяется одним набором данных.
    У каждого контекста сборки своя копия (ops/gen-k8s-parity.py), копии должны совпадать."""
    if len({read(rel) for rel in K8S_PARITY}) != 1:
        print("копии k8s-parity.json расходятся: python3 ops/gen-k8s-parity.py", file=sys.stderr)
        return 1
    print(f"ok: k8s-parity.json одинаков в {len(K8S_PARITY)} местах")
    return 0


TRIVY_FILES = ("backend/Dockerfile", "frontend/Dockerfile", "scanner/Dockerfile", "deploy/postgres/Dockerfile")


def check_trivy() -> int:
    """Trivy закреплен по версии и SHA-256 в каждом Dockerfile, где строится SBOM образа
    (самопроверка панели). Версию и суммы меняют везде сразу: расхождение - ошибка."""
    pins = {}
    for rel in TRIVY_FILES:
        text = read(rel)
        pins[rel] = tuple(
            (m.group(1) if (m := re.search(rf"^ARG {name}=(\S+)", text, re.M)) else "")
            for name in ("TRIVY_VERSION", "TRIVY_SHA256_AMD64", "TRIVY_SHA256_ARM64"))
    if len(set(pins.values())) != 1 or not all(all(p) for p in pins.values()):
        for rel, p in pins.items():
            print(f"{rel}: {p}", file=sys.stderr)
        print("Trivy закреплен по-разному в Dockerfile", file=sys.stderr)
        return 1
    print(f"ok: Trivy {next(iter(pins.values()))[0]} одинаково закреплен в {len(TRIVY_FILES)} Dockerfile")
    return 0


def check_guides() -> int:
    """Справка встроена в панель (frontend/src/help, контекст сборки образа - только
    frontend/) и лежит копией в docs/ для GitHub. Копии должны совпадать байт в байт."""
    failed = 0
    for lang in ("ru", "en"):
        app, docs = f"frontend/src/help/guide.{lang}.md", f"docs/guide.{lang}.md"
        if read(app) != read(docs):
            print(f"{docs} отличается от {app}: cp {app} {docs}", file=sys.stderr)
            failed = 1
    if not failed:
        print("ok: docs/guide.*.md совпадают со справкой в панели")
    return failed


if __name__ == "__main__":
    sys.exit(main())
