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
    return (check_guides() | check_trivy() | check_templates() | check_signing_keys() | check_k8s_parity()
            | check_base_images() | check_compose())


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
    # .env.example несет ключ выпуска: им панель проверяет сборки kaskan-collector-dist из GitHub-релиза
    m = re.search(r"^KASKAN_COLLECTOR_PUBKEY=(\S*)$", read(".env.example"), re.M)
    if not m or m.group(1) not in backend:
        print(f".env.example: KASKAN_COLLECTOR_PUBKEY={m.group(1) if m else '?'} не из signing-keys.txt", file=sys.stderr)
        return 1
    print(f"ok: ключи подписи агента и установщика совпадают ({len(backend)}), ключ выпуска в .env.example")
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


# Где закрепляют базовые и вспомогательные образы: Dockerfile, compose, CI и команды из README.
IMAGE_GLOBS = ("**/Dockerfile", "compose*.yml", ".github/workflows/*.yml", "ops/*.sh", "README*.md")
IMAGE_SKIP = ("node_modules", "tests", "testdata")
# имя[:тег]@sha256:дайджест; имя - как в docker: реестр/путь, строчные буквы
PINNED = re.compile(r"(?<![\w./:@-])([a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*(?::[A-Za-z0-9._-]{1,128})?)"
                    r"@sha256:([0-9a-f]{64})\b")
FROM_LINE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I | re.M)
ARG_LINE = re.compile(r"^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", re.M)


def image_files(root: Path = ROOT) -> list[Path]:
    seen: dict[Path, None] = {}
    for pattern in IMAGE_GLOBS:
        for p in sorted(root.glob(pattern)):
            if p.is_file() and not any(part in IMAGE_SKIP for part in p.relative_to(root).parts):
                seen[p] = None
    return list(seen)


def base_image_problems(files: dict[str, str]) -> tuple[list[str], int]:
    """Один и тот же образ (имя:тег) везде с одним дайджестом, один дайджест - под одним тегом, каждый
    FROM в Dockerfile - по дайджесту (прямо, через ARG со значением по дайджесту или от своей стадии).
    Дайджест, обновленный в одном Dockerfile и забытый в другом, иначе молча собирает разные базы, а
    тег, поднятый без нового дайджеста, подписывает старую сборку новой версией."""
    by_ref: dict[str, dict[str, set[str]]] = {}
    by_digest: dict[str, dict[str, set[str]]] = {}
    for rel, text in files.items():
        for m in PINNED.finditer(text):
            ref, digest = m.group(1), m.group(2)
            if "example" in ref:  # образы-примеры в справке (registry.example.invalid/...)
                continue
            by_ref.setdefault(ref, {}).setdefault(digest, set()).add(rel)
            by_digest.setdefault(digest, {}).setdefault(ref, set()).add(rel)
    problems = []
    for ref, digests in sorted(by_ref.items()):
        if len(digests) > 1:
            where = "; ".join(f"{d[:12]} в {', '.join(sorted(r))}" for d, r in sorted(digests.items()))
            problems.append(f"{ref}: разные дайджесты ({where})")
    for digest, refs in sorted(by_digest.items()):
        if len(refs) > 1:
            where = "; ".join(f"{ref} в {', '.join(sorted(r))}" for ref, r in sorted(refs.items()))
            problems.append(f"sha256:{digest[:12]} под разными тегами ({where})")
    for rel, text in files.items():
        if not rel.endswith("Dockerfile"):
            continue
        args = dict(ARG_LINE.findall(text))
        stages: set[str] = set()
        for m in FROM_LINE.finditer(text):
            src, alias = m.group(1), m.group(2)
            arg = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", src)
            value = args.get(arg.group(1), "") if arg else src
            if src.lower() not in stages and not PINNED.fullmatch(value):
                problems.append(f"{rel}: FROM {src} без дайджеста")
            if alias:
                stages.add(alias.lower())
    return problems, len(by_ref)


def check_base_images() -> int:
    files = {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in image_files()}
    problems, count = base_image_problems(files)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        print("образы закреплены по-разному: обновляйте дайджест во всех местах сразу", file=sys.stderr)
        return 1
    print(f"ok: {count} образов закреплены по дайджесту одинаково во всех местах")
    return 0


def compose_services(text: str) -> dict[str, str]:
    """Блоки служб compose-файла (ключи с отступом в два пробела под services:) без комментариев."""
    body = re.search(r"^services:\n(.*?)(?=^\S|\Z)", text, re.M | re.S)
    out: dict[str, str] = {}
    name = ""
    for line in (body.group(1) if body else "").splitlines():
        if m := re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", line):
            name = m.group(1)
            out[name] = ""
        elif name and not line.lstrip().startswith("#"):
            out[name] += line + "\n"
    return out


def compose_problems(text: str) -> list[str]:
    """У каждой службы compose.yml корень только на чтение, все capabilities сброшены и no-new-privileges;
    у постоянных (не разовых) служб еще проверка живости и пределы памяти и процессов. Новая служба без
    этих строк иначе запустилась бы с правами по умолчанию, и заметили бы это только по ревью."""
    problems = []
    services = compose_services(text)
    if not services:
        return ["compose.yml: нет служб"]
    for name, block in services.items():
        need = {
            "read_only: true": r"^\s+read_only: true\s*$",
            "cap_drop: [ALL]": r"^\s+cap_drop:\s*\n\s+- ALL\s*$",
            "no-new-privileges": r"^\s+- no-new-privileges:true\s*$",
        }
        if not re.search(r'^\s+restart: "no"\s*$', block, re.M):
            need |= {"healthcheck": r"^\s+healthcheck:", "mem_limit": r"^\s+mem_limit:", "pids_limit": r"^\s+pids_limit:"}
        missing = [k for k, rx in need.items() if not re.search(rx, block, re.M)]
        if missing:
            problems.append(f"compose.yml: у службы {name} нет {', '.join(missing)}")
        if re.search(r"^\s+(privileged: true|cap_add:)", block, re.M) and name != "db-init":
            problems.append(f"compose.yml: служба {name} добавляет права (privileged или cap_add)")
    return problems


def check_compose() -> int:
    problems = compose_problems(read("compose.yml"))
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    print(f"ok: службы compose.yml без лишних прав ({len(compose_services(read('compose.yml')))})")
    return 0


def check_templates() -> int:
    """Шаблоны Nuclei закреплены дважды: в образе сканера (scanner/Dockerfile) и в источнике feeds, который
    кладет их в общий том (TEMPLATES_PINNED). Версия и SHA-256 архива должны совпадать."""
    docker = read("scanner/Dockerfile")
    image = tuple((m.group(1) if (m := re.search(rf"^ARG {name}=(\S+)", docker, re.M)) else "")
                  for name in ("TEMPLATES_VERSION", "TEMPLATES_SHA256"))
    m = re.search(r'^TEMPLATES_PINNED = \("([^"]+)", "([0-9a-f]{64})"\)', read("backend/app/feeds/sources.py"), re.M)
    feeds = m.groups() if m else ("", "")
    if not all(image) or image != feeds:
        print(f"шаблоны Nuclei: scanner/Dockerfile {image}, backend/app/feeds/sources.py {feeds}", file=sys.stderr)
        return 1
    print(f"ok: шаблоны Nuclei {image[0]} одинаково закреплены в образе сканера и в feeds")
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
