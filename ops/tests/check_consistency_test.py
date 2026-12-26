#!/usr/bin/env python3
"""ops/check-consistency.py: the same base image is pinned with one digest everywhere, one digest carries one
tag, and every FROM of a Dockerfile is pinned (directly, through an ARG, or from its own stage).

    python3 ops/tests/check_consistency_test.py
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("check_consistency", ROOT / "ops/check-consistency.py")
cc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cc)

A = "a" * 64
B = "b" * 64
PG = f"postgres:19.0-alpine3.25@sha256:{A}"
PY = f"python:3.15.3-slim-trixie@sha256:{B}"


def problems(files: dict[str, str]) -> list[str]:
    return cc.base_image_problems(files)[0]


def expect(files: dict[str, str], *needles: str) -> None:
    got = problems(files)
    for needle in needles:
        assert any(needle in p for p in got), f"no problem with {needle!r} in {got}"


def main() -> int:
    good = {
        "deploy/postgres/Dockerfile": f"FROM {PG} AS db\nRUN true\nFROM db AS sbom\nFROM db\n",
        "backend/Dockerfile": f"ARG PY_BASE={PY}\nFROM ${{PY_BASE}} AS tools\nFROM ${{PY_BASE}} AS base\nFROM base AS runtime\n",
        "scanner/Dockerfile": f"ARG PY_BASE={PY}\nFROM $PY_BASE AS base\n",
        ".github/workflows/ci.yml": f"    services:\n      postgres:\n        image: {PG}\n",
        # an example image in the guide text is not a pin
        "README.md": "image: registry.example.invalid/lib/nginx:1.31.9@sha256:" + "c" * 64 + "\n",
    }
    assert problems(good) == [], problems(good)
    assert cc.base_image_problems(good)[1] == 2

    # the digest was updated in the database image and forgotten in CI
    drift = dict(good)
    drift[".github/workflows/ci.yml"] = f"image: postgres:19.0-alpine3.25@sha256:{'d' * 64}\n"
    expect(drift, "postgres:19.0-alpine3.25: разные дайджесты", ".github/workflows/ci.yml", "deploy/postgres/Dockerfile")

    # the tag was raised in one Dockerfile without a new digest
    retag = dict(good)
    retag["scanner/Dockerfile"] = f"ARG PY_BASE=python:3.15.4-slim-trixie@sha256:{B}\nFROM ${{PY_BASE}} AS base\n"
    expect(retag, f"sha256:{B[:12]} под разными тегами")

    # FROM by a floating tag, and through an ARG without a digest
    floating = dict(good)
    floating["frontend/Dockerfile"] = "FROM node:26-alpine AS build\nFROM nginx:1.31.11@sha256:" + A + "\n"
    floating["collector/Dockerfile"] = "ARG GO_IMAGE=golang:1.27.5-alpine3.25\nFROM ${GO_IMAGE}\n"
    expect(floating, "frontend/Dockerfile: FROM node:26-alpine без дайджеста", "collector/Dockerfile: FROM ${GO_IMAGE} без дайджеста",
           f"sha256:{A[:12]} под разными тегами")

    # a stage name is not mistaken for an image, an image named like a later stage still needs a digest
    stage = {"x/Dockerfile": "FROM db AS late\nFROM " + PG + " AS db\n"}
    expect(stage, "x/Dockerfile: FROM db без дайджеста")

    # compose.yml: every service read-only, without capabilities, with no-new-privileges; long-running ones
    # with a healthcheck and memory and process limits
    compose = (ROOT / "compose.yml").read_text("utf-8")
    assert cc.compose_problems(compose) == [], cc.compose_problems(compose)
    services = cc.compose_services(compose)
    assert {"db-init", "db", "backend", "frontend", "scanner", "feeds", "matcher", "notifier"} <= set(services), services
    # the database with a writable root, as before
    writable = compose.replace("    read_only: true\n    tmpfs:\n      - /var/run/postgresql", "    tmpfs:\n      - /var/run/postgresql", 1)
    assert writable != compose
    assert cc.compose_problems(writable) == ["compose.yml: у службы db нет read_only: true"], cc.compose_problems(writable)
    # a commented-out line does not count
    commented = compose.replace("    read_only: true\n    tmpfs:\n      - /var/run/postgresql", "    # read_only: true\n    tmpfs:\n      - /var/run/postgresql", 1)
    assert cc.compose_problems(commented) == ["compose.yml: у службы db нет read_only: true"], cc.compose_problems(commented)
    new = compose.replace("\nnetworks:\n", "\n  extra:\n    image: example\n    restart: unless-stopped\n    privileged: true\n\nnetworks:\n", 1)
    got = cc.compose_problems(new)
    assert any("службы extra нет read_only: true, cap_drop: [ALL], no-new-privileges, healthcheck, mem_limit, pids_limit" in p
               for p in got), got
    assert any("служба extra добавляет права" in p for p in got), got
    # a one-shot service needs no healthcheck or limits
    oneshot = compose.replace("\nnetworks:\n", "\n  once:\n    image: example\n    restart: \"no\"\n    read_only: true\n"
                              "    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n\nnetworks:\n", 1)
    assert cc.compose_problems(oneshot) == [], cc.compose_problems(oneshot)

    # the real tree passes, and its files are the ones searched
    files = [p.relative_to(ROOT).as_posix() for p in cc.image_files()]
    for rel in ("backend/Dockerfile", "deploy/postgres/Dockerfile", ".github/workflows/ci.yml", "README.md"):
        assert rel in files, f"{rel} is not searched: {files}"
    assert not any("node_modules" in f or "/tests/" in f for f in files), files
    assert cc.check_base_images() == 0
    print(f"check-consistency: ok (base images in {len(files)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
