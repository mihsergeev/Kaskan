#!/usr/bin/env python3
"""Make a Kaskan release locally: the version in every place, the CHANGELOG section, a commit and a tag.

Nothing is pushed. Run it from a clean main:

  python3 ops/release.py 1.0.1                  # "Release 1.0.1" commit and annotated tag v1.0.1
  python3 ops/release.py 1.1.0 --date 2026-12-20
  python3 ops/release.py 1.0.1 --no-commit      # change the files only, commit by hand
  python3 ops/release.py --self-test            # check this script in a throwaway repository

The version lives in several files that must agree (ops/check-consistency.py checks them in CI):
backend/app/config.py, backend/pyproject.toml, scanner/pyproject.toml, frontend/package.json,
frontend/package-lock.json, .env.example and the top section of CHANGELOG.md. The script moves
everything under "## [Unreleased]" into "## [X.Y.Z] - DATE" and leaves an empty "## [Unreleased]"
above it. The collector (kaskan-agent) has no version of its own: its builds are made with the panel
version (-X main.version=...) and fixes between releases ship as rebuilds of the same version.

A release is X.Y.Z, or a pre-release X.Y.Z-alphaN / -betaN / -rcN (a dot before N is allowed). The new
version must be newer than the current one by the agent's rules (collector/release.go, versionLess).

After the script, in this order: push main (git push origin main), wait until CI on main is green for
this commit, then push the tag (git push origin vX.Y.Z). The tag starts .github/workflows/release.yml,
which checks the CI result of the tagged commit, then builds, scans and publishes the images.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASE_RE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.?[1-9][0-9]*)?")
UNRELEASED = "## [Unreleased]"
FILES = ("backend/app/config.py", "backend/pyproject.toml", "scanner/pyproject.toml", "frontend/package.json",
         "frontend/package-lock.json", ".env.example", "CHANGELOG.md")


class ReleaseError(RuntimeError):
    pass


# ---------------------------------------------------------------- versions

def _cmp_fields(a: str, b: str) -> int:
    x, y = re.split(r"[^0-9]+", a), re.split(r"[^0-9]+", b)
    for i in range(max(len(x), len(y))):
        p = int(x[i]) if i < len(x) and x[i] else 0
        q = int(y[i]) if i < len(y) and y[i] else 0
        if p != q:
            return -1 if p < q else 1
    return 0


def _split(v: str) -> tuple[str, str]:
    m = re.search(r"-[A-Za-z]", v)
    return (v[:m.start()], v[m.start() + 1:].lower()) if m else (v, "")


def version_less(a: str, b: str) -> bool:
    """a is older than b, as versionLess of the agent and version_less in backend/app/collector/dist.py."""
    ca, pa = _split(a.removeprefix("v"))
    cb, pb = _split(b.removeprefix("v"))
    if c := _cmp_fields(ca, cb):
        return c < 0
    if not pa or not pb:
        return bool(pa) and not pb
    la, lb = re.match(r"[a-z]*", pa).group(), re.match(r"[a-z]*", pb).group()
    return la < lb if la != lb else _cmp_fields(pa, pb) < 0


# ---------------------------------------------------------------- files

def _sub_once(text: str, pattern: str, repl: str, what: str) -> str:
    new, n = re.subn(pattern, repl, text, count=1, flags=re.M)
    if n != 1:
        raise ReleaseError(f"{what}: the version line was not found")
    return new


def current_version(root: Path) -> str:
    m = re.search(r'^VERSION = "([^"]+)"$', (root / "backend/app/config.py").read_text("utf-8"), re.M)
    if not m:
        raise ReleaseError("backend/app/config.py: no VERSION line")
    return m.group(1)


def bump_files(root: Path, old: str, new: str) -> dict[str, str]:
    """New text of every version file except CHANGELOG.md; each result is parsed back and checked."""
    out: dict[str, str] = {}
    q = re.escape(old)

    def read(rel: str) -> str:
        return (root / rel).read_text("utf-8")

    out["backend/app/config.py"] = _sub_once(read("backend/app/config.py"), rf'^VERSION = "{q}"$',
                                             f'VERSION = "{new}"', "backend/app/config.py")
    for rel in ("backend/pyproject.toml", "scanner/pyproject.toml"):
        text = _sub_once(read(rel), rf'^version = "{q}"$', f'version = "{new}"', rel)
        if tomllib.loads(text)["project"]["version"] != new:
            raise ReleaseError(f"{rel}: [project] version did not change")
        out[rel] = text
    text = _sub_once(read("frontend/package.json"), rf'^  "version": "{q}",$', f'  "version": "{new}",',
                     "frontend/package.json")
    if json.loads(text)["version"] != new:
        raise ReleaseError("frontend/package.json: version did not change")
    out["frontend/package.json"] = text
    # package-lock.json: the top "version" and packages[""].version, nothing else
    lock_old = read("frontend/package-lock.json")
    text = _sub_once(lock_old, rf'^  "version": "{q}",$', f'  "version": "{new}",', "frontend/package-lock.json")
    text = _sub_once(text, rf'(^  "packages": \{{\n    "": \{{\n(?:      (?!"version").*\n)*)      "version": "{q}",$',
                     rf'\g<1>      "version": "{new}",', "frontend/package-lock.json packages[\"\"]")
    want = json.loads(lock_old)
    want["version"] = want["packages"][""]["version"] = new
    if json.loads(text) != want:
        raise ReleaseError("frontend/package-lock.json: more than the version changed")
    out["frontend/package-lock.json"] = text
    out[".env.example"] = _sub_once(read(".env.example"), rf"^KASKAN_VERSION={q}$", f"KASKAN_VERSION={new}",
                                    ".env.example")
    return out


def changelog(text: str, new: str, date: str) -> str:
    """CHANGELOG.md with the Unreleased notes moved into "## [new] - date"."""
    lines = text.split("\n")
    heads = [i for i, line in enumerate(lines) if line.startswith("## ")]
    if not heads or lines[heads[0]].rstrip() != UNRELEASED:
        raise ReleaseError(f"CHANGELOG.md: the first section must be {UNRELEASED}")
    if any(re.match(rf"## \[{re.escape(new)}\]", lines[i]) for i in heads):
        raise ReleaseError(f"CHANGELOG.md: {new} is already there")
    start = heads[0]
    end = heads[1] if len(heads) > 1 else len(lines)
    notes = "\n".join(lines[start + 1:end]).strip("\n")
    if not notes.strip():
        raise ReleaseError(f"CHANGELOG.md: nothing under {UNRELEASED} - describe the release first")
    body = [UNRELEASED, "", f"## [{new}] - {date}", "", notes, ""]
    return "\n".join(lines[:start] + body + lines[end:])


# ---------------------------------------------------------------- git

def git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8")
    if r.returncode:
        raise ReleaseError(f"git {' '.join(args)}: {(r.stderr or r.stdout).strip()[:500]}")
    return r.stdout.strip()


def release(root: Path, new: str, date: str, commit: bool = True, allow_branch: bool = False,
            consistency: bool = True) -> str:
    if not RELEASE_RE.fullmatch(new):
        raise ReleaseError(f"{new!r} is not X.Y.Z or X.Y.Z-rcN (alpha, beta, rc)")
    try:
        dt.date.fromisoformat(date)
    except ValueError:
        raise ReleaseError(f"--date {date!r} is not YYYY-MM-DD") from None
    old = current_version(root)
    if not version_less(old, new):
        raise ReleaseError(f"{new} is not newer than the current {old}")
    if git(root, "status", "--porcelain", "--untracked-files=no"):
        raise ReleaseError("the working tree has uncommitted changes")
    if commit:
        branch = git(root, "rev-parse", "--abbrev-ref", "HEAD")
        if branch != "main" and not allow_branch:
            raise ReleaseError(f"releases are made on main, this is {branch} (--allow-branch to override)")
        if git(root, "tag", "--list", f"v{new}"):
            raise ReleaseError(f"tag v{new} already exists")
    texts = bump_files(root, old, new)
    texts["CHANGELOG.md"] = changelog((root / "CHANGELOG.md").read_text("utf-8"), new, date)
    for rel, text in texts.items():
        with open(root / rel, "w", encoding="utf-8", newline="") as f:
            f.write(text)
    if consistency:
        # its messages are Russian: UTF-8 also on a Windows console code page
        r = subprocess.run([sys.executable, str(root / "ops/check-consistency.py")], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        if r.returncode:
            raise ReleaseError(f"ops/check-consistency.py failed after the change (files are left changed):\n"
                               f"{r.stdout}{r.stderr}")
    if not commit:
        return f"{old} -> {new}: files changed, nothing committed"
    git(root, "add", "--", *FILES)
    git(root, "commit", "-q", "-m", f"Release {new}")
    git(root, "tag", "-a", f"v{new}", "-m", f"Kaskan {new}")
    sha = git(root, "rev-parse", "--short=12", "HEAD")
    return (f"{old} -> {new}: commit {sha} \"Release {new}\", tag v{new}. Nothing is pushed.\n"
            f"Next: git push origin main, wait for green CI on main for this commit, then git push origin v{new}")


# ---------------------------------------------------------------- self-test

def self_test() -> None:
    """Release in a throwaway git repository built from copies of the version files."""
    assert version_less("0.11.0", "1.0.0") and version_less("1.0.0-rc1", "1.0.0")
    assert not version_less("1.0.0", "1.0.0-rc1") and version_less("1.0.0-beta2", "1.0.0-rc.1")
    for bad in ("1.0", "01.0.0", "1.0.0-1", "1.0.0-rc", "1.0.0-dev1", "v1.0.0", "1.0.0+abc"):
        assert not RELEASE_RE.fullmatch(bad), bad
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp)
        for rel in FILES[:-1]:
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, repo / rel)
        old = current_version(repo)
        (repo / "CHANGELOG.md").write_text(f"# Changelog\n\nIntro.\n\n{UNRELEASED}\n\n## [{old}] - 2026-01-01\n\n"
                                           "- Older.\n", "utf-8")
        # an identity for the throwaway commits, whatever the git config of this machine says
        os.environ.update({"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "commit.gpgsign", "false")
        git(repo, "config", "tag.gpgsign", "false")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "base")
        major = int(old.split(".")[0]) + 1
        new = f"{major}.0.0"

        def refused(fn, needle: str) -> None:
            try:
                fn()
            except ReleaseError as exc:
                assert needle in str(exc), exc
            else:
                raise AssertionError(f"not refused: {needle}")

        refused(lambda: release(repo, new, "2026-12-16", consistency=False), "nothing under")
        cl = (repo / "CHANGELOG.md").read_text("utf-8").replace(UNRELEASED, f"{UNRELEASED}\n\n- New thing.")
        (repo / "CHANGELOG.md").write_text(cl, "utf-8")
        refused(lambda: release(repo, new, "2026-12-16", consistency=False), "uncommitted")
        git(repo, "commit", "-qam", "notes")
        refused(lambda: release(repo, old, "2026-12-16", consistency=False), "not newer")
        refused(lambda: release(repo, f"{major}.0", "2026-12-16", consistency=False), "is not X.Y.Z")
        refused(lambda: release(repo, new, "16.12.2026", consistency=False), "YYYY-MM-DD")
        git(repo, "checkout", "-q", "-b", "side")
        refused(lambda: release(repo, new, "2026-12-16", consistency=False), "made on main")
        git(repo, "checkout", "-q", "main")
        print(release(repo, new, "2026-12-16", consistency=False))

        assert current_version(repo) == new
        for rel in ("backend/pyproject.toml", "scanner/pyproject.toml"):
            assert tomllib.loads((repo / rel).read_text("utf-8"))["project"]["version"] == new
        lock = json.loads((repo / "frontend/package-lock.json").read_text("utf-8"))
        assert lock["version"] == lock["packages"][""]["version"] == new
        assert json.loads((repo / "frontend/package.json").read_text("utf-8"))["version"] == new
        assert f"KASKAN_VERSION={new}\n" in (repo / ".env.example").read_text("utf-8")
        cl = (repo / "CHANGELOG.md").read_text("utf-8")
        assert cl.startswith(f"# Changelog\n\nIntro.\n\n{UNRELEASED}\n\n## [{new}] - 2026-12-16\n\n- New thing.\n\n"
                             f"## [{old}] - 2026-01-01\n"), cl
        assert git(repo, "log", "-1", "--format=%s") == f"Release {new}"
        assert set(git(repo, "show", "--name-only", "--format=", "HEAD").splitlines()) == set(FILES)
        assert git(repo, "cat-file", "-t", f"v{new}") == "tag"
        assert git(repo, "rev-parse", f"v{new}^{{commit}}") == git(repo, "rev-parse", "HEAD")
        # the next release needs new notes; the same version is refused
        refused(lambda: release(repo, f"{major}.0.1", "2026-12-17", consistency=False), "nothing under")
        cl = (repo / "CHANGELOG.md").read_text("utf-8").replace(UNRELEASED, f"{UNRELEASED}\n\n- Fix.", 1)
        (repo / "CHANGELOG.md").write_text(cl, "utf-8")
        git(repo, "commit", "-qam", "fix")
        refused(lambda: release(repo, new, "2026-12-17", consistency=False), "not newer")
        print(release(repo, f"{major}.0.1-rc1", "2026-12-17", consistency=False))
        assert "## [Unreleased]\n\n## [" + f"{major}.0.1-rc1] - 2026-12-17\n\n- Fix.\n\n## [{new}]" in \
            (repo / "CHANGELOG.md").read_text("utf-8")
        # the real files of this tree bump cleanly too (written to the throwaway copy only)
        for rel in FILES[:-1]:
            shutil.copyfile(ROOT / rel, repo / rel)
        bump_files(repo, current_version(repo), "999.0.0")
    print("release.py self-test: ok")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("version", nargs="?", help="X.Y.Z or X.Y.Z-rcN")
    ap.add_argument("--date", default=dt.date.today().isoformat(), help="release date, YYYY-MM-DD (default: today)")
    ap.add_argument("--no-commit", action="store_true", help="change the files only")
    ap.add_argument("--allow-branch", action="store_true", help="release from a branch other than main")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.version:
        ap.error("the version is required")
    try:
        print(release(ROOT, args.version, args.date, commit=not args.no_commit, allow_branch=args.allow_branch))
    except ReleaseError as exc:
        print(f"release refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
