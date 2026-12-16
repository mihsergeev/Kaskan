#!/usr/bin/env python3
"""ops/release-ci.py: the list of required CI jobs and steps matches ci.yml, and verify() lets a release
through only with a fresh, complete and successful main CI of the same commit.

    python3 ops/tests/release_ci_test.py
"""

from __future__ import annotations

import importlib.util
import re
import sys
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
spec = importlib.util.spec_from_file_location("release_ci", ROOT / "ops/release-ci.py")
rc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rc)

REPO = "example/kaskan"
SHA = "a" * 40
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)


def ci_jobs() -> dict[str, set[str]]:
    """Jobs of ci.yml and the names of their named steps (two-space job keys under jobs:, "- name:" steps)."""
    text = (ROOT / ".github/workflows/ci.yml").read_text("utf-8")
    body = text[text.index("\njobs:\n"):]
    jobs: dict[str, set[str]] = {}
    current = None
    for line in body.splitlines():
        if m := re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line):
            current = jobs.setdefault(m.group(1), set())
        elif current is not None and (m := re.fullmatch(r"      - name: (.+?)\s*", line)):
            current.add(m.group(1).strip("'\""))
    return jobs


class FakeAPI:
    def __init__(self, run: dict, jobs: list[dict]):
        self.run, self.jobs = run, jobs

    def get(self, path, **params):
        root = f"repos/{REPO}/actions"
        if path == root + "/workflows/ci.yml":
            return {"id": 7, "path": rc.WORKFLOW, "state": "active"}
        if path == root + f"/runs/{self.run['id']}":
            return self.run
        raise AssertionError(path)

    def pages(self, path, key, **params):
        root = f"repos/{REPO}/actions"
        if path == root + "/workflows/ci.yml/runs":
            assert params == {"branch": "main", "event": "push", "head_sha": SHA}, params
            return [self.run]
        if path == root + f"/runs/{self.run['id']}/jobs":
            return self.jobs
        raise AssertionError(path)


def good() -> tuple[dict, list[dict]]:
    repo = {"full_name": REPO}
    run = {"id": 100, "run_attempt": 1, "head_sha": SHA, "workflow_id": 7, "path": rc.WORKFLOW, "event": "push",
           "head_branch": "main", "status": "completed", "conclusion": "success", "repository": repo,
           "head_repository": repo}
    done = (NOW - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    jobs = [{"id": 1000 + i, "run_id": 100, "run_attempt": 1, "head_sha": SHA, "name": name, "status": "completed",
             "conclusion": "success", "completed_at": done,
             "steps": [{"name": s, "status": "completed", "conclusion": "success"} for s in sorted(steps)]}
            for i, (name, steps) in enumerate(sorted(rc.REQUIRED.items()))]
    return run, jobs


def rejected(run, jobs, needle: str) -> None:
    try:
        rc.verify(FakeAPI(run, jobs), REPO, SHA, now=NOW)
    except rc.Rejected as exc:
        assert needle in str(exc), (needle, str(exc))
    else:
        raise AssertionError(f"release not blocked: {needle}")


def main() -> int:
    jobs = ci_jobs()
    assert jobs == {k: set(v) for k, v in rc.REQUIRED.items()}, (
        f"ops/release-ci.py REQUIRED differs from ci.yml:\n ci.yml: {jobs}\n REQUIRED: {rc.REQUIRED}")

    run, ok_jobs = good()
    receipt = rc.verify(FakeAPI(run, ok_jobs), REPO, SHA, now=NOW)
    assert receipt["run_id"] == 100 and receipt["jobs"] == len(rc.REQUIRED), receipt

    bad = dict(run, conclusion="failure")
    rejected(bad, ok_jobs, "has not succeeded")
    rejected(dict(run, head_branch="feature"), ok_jobs, "another commit")
    rejected(run, ok_jobs[1:], "Missing or unregistered")
    extra = deepcopy(ok_jobs) + [dict(deepcopy(ok_jobs[0]), id=9999, name="unknown")]
    rejected(run, extra, "Missing or unregistered")
    old = deepcopy(ok_jobs)
    old[0]["completed_at"] = (NOW - timedelta(hours=30)).isoformat()
    rejected(run, old, "older than 24 hours")
    step = deepcopy(ok_jobs)
    step[0]["steps"][0]["conclusion"] = "skipped"
    rejected(run, step, "Required CI step did not pass")
    failed = deepcopy(ok_jobs)
    failed[0]["conclusion"] = "failure"
    rejected(run, failed, "CI job is not successful")
    # rerun of a failed job: the newer attempt counts, an older success never hides a newer failure
    rerun = dict(run, run_attempt=2)
    first = deepcopy(ok_jobs)
    first[0]["conclusion"] = "failure"
    second = dict(deepcopy(ok_jobs[0]), id=5000, run_attempt=2)
    assert rc.verify(FakeAPI(rerun, first + [second]), REPO, SHA, now=NOW)["attempt"] == 2
    newer_failure = dict(deepcopy(ok_jobs[0]), id=5001, run_attempt=2, conclusion="failure")
    rejected(rerun, deepcopy(ok_jobs) + [newer_failure], "CI job is not successful")
    try:
        rc.verify(FakeAPI(run, ok_jobs), REPO, "abc", now=NOW)
    except rc.Rejected:
        pass
    else:
        raise AssertionError("a short SHA was accepted")
    print(f"release-ci: ok ({len(rc.REQUIRED)} jobs match ci.yml)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
