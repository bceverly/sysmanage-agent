# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release is gated by the whole CI pipeline, called, not polled.

ROADMAP 28.31: build-and-release.yml used to hold a runner polling for a few
named ci.yml checks on the tag's commit -- a name no job produced failed the
release (2026-12-10, "Backend Tests (Python 3.10)"), and every check it did
not name (bandit, safety, pylint, the other Python legs) could fail without
stopping a release.  Now the release calls ci.yml through workflow_call and
every job but the release's own parallel test workflows needs it.
"""

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
CI_CALL = "./.github/workflows/ci.yml"


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8")) or {}


def _on(workflow):
    # PyYAML reads the bare key ``on`` as the boolean True.
    return workflow.get("on", workflow.get(True)) or {}


def _needs(job):
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def _closure(jobs, job_id):
    seen, todo = set(), list(_needs(jobs[job_id]))
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo.extend(_needs(jobs[name]))
    return seen


def _ci_job_ids(jobs):
    return [jid for jid, job in jobs.items() if job.get("uses") == CI_CALL]


def test_release_calls_ci_and_does_not_poll():
    release = (WORKFLOWS / "build-and-release.yml").read_text(encoding="utf-8")
    assert "wait-on-check-action" not in release, "the release polls for checks again"
    assert len(_ci_job_ids(_load("build-and-release.yml")["jobs"])) == 1


def test_every_release_job_needs_ci():
    jobs = _load("build-and-release.yml")["jobs"]
    (ci_id,) = _ci_job_ids(jobs)
    ungated = sorted(
        jid
        for jid, job in jobs.items()
        if jid != ci_id and _needs(job) and ci_id not in _closure(jobs, jid)
    )
    assert not ungated, f"release jobs that do not wait for CI: {ungated}"
    roots = sorted(
        jid
        for jid, job in jobs.items()
        if jid != ci_id and not _needs(job) and "uses" not in job
    )
    # Only the offline gates that need nothing may start before CI finishes.
    assert roots == ["i18n-gate"], roots
    assert ci_id in _closure(jobs, "release")


def test_ci_runs_on_pull_requests_and_through_the_release_only():
    triggers = _on(_load("ci.yml"))
    assert "pull_request" in triggers
    assert "push" in triggers
    assert "workflow_call" in triggers
    push = triggers.get("push") or {}
    assert not push.get("tags"), "a tag push would run ci.yml a second time"


def test_release_passes_every_secret_ci_declares():
    declared = set((_on(_load("ci.yml"))["workflow_call"] or {}).get("secrets") or {})
    jobs = _load("build-and-release.yml")["jobs"]
    (ci_id,) = _ci_job_ids(jobs)
    passed = set(jobs[ci_id].get("secrets") or {})
    assert declared == passed, (declared, passed)


# 2026-12-16 (Bryan): the release does not run the suites a second time on a
# commit whose push run on main already passed.  ci.yml's reuse job decides;
# every other ci.yml job must be skipped by it, or it runs twice per release.
SKIP = "needs.reuse.outputs.tested != 'true'"


def test_release_asks_ci_to_reuse_the_push_run():
    jobs = _load("build-and-release.yml")["jobs"]
    (ci_id,) = _ci_job_ids(jobs)
    assert (jobs[ci_id].get("with") or {}).get("reuse-push-run") is True
    # The reuse job reads the runs: a called workflow holds only what its
    # caller grants.
    assert (jobs[ci_id].get("permissions") or {}).get("actions") == "read"
    inputs = (_on(_load("ci.yml"))["workflow_call"] or {}).get("inputs") or {}
    assert inputs.get("reuse-push-run", {}).get("default") is False


def test_every_ci_job_is_skipped_when_the_push_run_passed():
    jobs = _load("ci.yml")["jobs"]
    assert "reuse" in jobs
    assert jobs["reuse"].get("if") == "${{ inputs.reuse-push-run }}"
    loose = []
    for jid, job in jobs.items():
        if jid == "reuse":
            continue
        cond = str(job.get("if", ""))
        status = any(f in cond for f in ("always()", "cancelled()", "failure()"))
        if "reuse" in _needs(job):
            # Directly after the reuse job: it must say so in its if.
            if SKIP not in cond:
                loose.append(f"{jid}: needs reuse without skipping on it")
        elif "reuse" not in _closure(jobs, jid):
            loose.append(f"{jid}: does not wait for the reuse job")
        elif status:
            # A status function runs a job whose needs were skipped.
            loose.append(f"{jid}: has {cond!r} but does not need reuse itself")
    assert not loose, loose


def test_reuse_job_trusts_only_a_successful_push_run_on_main():
    run = _load("ci.yml")["jobs"]["reuse"]["steps"][0]["run"]
    assert "event=push&branch=main&head_sha=$SHA" in run
    # Only "success" skips; every other ending runs the pipeline here.
    assert '[ "$conclusion" = success ]' in run
    assert run.count('echo "tested=true"') == 1
