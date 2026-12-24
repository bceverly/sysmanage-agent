# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The macOS package gets three attempts in one run (2026-12-16, Bryan).

The same file in sysmanage and sysmanage-agent.  GitHub's hosted macOS pool
runs short: the job fails at once with "not acquired by Runner of type
hosted", and GitHub reruns a job only after its whole run has finished --
an hour and more behind the BSD legs.  So build-and-release.yml chains the
retries into the run: after each attempt a runner check on Ubuntu lets the
next attempt start only when the last one never got a runner, and the
release takes whichever attempt succeeded.
"""

import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
MACOS_JOB = {"sysmanage": "build-macos-pkg", "sysmanage-agent": "build-macos"}


def _jobs():
    text = (WORKFLOWS / "build-and-release.yml").read_text(encoding="utf-8")
    return yaml.safe_load(text)["jobs"]


def _first():
    jobs = _jobs()
    names = [j for j in MACOS_JOB.values() if j in jobs]
    assert len(names) == 1, f"expected one macOS package job, found {names}"
    return jobs, names[0]


def test_each_attempt_is_the_same_job():
    jobs, first = _first()
    for n in (1, 2):
        retry = jobs[f"{first}-retry{n}"]
        assert retry["name"] == f"{jobs[first]['name']} (attempt {n + 1})"
        for key in ("runs-on", "timeout-minutes", "env", "steps"):
            assert retry.get(key) == jobs[first].get(key), f"{first}-retry{n} {key}"


def test_an_attempt_runs_only_after_its_check_says_no_runner():
    jobs, first = _first()
    before = first
    for n in (1, 2):
        check, retry = jobs[f"{first}-runner-check-{n}"], jobs[f"{first}-retry{n}"]
        assert check["needs"] == [before]
        assert f"needs.{before}.result == 'failure'" in check["if"]
        assert check["permissions"] == {"actions": "read"}
        assert check["env"]["ATTEMPT_JOB"] == jobs[before]["name"]
        assert check["steps"] == jobs[f"{first}-runner-check-1"]["steps"]
        assert retry["needs"] == [f"{first}-runner-check-{n}"]
        assert f"needs.{first}-runner-check-{n}.outputs.retry == 'true'" in retry["if"]
        before = f"{first}-retry{n}"
    # The first run step (Harden-Runner, a uses: step, comes before it).
    run = next(s["run"] for s in jobs[f"{first}-runner-check-1"]["steps"] if "run" in s)
    # A job that ran is a real failure: retry only with no runner and no step.
    assert '(.runner_name // "") == ""' in run and "(.steps | length) == 0" in run
    assert run.count('echo "retry=true" >> "$GITHUB_OUTPUT"') == 1
    assert "retry=false" not in run


def test_the_release_takes_whichever_attempt_succeeded():
    # 2026-12-24: the release no longer needs the macOS attempts (a queued
    # macOS job held it for up to a day); attach-macos-late does, and runs
    # when any attempt succeeded.
    jobs, first = _first()
    late = jobs["attach-macos-late"]
    attempts = [first, f"{first}-retry1", f"{first}-retry2"]
    assert set(attempts) <= set(late["needs"])
    assert not set(attempts) & set(jobs["release"]["needs"])
    cond = " ".join(late["if"].split())
    either = " || ".join(f"needs.{a}.result == 'success'" for a in attempts)
    assert f"({either})" in cond
    assert not re.search(rf"&& needs\.{first}\.result == 'success'", cond)


def test_the_backstop_leaves_a_retried_job_alone():
    text = (WORKFLOWS / "rerun-runner-failures.yml").read_text(encoding="utf-8")
    assert 'startswith($n + " (attempt ")' in text
    assert "Every runner failure was retried in the run itself" in text
