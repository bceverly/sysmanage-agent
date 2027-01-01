# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The Intel macOS wheel job retries in the same run when GitHub never gives
it a runner (2026-12-23: "not acquired by Runner of type hosted"), as the
macOS package job does (tests/test_macos_runner_retries.py)."""

from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _jobs():
    text = (WORKFLOWS / "macos-x86_64-wheels.yml").read_text(encoding="utf-8")
    return yaml.safe_load(text)["jobs"]


def test_three_attempts_share_the_same_steps():
    jobs = _jobs()
    assert jobs["wheels-retry1"]["steps"] == jobs["wheels"]["steps"]
    assert jobs["wheels-retry2"]["steps"] == jobs["wheels"]["steps"]
    assert jobs["wheels-retry1"]["name"] == "Intel macOS wheels (attempt 2)"
    assert jobs["wheels-retry2"]["name"] == "Intel macOS wheels (attempt 3)"


def test_an_attempt_runs_only_after_its_check_says_no_runner():
    jobs = _jobs()
    for check, attempt, previous in (
        ("wheels-runner-check-1", "wheels-retry1", "wheels"),
        ("wheels-runner-check-2", "wheels-retry2", "wheels-retry1"),
    ):
        assert jobs[check]["needs"] == [previous]
        assert jobs[check]["env"]["ATTEMPT_JOB"] == jobs[previous]["name"]
        assert jobs[check]["permissions"] == {"actions": "read"}
        # reuse too: the attempt's cache key is the reuse job's inputs key.
        assert jobs[attempt]["needs"] == ["reuse", check]
        assert f"needs.{check}.outputs.retry == 'true'" in jobs[attempt]["if"]
        # The first run step (Harden-Runner, a uses: step, comes before it).
        script = next(s["run"] for s in jobs[check]["steps"] if "run" in s)
        assert 'endswith(" / " + $n)' in script  # named "<caller> / <name>" when called


def test_the_calling_job_grants_the_checks_their_token():
    release = yaml.safe_load(
        (WORKFLOWS / "build-and-release.yml").read_text(encoding="utf-8")
    )
    job = release["jobs"]["build-macos-x86_64-wheels"]
    assert job["permissions"] == {"contents": "read", "actions": "read"}
