# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""ci.yml's "All CI checks passed" job waits for every other job.

It is the one check the main-protection ruleset requires (2026-12-24): its
name never changes, so renaming a job or an OS release cannot leave pull
requests waiting forever on a check nothing reports.  The workflow refuses
to pass with a job missing from its needs; this catches it before a push.
"""

import json
from pathlib import Path

import yaml

CI = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"


def _jobs():
    return yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]


def test_the_summary_job_keeps_its_required_name():
    assert _jobs()["all-passed"]["name"] == "All CI checks passed"


def test_the_summary_job_waits_for_every_other_job():
    jobs = _jobs()
    others = set(jobs) - {"all-passed"}
    assert set(jobs["all-passed"]["needs"]) == others, (
        "Add every ci.yml job to all-passed's needs (and remove deleted ones); "
        f"missing: {sorted(others - set(jobs['all-passed']['needs']))}"
    )


def test_the_summary_job_runs_even_when_a_job_failed():
    assert "always()" in str(_jobs()["all-passed"]["if"])


def test_the_ruleset_payload_requires_the_summary_job():
    """.github/rulesets/main-protection.json is what `gh api` sends."""
    root = Path(__file__).resolve().parent.parent
    ruleset = json.loads(
        (root / ".github" / "rulesets" / "main-protection.json").read_text(
            encoding="utf-8"
        )
    )
    checks = [r for r in ruleset["rules"] if r["type"] == "required_status_checks"]
    assert len(checks) == 1
    required = checks[0]["parameters"]["required_status_checks"]
    assert [c["context"] for c in required] == [_jobs()["all-passed"]["name"]]
    # 15368 is GitHub Actions: no other app can report the check.
    assert all(c.get("integration_id") == 15368 for c in required)
    assert ruleset["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    # The owner still pushes to main (releases go out from main pushes).
    assert any(a["actor_type"] == "RepositoryRole" for a in ruleset["bypass_actors"])
