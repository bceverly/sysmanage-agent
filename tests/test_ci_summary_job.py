# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""ci.yml's "All CI checks passed" job waits for every other job.

It is the one check the main-protection ruleset requires (2026-12-24): its
name never changes, so renaming a job or an OS release cannot leave pull
requests waiting forever on a check nothing reports.  The workflow refuses
to pass with a job missing from its needs; this catches it before a push.
"""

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
