# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release workflow waits only on checks that CI actually produces.

build-and-release.yml waits for named checks on the tag's commit; a name no
job produces fails the release with "The requested check was never run
against this ref" (2026-12-10: Python 3.10 left the test matrix, the release
still waited on "Backend Tests (Python 3.10)").
"""

import itertools
import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _job_names(job_id, job):
    """Every check name a job produces, its matrix expanded."""
    name = job.get("name", job_id)
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    axes = {
        key: values
        for key, values in matrix.items()
        if isinstance(values, list) and key not in ("include", "exclude")
    }
    if not axes or "${{" not in name:
        return {name}
    names = set()
    for combo in itertools.product(*axes.values()):
        values = dict(zip(axes, combo))
        names.add(
            re.sub(
                r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}",
                lambda m, v=values: str(v.get(m.group(1), m.group(0))),
                name,
            )
        )
    return names


def _produced():
    names = set()
    for path in WORKFLOWS.glob("*.yml"):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for job_id, job in (workflow.get("jobs") or {}).items():
            names |= _job_names(job_id, job)
    return names


def test_every_awaited_check_is_produced_by_some_job():
    release = (WORKFLOWS / "build-and-release.yml").read_text(encoding="utf-8")
    awaited = re.findall(r"check-name:\s*['\"]([^'\"]+)['\"]", release)
    assert awaited, "no check-name found; did the wait step change shape?"
    missing = sorted(set(awaited) - _produced())
    assert not missing, f"the release waits on checks no job produces: {missing}"
