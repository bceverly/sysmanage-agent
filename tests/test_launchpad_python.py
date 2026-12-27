# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Launchpad job locks wheels with the Python the package uses, not the
runner's Python 3.10 (whose pip 22.0 asked for async-timeout, 2026-12-26)."""

from pathlib import Path

import yaml

WORKFLOW = (
    Path(__file__).resolve().parent.parent / ".github/workflows/build-and-release.yml"
)


def _steps():
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    return jobs["deploy-launchpad"]["steps"]


def test_python_is_set_up_before_the_wheel_download():
    names = [s.get("name", "") for s in _steps()]
    setup = next(
        i for i, s in enumerate(_steps()) if "setup-python@" in str(s.get("uses", ""))
    )
    vendor = names.index("Create vendor directory with pip dependencies")
    assert setup < vendor


def test_the_python_is_311_or_newer_for_every_series():
    step = next(s for s in _steps() if "setup-python@" in str(s.get("uses", "")))
    version = str(step["with"]["python-version"])
    assert "3.10" not in version and "3.12" in version
