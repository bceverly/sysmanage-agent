# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Reproducible agent .deb packages (ROADMAP 28.28).

reproduce-deb rebuilds the amd64 packages on a fresh runner and compares them
with build-ubuntu's byte for byte.  It only means something if it runs the
very same steps, and if nothing in the build reads the clock: the changelog
date is the commit's, the SBOM has no timestamp or random serial, and the
Python package is stamped with SOURCE_DATE_EPOCH.
"""

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github/workflows/build-and-release.yml"


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _by_name(steps):
    return {s["name"]: s for s in steps if "name" in s}


def test_the_second_build_runs_build_ubuntus_own_steps():
    jobs = _jobs()
    first = _by_name(jobs["build-ubuntu"]["steps"])
    second = _by_name(jobs["reproduce-deb"]["steps"])
    shared = [
        "Set up Python 3.12",
        "Determine version",
        "Install build dependencies",
        "Install SBOM generation tools",
        "Generate SBOM",
        "Update changelog with version",
        "Generate requirements-prod.txt",
        "Create vendor directory with pip dependencies",
        "Create source tarball",
        "Build Debian package",
    ]
    for name in shared:
        assert second[name] == first[name], name


def test_the_second_build_compares_with_the_first_and_fails_on_a_difference():
    jobs = _jobs()
    job = jobs["reproduce-deb"]
    assert job["needs"] == ["build-ubuntu"]
    steps = _by_name(job["steps"])
    download = steps["Download the packages build-ubuntu made"]
    assert download["with"]["name"] == "sysmanage-agent-deb-${{ matrix.arch }}"
    compare = steps["Compare the two builds"]["run"]
    assert 'exit "$status"' in compare
    assert "continue-on-error" not in job
    # Each leg runs on the runner build-ubuntu's leg of that architecture
    # used (amd64, and arm64 since 2026-12-25).
    assert job["runs-on"] == "${{ matrix.runner }}"
    matrix = job["strategy"]["matrix"]["include"]
    assert matrix == jobs["build-ubuntu"]["strategy"]["matrix"]["include"]


def test_nothing_in_the_build_reads_the_clock():
    steps = _by_name(_jobs()["build-ubuntu"]["steps"])
    changelog = steps["Update changelog with version"]["run"]
    assert "DATE=$(git log -1 --format=%cD)" in changelog
    assert "date -R" not in changelog
    build = steps["Build Debian package"]["run"]
    assert "SOURCE_DATE_EPOCH=$(git -C" in build
    sbom = (REPO / "scripts/make_sbom.py").read_text(encoding="utf-8")
    assert '"--output-reproducible"' in sbom
    python_deb = (REPO / "installer/python/build-python-deb.sh").read_text(
        encoding="utf-8"
    )
    assert '-newermt "@$SOURCE_DATE_EPOCH"' in python_deb


def test_the_release_waits_for_and_requires_the_second_builds():
    """Bryan 2026-12-23: a release prerequisite once one tag run passed
    (v3.16.1.48 reproduced every .deb and the RPM, 2026-12-25)."""
    release = _jobs()["release"]
    for job in ("reproduce-deb", "reproduce-rpm"):
        assert job in release["needs"], job
        assert f"needs.{job}.result == 'success'" in release["if"], job
