# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Reproducible agent RPM (ROADMAP 28.28).

reproduce-rpm rebuilds the el9 x86_64 RPM on a fresh runner and compares it
with build-centos's byte for byte.  It only means something if it runs the
very same steps and nothing in the build reads the clock or the machine: the
changelog date comes from SOURCE_DATE_EPOCH (the commit's time), and the spec
has rpm clamp file times and the build time to it and name no build host.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github/workflows/build-and-release.yml"
SPEC = REPO / "installer/centos/sysmanage-agent.spec"
STAGE = REPO / "scripts/stage-rpm-source.sh"


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _by_name(steps):
    return {s["name"]: s for s in steps if "name" in s}


def test_the_second_build_runs_build_centoss_own_steps():
    jobs = _jobs()
    first = _by_name(jobs["build-centos"]["steps"])
    second = _by_name(jobs["reproduce-rpm"]["steps"])
    shared = [
        "Install RPM build tools",
        "Determine version",
        "Generate requirements-prod.txt",
        "Set up RPM build tree",
        "Set up Python",
        "Build RPM package",
    ]
    for name in shared:
        assert second[name] == first[name], name


def test_the_second_build_compares_with_the_first_and_fails_on_a_difference():
    jobs = _jobs()
    job = jobs["reproduce-rpm"]
    assert job["needs"] == ["build-centos"]
    assert "continue-on-error" not in job
    steps = _by_name(job["steps"])
    compare = steps["Compare the two builds"]["run"]
    assert 'exit "$status"' in compare
    (leg,) = job["strategy"]["matrix"]["include"]
    first = [
        each
        for each in jobs["build-centos"]["strategy"]["matrix"]["include"]
        if each["arch"] == leg["arch"] and each["el"] == leg["el"]
    ]
    assert len(first) == 1
    assert job["runs-on"] == first[0]["runner"]
    assert leg["artifact"] == first[0]["artifact"]
    assert steps["Download the RPM build-centos made"]["with"]["name"] == (
        "${{ matrix.artifact }}"
    )


def test_both_steps_take_the_commits_time():
    steps = _by_name(_jobs()["build-centos"]["steps"])
    for name in ("Set up RPM build tree", "Build RPM package"):
        run = steps[name]["run"]
        assert "SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)" in run, name
        assert "export SOURCE_DATE_EPOCH" in run, name


def test_the_spec_clamps_to_source_date_epoch():
    spec = SPEC.read_text(encoding="utf-8")
    for line in (
        "%global clamp_mtime_to_source_date_epoch 1",
        "%global use_source_date_epoch_as_buildtime 1",
        "%global _buildhost reproducible",
    ):
        assert line in spec, line


def _staged_changelog(tmp_path, env):
    """Run stage-rpm-source.sh on a minimal tree; the staged spec's
    changelog line."""
    tree = tmp_path / "tree"
    (tree / "installer/centos").mkdir(parents=True)
    (tree / "installer/common").mkdir(parents=True)
    (tree / "installer/python").mkdir(parents=True)
    (tree / "src").mkdir()
    (tree / "scripts").mkdir()
    (tree / "scripts/stage-rpm-source.sh").write_bytes(STAGE.read_bytes())
    (tree / "installer/centos/sysmanage-agent.spec").write_bytes(SPEC.read_bytes())
    for name in ("x.service", "x.sudoers", "x.example"):
        (tree / "installer/centos" / name).write_text("", encoding="utf-8")
    for name in (
        "ensure-venv.sh malware-scan drill-firewall agent-helper agent-helper-crypto"
        " agent-helper-repos agent-helper-files agent-helper-plan agent-helper-run"
        " agent-helper-ops agent-helper-backup agent-helper.json"
    ).split():
        (tree / "installer/common" / name).write_text("", encoding="utf-8")
    for name in ("pinned_python.py", "venv-python.sh"):
        (tree / "installer/python" / name).write_text("", encoding="utf-8")
    for name in (
        "main.py",
        "alembic.ini",
        "requirements-prod.txt",
        "requirements-lock.txt",
        "requirements-lock-pip.txt",
    ):
        (tree / name).write_text("", encoding="utf-8")
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    top = tmp_path / "rpmbuild"
    subprocess.run(
        ["sh", "scripts/stage-rpm-source.sh", "1.2.3.4", str(top), str(vendor)],
        cwd=tree,
        env=env,
        check=True,
        capture_output=True,
    )
    staged = (top / "SPECS/sysmanage-agent.spec").read_text(encoding="utf-8")
    return [line for line in staged.splitlines() if line.startswith("* ")][0]


@pytest.mark.skipif(
    os.name == "nt" or not shutil.which("rsync"),
    reason="stage-rpm-source.sh is a POSIX shell script that needs rsync",
)
def test_the_changelog_date_is_source_date_epochs_day(tmp_path):
    env = dict(os.environ, SOURCE_DATE_EPOCH="1766664000", LC_ALL="de_DE.UTF-8")
    line = _staged_changelog(tmp_path, env)
    assert line.startswith("* Thu Dec 25 2025 ")
