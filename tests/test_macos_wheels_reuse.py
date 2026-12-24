# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Unchanged Intel macOS wheels need no Mac (2026-12-24).

When GitHub's macOS pool has no runner, a job sits queued -- not failed --
so no retry fires and the release waits.  An Ubuntu job reads the wheel
cache (saved cross-OS) and uploads the artifact on a hit; the Mac builds
only when the wheels changed.
"""

from pathlib import Path

import yaml

WF = (
    Path(__file__).resolve().parent.parent
    / ".github"
    / "workflows"
    / "macos-x86_64-wheels.yml"
)


def _jobs():
    return yaml.safe_load(WF.read_text(encoding="utf-8"))["jobs"]


def _cache_steps(job):
    return [s for s in job["steps"] if "actions/cache/" in str(s.get("uses", ""))]


def test_the_reuse_job_runs_on_linux_and_uploads_on_a_hit():
    reuse = _jobs()["reuse"]
    assert "ubuntu" in reuse["runs-on"]
    uploads = [s for s in reuse["steps"] if "upload-artifact" in str(s.get("uses", ""))]
    assert uploads and uploads[0]["with"]["name"] == "macos-x86_64-wheels"


def test_the_mac_builds_only_when_the_cache_missed():
    wheels = _jobs()["wheels"]
    assert wheels["needs"] == ["reuse"]
    assert "needs.reuse.outputs.hit != 'true'" in wheels["if"]


def test_every_wheel_cache_step_is_cross_os():
    jobs = _jobs()
    steps = _cache_steps(jobs["reuse"]) + _cache_steps(jobs["wheels"])
    assert len(steps) == 3
    assert all(s["with"].get("enableCrossOsArchive") is True for s in steps)
    keys = {s["with"]["key"] for s in steps if "hashFiles" in s["with"]["key"]}
    assert len(keys) == 1, "the reuse job and the Mac must use the same cache key"
