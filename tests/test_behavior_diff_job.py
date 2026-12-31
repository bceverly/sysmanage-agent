# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release's behavior diff covers the source as well (ROADMAP 28.28).

The behavior-diff job runs only on a tag push; these hold its script to what
a local run proved on 2026-12-23 (two real tags, the pinned malcontent image,
a planted reverse shell reported CRITICAL).  Since ROADMAP 28.38 ("One
behavior comparison") behavior-gate's single malcontent run covers the source
and the deb/rpm it compared, and behavior-diff compares only the rest.
"""

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

WORKFLOW = (
    Path(__file__).resolve().parents[1] / ".github/workflows/build-and-release.yml"
)


def _jobs():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def _fetch_script():
    steps = [s for s in _jobs()["behavior-diff"]["steps"] if "run" in s]
    return steps[0]["run"]


def test_the_tag_source_is_downloaded_and_unpacked_without_its_version():
    script = _fetch_script()
    assert '"https://github.com/$REPO/archive/refs/tags/$tag.tar.gz"' in script
    # Packed (or under its versioned top directory) every file would show as
    # deleted and added, and nothing would be compared.
    assert '--strip-components=1 -C "$base/$side/source"' in script


def test_the_rename_skips_the_source_and_unversioned_names():
    script = _fetch_script()
    assert '[ -f "$f" ] || continue' in script
    assert '[ "$new" = "$name" ] || mv "$f" "$base/$side/$new"' in script


def test_the_gate_records_what_it_compared_and_runs_malcontent_once():
    gate = _jobs()["behavior-gate"]
    runs = "\n".join(s.get("run", "") for s in gate["steps"])
    assert 'echo source > "$base/compared.txt"' in runs
    assert 'echo "${name//$new_ver/VERSION}" >> "$base/compared.txt"' in runs
    # One run at medium; the script gates at high and lists medium as advisory.
    assert runs.count("$MALCONTENT_IMAGE") == 1
    assert "--format json --min-risk medium" in runs
    assert "--min-risk high --advisory medium" in runs
    upload = [s for s in gate["steps"] if s.get("name") == "Keep the report"][0]
    assert "gate/compared.txt" in upload["with"]["path"]


def test_the_diff_leaves_out_what_the_gate_compared():
    job = _jobs()["behavior-diff"]
    record = [
        s for s in job["steps"] if s.get("name") == "Download behavior-gate's record"
    ]
    assert record and record[0]["with"]["name"] == "behavior-gate"
    assert record[0].get("continue-on-error") is True
    script = _fetch_script()
    assert 'covered="$RUNNER_TEMP/gate-report/compared.txt"' in script
    # No record: everything is compared, as before the gate existed.
    assert "covered=/dev/null" in script
    assert 'if grep -qxF source "$covered"; then' in script
    assert 'if grep -qxF "$new" "$covered"; then rm -f "$f"; continue; fi' in script
    # The gate's names carry VERSION, as this job's renamed files do.
    assert script.index("new=${name//$ver/VERSION}") < script.index('grep -qxF "$new"')


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="runs the job's loop as the Ubuntu runner does (bash)",
)
def test_the_diff_leaves_out_the_gates_files_when_run(tmp_path):
    """The rename-and-skip loop, run as the job runs it."""
    script = _fetch_script()
    start = script.index('for f in "$base/$side"/*; do')
    end = script.index("\n  done", start) + len("\n  done")
    loop = script[start:end]
    side = tmp_path / "new"
    side.mkdir()
    for name in ("a_1.2_amd64.deb", "b-1.2.x86_64.rpm", "c-1.2.apk"):
        (side / name).write_text("x", encoding="utf-8")
    covered = tmp_path / "compared.txt"
    covered.write_text(
        "source\na_VERSION_amd64.deb\nb-VERSION.x86_64.rpm\n", encoding="utf-8"
    )
    subprocess.run(  # noqa: S603 - fixed argv, test input
        ["bash", "-c", "set -euo pipefail\n" + loop],
        env={"base": str(tmp_path), "side": "new", "ver": "1.2",
             "covered": str(covered), "PATH": "/usr/bin:/bin"},
        check=True,
    )  # fmt: skip
    assert sorted(p.name for p in side.iterdir()) == ["c-VERSION.apk"]
