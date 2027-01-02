# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Homebrew tap never goes backwards: rerunning an older release's jobs
(3.16.1.76's macOS job after 3.16.1.77 shipped, 2027-01-02) must not replace
a newer Formula/sysmanage-agent.rb.  The guard is run here as the workflow runs it."""

import subprocess
from pathlib import Path

import pytest

WORKFLOW = (
    Path(__file__).resolve().parent.parent
    / ".github"
    / "workflows"
    / "build-and-release.yml"
)


def _guard() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index("          # Never go backwards")
    end = text.index("          cp /tmp/homebrew-out/", start)
    return "\n".join(line[10:] for line in text[start:end].splitlines())


@pytest.mark.parametrize(
    "tap, release, pushes",
    [
        ("3.16.1.77", "3.16.1.76", False),
        ("3.16.1.76", "3.16.1.77", True),
        ("3.16.1.77", "3.16.1.77", True),
        ("3.16.1.9", "3.16.1.10", True),
        (None, "3.16.1.77", True),
    ],
)
def test_the_tap_never_goes_backwards(tmp_path, tap, release, pushes):
    formula = tmp_path / "Formula" / "sysmanage-agent.rb"
    formula.parent.mkdir(parents=True)
    if tap:
        formula.write_text(f'  version "{tap}"\n', encoding="utf-8")
    out = subprocess.run(
        ["sh", "-c", _guard() + "\necho PUSH\n"],
        env={"TAP_DIR": str(tmp_path), "VERSION": release, "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert ("PUSH" in out) is pushes, out
