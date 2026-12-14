# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``which`` without a ``which`` program (Arch base, minimal Fedora/RHEL:
ROADMAP 28.16 C8)."""

# pylint: disable=missing-function-docstring

import subprocess
from unittest.mock import patch

from src.sysmanage_agent.utils import tool_lookup

RUN = "src.sysmanage_agent.utils.tool_lookup.subprocess.run"


def test_which_is_used_where_it_exists():
    done = subprocess.CompletedProcess(["which", "x"], 0, stdout="/usr/bin/x\n")
    with patch(RUN, return_value=done) as run:
        assert tool_lookup.which_result("x") is done
    assert run.call_args[0][0] == ["which", "x"]


def test_no_which_program_falls_back_to_shutil():
    with patch(RUN, side_effect=FileNotFoundError("which")), patch(
        "src.sysmanage_agent.utils.tool_lookup.shutil.which",
        return_value="/usr/bin/clamscan",
    ):
        found = tool_lookup.which_result("clamscan")
    assert found.returncode == 0 and found.stdout.strip() == "/usr/bin/clamscan"
    with patch(RUN, side_effect=FileNotFoundError("which")), patch(
        "src.sysmanage_agent.utils.tool_lookup.shutil.which", return_value=None
    ):
        assert tool_lookup.which_result("clamscan").returncode == 1


def test_clamav_found_without_which():
    from src.sysmanage_agent.collection.antivirus_collection import (  # noqa: PLC0415
        AntivirusCollector,
    )

    def run(argv, **_kwargs):
        if argv[0] == "which":
            raise FileNotFoundError("which")
        if argv[:2] == ["clamscan", "--version"]:
            return subprocess.CompletedProcess(argv, 0, stdout="ClamAV 1.4.3/27000/x\n")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="")

    with patch("subprocess.run", side_effect=run), patch(
        "src.sysmanage_agent.utils.tool_lookup.shutil.which",
        return_value="/usr/bin/clamscan",
    ):
        found = AntivirusCollector()._check_clamav()  # pylint: disable=protected-access
    assert found["install_path"] == "/usr/bin/clamscan"
    assert found["version"] == "1.4.3"
