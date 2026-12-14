# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""WSL instances are listed on Windows without ``sh`` (ROADMAP 28.16 G-24)."""

# pylint: disable=missing-function-docstring,protected-access

from types import SimpleNamespace
from unittest.mock import Mock, patch

from src.sysmanage_agent.communication import child_host_reporter as reporter

_LISTING = "  NAME            STATE           VERSION\r\n* Ubuntu-24.04    Running         2\r\n  Debian          Stopped         2\r\n"
MODULE = "src.sysmanage_agent.communication.child_host_reporter"


def _reporter():
    with patch(f"{MODULE}.WslKeepalive"):
        return reporter.ChildHostReporter(Mock())


def test_decode_utf16_and_utf8():
    assert reporter.decode_wsl_output(_LISTING.encode("utf-16-le")) == _LISTING
    assert reporter.decode_wsl_output(_LISTING.encode("utf-8")) == _LISTING


def test_windows_runs_wsl_directly_not_sh():
    done = SimpleNamespace(returncode=0, stdout=_LISTING.encode("utf-16-le"))
    with patch(f"{MODULE}.is_windows", return_value=True), patch(
        f"{MODULE}.subprocess.run", return_value=done
    ) as run:
        stdout = _reporter()._run_listing_shell()
    assert run.call_args[0][0] == ["wsl", "--list", "--verbose"]
    children = reporter._parse_listing_stdout(stdout)
    assert children == [
        {"child_name": "Ubuntu-24.04", "child_type": "wsl", "status": "running"},
        {"child_name": "Debian", "child_type": "wsl", "status": "stopped"},
    ]


def test_windows_listing_failure_is_empty():
    with patch(f"{MODULE}.is_windows", return_value=True), patch(
        f"{MODULE}.subprocess.run", side_effect=FileNotFoundError("wsl")
    ):
        assert _reporter()._run_listing_shell() == ""
    done = SimpleNamespace(returncode=1, stdout=b"")
    with patch(f"{MODULE}.is_windows", return_value=True), patch(
        f"{MODULE}.subprocess.run", return_value=done
    ):
        assert _reporter()._run_listing_shell() == ""


def test_other_systems_still_run_the_shell():
    done = SimpleNamespace(returncode=0, stdout="===WSL===\n")
    with patch(f"{MODULE}.is_windows", return_value=False), patch(
        f"{MODULE}.subprocess.run", return_value=done
    ) as run:
        _reporter()._run_listing_shell()
    assert run.call_args[0][0][:2] == ["sh", "-c"]
