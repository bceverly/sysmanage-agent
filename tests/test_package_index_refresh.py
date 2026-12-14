# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The package index is refreshed as root (2026-12-12).

The agent runs as its own user; a bare ``apt-get update`` failed there every
hour, silently, and the updates it reported came from an index Ubuntu's
apt-daily timer had fetched hours before.
"""

import logging
import subprocess
from unittest.mock import Mock, patch

from src.sysmanage_agent.collection import linux_update_detectors as detectors
from src.sysmanage_agent.core import agent_privileges as ap
from src.sysmanage_agent.collection.linux_update_detectors import LinuxUpdateDetector


def _done(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def _detector():
    return LinuxUpdateDetector(Mock(return_value=False))


def test_not_root_the_refresh_goes_through_sudo():
    with patch.object(ap, "is_root", return_value=False), patch.object(
        ap, "_sudo_installed", return_value=True
    ), patch.object(detectors.subprocess, "run", return_value=_done()) as run:
        _detector().detect_apt_updates()
    assert run.call_args_list[0].args[0] == ["sudo", "-n", "apt-get", "update"]
    # Reading the index needs no root.
    assert run.call_args_list[1].args[0] == ["apt", "list", "--upgradable"]


def test_as_root_the_refresh_runs_bare():
    with patch.object(ap, "is_root", return_value=True), patch.object(
        detectors.subprocess, "run", return_value=_done()
    ) as run:
        _detector().detect_apt_updates()
    assert run.call_args_list[0].args[0] == ["apt-get", "update"]


def test_alpine_runs_apk_update_itself():
    """Alpine's package runs the agent as root (28.16): no sudo at all."""
    with patch.object(ap, "is_root", return_value=True), patch.object(
        detectors.subprocess, "run", return_value=_done()
    ) as run:
        _detector().detect_apk_updates()
    assert run.call_args_list[0].args[0] == ["apk", "update"]


def test_a_failed_refresh_is_logged_not_silent(caplog):
    answers = [_done(100, stderr="E: Could not open lock file"), _done()]
    with patch.object(ap, "is_root", return_value=False), patch.object(
        ap, "_sudo_installed", return_value=True
    ), patch.object(detectors.subprocess, "run", side_effect=answers), caplog.at_level(
        logging.WARNING
    ):
        _detector().detect_apt_updates()
    assert "Could not refresh the package index" in caplog.text
    assert "Could not open lock file" in caplog.text
