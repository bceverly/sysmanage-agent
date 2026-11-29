# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ufw is read through sudo when the agent is not root.

Production, 2026-11-29: functionallyparanoid.com's ufw was active with
SSH and Apache allowed, yet SysManage showed its firewall off -- ufw refuses
anyone but root, and the packaged agent asked without sudo.
"""

from unittest.mock import MagicMock, patch

from src.sysmanage_agent.operations import firewall_collector as fc

VERBOSE = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80,443/tcp (Apache Full)   ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
80,443/tcp (Apache Full (v6)) ALLOW IN    Anywhere (v6)
"""


def test_an_unprivileged_agent_asks_through_sudo():
    with patch.object(fc.os, "geteuid", return_value=998, create=True), patch.object(
        fc.shutil, "which", return_value="/usr/sbin/ufw"
    ):
        assert fc._ufw_status_argv() == [  # pylint: disable=protected-access
            "sudo", "-n", "/usr/sbin/ufw", "status", "verbose",
        ]  # fmt: skip


def test_root_asks_directly():
    with patch.object(fc.os, "geteuid", return_value=0, create=True):
        assert fc._ufw_status_argv() == [
            "ufw",
            "status",
            "verbose",
        ]  # pylint: disable=protected-access


def test_an_active_ufw_with_profile_ports_reads_as_on():
    collector = fc.FirewallCollector(MagicMock())
    done = MagicMock(returncode=0, stdout=VERBOSE, stderr="")
    with patch.object(fc.subprocess, "run", return_value=done):
        status = collector._collect_ufw()  # pylint: disable=protected-access
    assert status is not None
    text = str(status)
    assert "ufw" in text and "True" in text
    for port in ("22", "80", "443"):
        assert port in text
