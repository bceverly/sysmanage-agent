# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``elevate`` sends a package manager, systemctl, groupadd, hostname or
leapp on Linux (freebsd-update on FreeBSD) through the root helper's ``run``
verb when the helper is installed (ROADMAP 28.3), and the privilege probe
counts that one grant as service control and a package manager."""

import sys

import pytest

from src.sysmanage_agent.collection import linux_update_applicators
from src.sysmanage_agent.core import agent_privileges, root_helper

HELPER = "/usr/sbin/sysmanage-agent-helper"
RUN = ["sudo", "-n", HELPER, "run", "--"]


@pytest.fixture
def unprivileged(monkeypatch):
    monkeypatch.setattr(agent_privileges, "is_root", lambda: False)
    monkeypatch.setattr(agent_privileges, "_sudo_installed", lambda: True)
    monkeypatch.setattr(agent_privileges, "_host_system", lambda: "Linux")
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: HELPER)


@pytest.mark.parametrize("argv", [
    ["apt-get", "update"],
    ["/usr/bin/systemctl", "restart", "sysmanage-agent"],
    ["groupadd", "-g", "2000", "devs"],
    ["hostname", "web1"],
    ["leapp", "preupgrade"],
    ["nsenter", "--mount=/proc/1/ns/mnt", "--", "zypper", "--non-interactive",
     "install", "restate"],
    # 28.3 (2026-12-20): zfs create (in the host's namespace too), snapshot
    # and restate init went to the helper's run.
    ["nsenter", "--mount=/proc/1/ns/mnt", "--", "/usr/sbin/zfs", "create", "p/x"],
    ["/usr/sbin/zfs", "snapshot", "-r", "tank/b@sysmanage-1"],
    ["/usr/sbin/restate", "init", "/srv/r/h-12345678"],
])  # fmt: skip
def test_linux_tools_go_through_the_helper(
    unprivileged, argv
):  # pylint: disable=unused-argument
    assert agent_privileges.elevate(argv) == RUN + argv


@pytest.mark.parametrize("argv", [
    ["ufw", "reload"],
    ["nsenter", "--mount=/proc/1/ns/mnt", "--", "/usr/sbin/zfs", "destroy", "p/x"],
    ["nsenter", "--mount=/proc/1/ns/mnt", "--"],
    ["nsenter", "--target", "1", "--", "apt-get", "update"],
    ["DEBIAN_FRONTEND=noninteractive", "apt-get", "update"],
])  # fmt: skip
def test_anything_else_keeps_plain_sudo(
    unprivileged, argv
):  # pylint: disable=unused-argument
    assert agent_privileges.elevate(argv) == ["sudo", "-n", *argv]


def test_freebsd_update_goes_through_the_helper_on_freebsd(
    unprivileged,
):  # pylint: disable=unused-argument
    argv = ["freebsd-update", "--not-running-from-cron", "fetch"]
    assert agent_privileges.elevate(argv, "FreeBSD") == RUN + argv
    assert agent_privileges.elevate(["hostname", "x"], "FreeBSD") == [
        "sudo", "-n", "hostname", "x",
    ]  # fmt: skip


def test_without_the_helper_the_argv_goes_to_sudo_as_it_is(
    unprivileged, monkeypatch
):  # pylint: disable=unused-argument
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: None)
    assert agent_privileges.elevate(["apt-get", "update"]) == [
        "sudo", "-n", "apt-get", "update",
    ]  # fmt: skip


def test_openbsd_goes_through_the_relay_and_root_never_does(
    unprivileged, monkeypatch
):  # pylint: disable=unused-argument
    """OpenBSD's doas holds no argument pattern: its helper ``run`` goes on
    standard input, through the relay (ROADMAP 28.3); an exact doas rule
    (pfctl -s info) stays doas."""
    assert agent_privileges.elevate(["hostname", "x"], "OpenBSD") == [
        sys.executable, "-I", agent_privileges.HELPER_RELAY, "--", "hostname", "x",
    ]  # fmt: skip
    assert agent_privileges.elevate(["/sbin/pfctl", "-s", "info"], "OpenBSD") == [
        "doas", "-n", "/sbin/pfctl", "-s", "info",
    ]  # fmt: skip
    monkeypatch.setattr(agent_privileges, "is_root", lambda: True)
    assert agent_privileges.elevate(["apt-get", "update"]) == ["apt-get", "update"]
    assert agent_privileges.elevate(["rcctl", "start", "x"], "OpenBSD") == [
        "rcctl", "start", "x",
    ]  # fmt: skip


def test_a_shell_command_gets_the_whole_prefix(
    unprivileged,
):  # pylint: disable=unused-argument
    assert agent_privileges.elevate_shell("dnf -y install leapp-upgrade") == (
        f"sudo -n {HELPER} run -- dnf -y install leapp-upgrade"
    )


def test_the_update_applicators_prefix_is_per_tool(
    unprivileged,
):  # pylint: disable=unused-argument
    # pylint: disable-next=protected-access
    prefix = linux_update_applicators._sudo_prefix
    assert prefix("dnf") == RUN
    assert prefix("snap") == ["sudo", "-n"]


def test_the_helpers_run_grant_counts_as_privileged():
    listing = (
        "User sysmanage-agent may run the following commands on host:\n"
        f"    (ALL) NOPASSWD: {HELPER} request\n"
        f"    (ALL) NOPASSWD: {HELPER} run *\n"
        "    (ALL) NOPASSWD: /usr/bin/systemctl is-active *\n"
    )
    # pylint: disable=protected-access
    granted = agent_privileges._parse_sudo_listing(listing)
    assert agent_privileges._grants_suffice(granted)
    request_only = listing.replace(f"{HELPER} run *", "/usr/bin/ufw status *")
    assert not agent_privileges._grants_suffice(
        agent_privileges._parse_sudo_listing(request_only)
    )
