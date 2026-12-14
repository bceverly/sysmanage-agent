# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The handlers ROADMAP 28.16 moved onto the privileged runner.

Each one used to call a root-only tool with no sudo (user accounts, kill,
FreeBSD pkg, firewall reads, BSD service control), with an unconditional
``sudo`` (hostname, Alpine and OpenBSD), or refuse unless root (clock).  The
runner itself is tested in test_privileged_runner.py; these pin that each
call site goes through it, as root and unprivileged."""

import asyncio
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges as ap
from src.sysmanage_agent.operations.busybox_accounts import busybox_argv

WHICH = "src.sysmanage_agent.core.agent_privileges.shutil.which"


@pytest.fixture(name="unprivileged")
def _unprivileged():
    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch(
        WHICH, return_value="/usr/bin/sudo"
    ):
        yield


@pytest.fixture(name="root")
def _root():
    with patch.object(ap.os, "geteuid", create=True, return_value=0):
        yield


# --- Alpine: busybox account tools -------------------------------------------


def _busybox_only(name):
    return (
        f"/bin/{name}"
        if name in ("adduser", "addgroup", "deluser", "delgroup")
        else None
    )


def test_useradd_becomes_busybox_adduser():
    argv = ["useradd", "-u", "1500", "-g", "staff", "-d", "/home/al", "-s", "/bin/sh",
            "-c", "Al", "-m", "al"]  # fmt: skip
    assert busybox_argv(argv, _busybox_only) == [
        "adduser", "-D", "-u", "1500", "-G", "staff", "-h", "/home/al", "-s", "/bin/sh",
        "-g", "Al", "al",
    ]  # fmt: skip


def test_useradd_without_a_home_asks_busybox_for_none():
    assert busybox_argv(["useradd", "al"], _busybox_only) == [
        "adduser",
        "-D",
        "-H",
        "al",
    ]


@pytest.mark.parametrize(
    "shadow,busybox",
    [("groupadd", "addgroup"), ("userdel", "deluser"), ("groupdel", "delgroup")],
)
def test_the_other_account_tools_map_one_to_one(shadow, busybox):
    assert busybox_argv([shadow, "x"], _busybox_only) == [busybox, "x"]


def test_a_host_with_shadow_keeps_it():
    assert busybox_argv(["useradd", "al"], lambda n: "/usr/sbin/" + n) == [
        "useradd",
        "al",
    ]


def test_neither_present_leaves_the_argv_alone():
    assert busybox_argv(["useradd", "al"], lambda _n: None) == ["useradd", "al"]
    assert busybox_argv(["ls"], _busybox_only) == ["ls"]
    assert busybox_argv([], _busybox_only) == []


# --- user accounts ------------------------------------------------------------


def _accounts(system="Linux"):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.user_account_operations import (
        UserAccountOperations,
    )

    ops = UserAccountOperations(SimpleNamespace(update_user_access=AsyncMock()))
    ops.system_platform = system
    return ops


def _capture_exec():
    calls = []

    async def fake_exec(*argv, **_kwargs):
        calls.append(list(argv))
        proc = AsyncMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(return_value=(b"", b""))
        return proc

    return calls, fake_exec


def test_useradd_is_never_handed_to_sudo(unprivileged):
    """No useradd grant any more (server ROADMAP 28.24): an agent with its
    root helper sends the signed user_add op; without one the call is not
    elevated and fails as the agent's own."""
    calls, fake_exec = _capture_exec()
    with patch("asyncio.create_subprocess_exec", fake_exec), patch(
        "src.sysmanage_agent.operations.busybox_accounts.shutil.which",
        return_value="/usr/sbin/useradd",
    ), patch.object(ap.platform, "system", return_value="Linux"):
        result = asyncio.run(_accounts().create_host_user({"username": "al"}))
    del result
    assert calls[0][:1] == ["useradd"]


def test_freebsd_pw_goes_through_sudo_when_unprivileged(unprivileged):
    calls, fake_exec = _capture_exec()
    with patch("asyncio.create_subprocess_exec", fake_exec), patch.object(
        ap.platform, "system", return_value="FreeBSD"
    ):
        asyncio.run(_accounts("FreeBSD").create_host_group({"group_name": "ops"}))
    assert calls[0] == ["sudo", "-n", "pw", "groupadd", "ops"]


def test_root_runs_the_account_tool_itself(root):
    calls, fake_exec = _capture_exec()
    with patch("asyncio.create_subprocess_exec", fake_exec), patch(
        "src.sysmanage_agent.operations.busybox_accounts.shutil.which",
        side_effect=_busybox_only,
    ):
        asyncio.run(_accounts().create_host_group({"group_name": "ops"}))
    assert calls[0] == ["addgroup", "ops"]  # Alpine: busybox, no sudo


# --- hostname -------------------------------------------------------------------


def _hostname_calls(system):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import hostname_operations as ho

    calls = []

    async def fake_run(argv, **_kwargs):
        calls.append(list(argv))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch.object(ho, "run_command_async", fake_run), patch.object(
        ho.platform, "system", return_value=system
    ), patch.object(ap.platform, "system", return_value=system):
        asyncio.run(
            ho.HostnameOperations(SimpleNamespace()).change_hostname(
                {"new_hostname": "box"}
            )
        )
    return calls


def test_hostname_as_root_has_no_sudo(root):
    """Alpine and OpenBSD run as root and have no sudo at all."""
    for system in ("Linux", "OpenBSD"):
        assert all(call[0] != "sudo" for call in _hostname_calls(system)), system


def test_hostname_unprivileged_uses_sudo_n(unprivileged):
    calls = _hostname_calls("Linux")
    assert calls[0] == ["sudo", "-n", "hostnamectl", "set-hostname", "box"]
    assert _hostname_calls("NetBSD")[0] == ["sudo", "-n", "hostname", "box"]


# --- clock ------------------------------------------------------------------------


def test_clock_steps_run_through_the_runner(unprivileged):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import clock_resync

    seen = []

    def run(argv):
        seen.append(list(argv))
        return 0, ""

    result = {"method": "chronyc makestep"}
    with patch.object(ap.platform, "system", return_value="Linux"):
        clock_resync._run_steps(  # pylint: disable=protected-access
            [(["chronyc", "makestep"], True)], run, result
        )
    assert seen == [["sudo", "-n", "chronyc", "makestep"]]
    assert result["success"]


def test_clock_is_privileged_with_sudo_and_not_without():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import clock_resync

    with patch.object(clock_resync, "privilege_mode", return_value="sudo"):
        assert clock_resync._privileged("Linux")  # pylint: disable=protected-access
    with patch.object(clock_resync, "privilege_mode", return_value="none"):
        assert not clock_resync._privileged(
            "NetBSD"
        )  # pylint: disable=protected-access
    assert clock_resync._privileged("Windows")  # pylint: disable=protected-access


def test_netbsd_restarts_ntpd_through_its_rc_script():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import clock_resync

    steps = clock_resync._restart_ntpd(
        "NetBSD", None
    )  # pylint: disable=protected-access
    assert steps == [(["/etc/rc.d/ntpd", "restart"], True)]


# --- firewall reads -------------------------------------------------------------


def test_firewall_reads_are_elevated(unprivileged):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import firewall_collector as fc

    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, "", "")

    with patch.object(fc.subprocess, "run", fake_run), patch.object(
        ap.platform, "system", return_value="Linux"
    ):
        collector = fc.FirewallCollector()
        collector._collect_iptables()  # pylint: disable=protected-access
        collector._collect_nftables()  # pylint: disable=protected-access
    assert ["sudo", "-n", "iptables", "-L", "-n"] in seen
    assert ["sudo", "-n", "nft", "list", "ruleset"] in seen
    assert fc._ufw_status_argv() == ["sudo", "-n", "ufw", "status", "verbose"]


def test_bsd_firewall_reads_are_elevated(unprivileged):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import firewall_collector as fc

    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, "", "")

    with patch.object(fc.subprocess, "run", fake_run), patch.object(
        ap.platform, "system", return_value="FreeBSD"
    ):
        collector = fc.FirewallCollector()
        collector._collect_pf()  # pylint: disable=protected-access
        collector._collect_ipfw()  # pylint: disable=protected-access
    assert ["sudo", "-n", "pfctl", "-s", "info"] in seen
    assert ["sudo", "-n", "ipfw", "show"] in seen


# --- BSD service control ----------------------------------------------------------


def test_netbsd_rc_conf_install_is_never_handed_to_sudo(unprivileged, tmp_path):
    """No install grant any more (server ROADMAP 28.24): the root helper's
    rc_conf_set writes rc.conf; without the helper nothing is elevated."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import bsd_service_control as bsc

    rc_conf = tmp_path / "rc.conf"
    rc_conf.write_text("sshd=YES\n", encoding="utf-8")
    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with patch.object(ap.subprocess, "run", fake_run), patch.object(
        ap.platform, "system", return_value="NetBSD"
    ), patch.object(bsc, "_can_write", return_value=False):
        ok, error = bsc.netbsd_set_enabled(
            "ntpd", False, rc_conf=str(rc_conf), rc_d=str(tmp_path)
        )
    assert (ok, error) == (True, "")
    assert seen[0][:3] == ["install", "-m", "0644"] and seen[0][-1] == str(rc_conf)


def test_netbsd_rc_conf_refused_install_is_an_error(unprivileged, tmp_path):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import bsd_service_control as bsc

    def fake_run(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "sudo: a password is required")

    with patch.object(ap.subprocess, "run", fake_run), patch.object(
        ap.platform, "system", return_value="NetBSD"
    ), patch.object(bsc, "_can_write", return_value=False):
        ok, error = bsc.netbsd_set_enabled(
            "ntpd", False, rc_conf=str(tmp_path / "rc.conf"), rc_d=str(tmp_path)
        )
    assert not ok and "password" in error


# --- FreeBSD pkg ---------------------------------------------------------------


def test_freebsd_upgrade_and_refresh_are_elevated(unprivileged):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector

    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, "", "no catalog")

    detector = BSDUpdateDetector.__new__(BSDUpdateDetector)
    detector.available_updates = []
    results = {"updated_packages": [], "failed_packages": []}
    with patch("subprocess.run", fake_run), patch.object(
        ap.platform, "system", return_value="FreeBSD"
    ):
        detector._detect_pkg_updates()  # pylint: disable=protected-access
        detector._apply_pkg_updates(  # pylint: disable=protected-access
            [{"package_name": "curl"}], results
        )
    assert ["sudo", "-n", "pkg", "update", "-q"] in seen
    assert ["sudo", "-n", "pkg", "upgrade", "-y", "curl"] in seen


# --- child hosts ---------------------------------------------------------------


def test_the_listing_shell_elevates_only_where_needed(root):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import child_host_reporter as chr_

    shell = chr_._listing_shell()  # pylint: disable=protected-access
    assert "sudo" not in shell and "&& vmctl status" in shell


def test_the_listing_shell_on_freebsd_asks_sudo_for_vm_list(unprivileged):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import child_host_reporter as chr_

    with patch.object(ap.platform, "system", return_value="FreeBSD"):
        shell = chr_._listing_shell()  # pylint: disable=protected-access
    assert "&& sudo -n vm list" in shell
    assert "&& virsh list --all" in shell  # not granted on FreeBSD: no prefix
