# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The one privileged-command runner (``core.agent_privileges.elevate``) and
the honest privilege report (ROADMAP 28.16).

Root builds (Alpine, OpenBSD, macOS .pkg) and Windows must never get a
``sudo`` prefix -- they have no sudo, and "sudo: not found" failed work the
agent could do itself.  Unprivileged builds get ``sudo -n`` (``doas -n`` on
OpenBSD) only for a program on the allowlist, and nothing when sudo is not
installed."""

import asyncio
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import agent_privileges as ap
from src.sysmanage_agent.core import capability_probes
from src.sysmanage_agent.core.capabilities import build_capability_report

WHICH = "src.sysmanage_agent.core.agent_privileges.shutil.which"


def _as(euid, sudo="/usr/bin/sudo", system="Linux"):
    """Patch the process to a given euid, sudo location and OS."""
    return (
        patch.object(ap.os, "geteuid", create=True, return_value=euid),
        patch(
            WHICH, side_effect=lambda name: sudo if name in ("sudo", "doas") else None
        ),
        patch.object(ap.platform, "system", return_value=system),
    )


def _run(context, func, *args, **kwargs):
    euid, which, system = context
    with euid, which, system:
        return func(*args, **kwargs)


# --- elevate ----------------------------------------------------------------


def test_root_never_gets_a_prefix():
    assert _run(_as(0), ap.elevate, ["userdel", "bob"]) == ["userdel", "bob"]
    assert _run(_as(0), ap.elevate_shell, "apt-get update") == "apt-get update"


def test_windows_never_gets_a_prefix():
    with patch.object(ap.os, "geteuid", None, create=True):
        assert ap.elevate(["shutdown", "/r"]) == ["shutdown", "/r"]
        assert ap.is_root()


def test_unprivileged_allowlisted_tool_gets_sudo_n():
    assert _run(_as(1001), ap.elevate, ["userdel", "bob"]) == [
        "sudo", "-n", "userdel", "bob"
    ]  # fmt: skip


def test_unprivileged_tool_off_the_allowlist_runs_as_is():
    assert _run(_as(1001), ap.elevate, ["ls", "/"]) == ["ls", "/"]


def test_an_absolute_path_is_matched_by_its_name():
    argv = ["/usr/sbin/userdel", "bob"]
    assert _run(_as(1001), ap.elevate, argv) == ["sudo", "-n", *argv]


def test_no_sudo_installed_runs_as_is():
    """NetBSD without pkgsrc sudo: the tool's own error, not 'sudo: not found'."""
    assert _run(_as(1001, sudo=None), ap.elevate, ["userdel", "x"]) == ["userdel", "x"]


def test_openbsd_uses_doas():
    result = _run(_as(1001, system="OpenBSD"), ap.elevate, ["pkg_add", "curl"])
    assert result == ["doas", "-n", "pkg_add", "curl"]


def test_openbsd_doas_gets_the_path_its_rule_names():
    """doas matches ``cmd`` against the word as written: a bare ``pkg_check``
    never matched ``cmd /usr/sbin/pkg_check`` (28.3 lab, OpenBSD 8.0,
    2026-12-18), nor ``vmctl`` or ``pfctl`` theirs."""
    for argv, path in (
        (["pkg_check", "-I", "-n", "-x"], "/usr/sbin/pkg_check"),
        (["vmctl", "status"], "/usr/sbin/vmctl"),
        (["pfctl", "-s", "info"], "/sbin/pfctl"),
    ):
        result = _run(_as(1001, system="OpenBSD"), ap.elevate, argv)
        assert result == ["doas", "-n", path, *argv[1:]]
    # A path stays as written; Linux's sudo keeps the bare name.
    argv = ["/sbin/pfctl", "-s", "info"]
    assert _run(_as(1001, system="OpenBSD"), ap.elevate, argv) == ["doas", "-n", *argv]
    assert _run(_as(1001), ap.elevate, ["userdel", "x"])[2] == "userdel"


def test_openbsd_doas_shell_string_gets_the_path_too():
    """child_host_reporter's ``vmctl status`` went to doas as a shell
    string, bare, and doas refused it (28.3 lab, 2026-12-18)."""
    result = _run(_as(1001, system="OpenBSD"), ap.elevate_shell, "vmctl status")
    assert result == "doas -n /usr/sbin/vmctl status"


def test_the_allowlist_is_per_os():
    """``sysctl -w`` is granted on Linux; a FreeBSD sysctl read must not be
    sent to a sudo that would refuse it."""
    argv = ["sysctl", "-n", "kern.ostype"]
    assert _run(_as(1001, system="FreeBSD"), ap.elevate, argv) == argv
    assert _run(_as(1001, system="Linux"), ap.elevate, argv)[:2] == ["sudo", "-n"]
    assert (
        _run(_as(1001, system="FreeBSD"), ap.elevate, ["pw", "useradd", "x"])[0]
        == "sudo"
    )


def test_the_system_argument_overrides_the_host():
    result = _run(_as(1001), ap.elevate, ["pkg_add", "x"], system="OpenBSD")
    assert result[:2] == ["doas", "-n"]


def test_netbsd_rc_scripts_are_matched():
    argv = ["/etc/rc.d/sshd", "restart"]
    assert _run(_as(1001, system="NetBSD"), ap.elevate, argv) == ["sudo", "-n", *argv]


def test_leading_environment_words_are_skipped_for_the_name():
    assert ap.command_tool(["PAGER=cat", "/usr/sbin/pkg", "update"]) == "pkg"
    assert ap.command_tool([]) == ""


def test_elevate_shell_prefixes_only_the_first_command():
    command = "apt-get install -y 'a b'"
    assert _run(_as(1001), ap.elevate_shell, command) == "sudo -n " + command
    assert _run(_as(1001), ap.elevate_shell, "echo hi") == "echo hi"


def test_elevate_shell_survives_unbalanced_quotes():
    assert _run(_as(1001), ap.elevate_shell, "apt-get 'x").startswith("sudo -n ")


def test_escalate_service_cmd_is_elevate():
    assert (
        _run(_as(1001), ap.escalate_service_cmd, ["systemctl", "start", "x"])[0]
        == "sudo"
    )
    assert _run(_as(1001), ap.escalate_service_cmd, ["sc.exe", "start", "x"]) == [
        "sc.exe", "start", "x"
    ]  # fmt: skip


def test_run_privileged_runs_the_elevated_argv():
    euid, which, system = _as(1001)
    with euid, which, system, patch.object(ap.subprocess, "run") as run:
        ap.run_privileged(["kill", "-s", "TERM", "42"], capture_output=True)
    argv = run.call_args.args[0]
    assert argv == ["sudo", "-n", "kill", "-s", "TERM", "42"]
    assert run.call_args.kwargs == {"capture_output": True, "check": False}


def test_run_privileged_async_goes_through_run_command_async():
    calls = []

    async def fake(argv, **kwargs):
        calls.append((argv, kwargs))
        return "done"

    euid, which, system = _as(0)
    with euid, which, system, patch(
        "src.sysmanage_agent.core.async_utils.run_command_async", fake
    ):
        result = asyncio.run(ap.run_privileged_async(["hostname", "h"], timeout=5))
    assert result == "done"
    assert calls == [(["hostname", "h"], {"timeout": 5})]


# --- privilege mode / report ---------------------------------------------------


def _mode(euid, sudo="/usr/bin/sudo", user="sysmanage-agent", grants=True):
    ap._reset_priv_cache_for_tests()  # pylint: disable=protected-access
    pwd_entry = type("P", (), {"pw_name": user})()
    euid_patch, which_patch, system_patch = _as(euid, sudo=sudo)
    with euid_patch, which_patch, system_patch, patch.object(
        ap.sys, "platform", "linux"
    ), patch.dict(
        # A stand-in pwd module: the real one does not exist on Windows CI.
        sys.modules,
        {"pwd": SimpleNamespace(getpwuid=lambda _uid: pwd_entry)},
    ), patch.object(
        ap, "_check_sudoers_privileges", return_value=grants
    ):
        return ap.privilege_mode(), ap.is_running_privileged(), ap.privilege_report()


def test_root_reports_root():
    mode, privileged, report = _mode(0)
    assert (mode, privileged) == ("root", True)
    assert report == {"mode": "root", "root": True, "escalation": None}


def test_unprivileged_with_working_sudo_reports_sudo():
    mode, privileged, report = _mode(1001)
    assert (mode, privileged) == ("sudo", True)
    assert report == {"mode": "sudo", "root": False, "escalation": "sudo"}


def test_unprivileged_without_sudo_installed_reports_none():
    """NetBSD with no sudo: the sudoers file may be on disk, nothing can use it."""
    mode, privileged, _report = _mode(1001, sudo=None)
    assert (mode, privileged) == ("none", False)


def test_unprivileged_without_grants_reports_none():
    assert _mode(1001, grants=False)[:2] == ("none", False)


def test_another_user_reports_none():
    assert _mode(1000, user="desktop")[:2] == ("none", False)


def test_the_mode_is_cached_until_reset():
    ap._reset_priv_cache_for_tests()  # pylint: disable=protected-access
    with patch.object(ap, "_compute_privilege_mode", return_value="root") as compute:
        assert ap.privilege_mode() == "root"
        assert ap.privilege_mode() == "root"
    assert compute.call_count == 1
    ap._reset_priv_cache_for_tests()  # pylint: disable=protected-access


# --- capability report ---------------------------------------------------------


def test_no_privilege_suppresses_root_only_commands():
    handlers = {"change_hostname": 1, "create_host_user": 1, "get_system_info": 1}
    suppressed = capability_probes.detect_suppressed(
        handlers, system="Linux", which=lambda _n: "/x", distro_ids=(), privilege="none"
    )
    assert suppressed["change_hostname"] == "not_privileged"
    assert suppressed["create_host_user"] == "not_privileged"
    assert "get_system_info" not in suppressed


@pytest.mark.parametrize("mode", ["root", "sudo", None])
def test_a_privileged_agent_keeps_them(mode):
    suppressed = capability_probes.detect_suppressed(
        {"change_hostname": 1}, system="Linux", which=lambda _n: "/x", distro_ids=(),
        privilege=mode,
    )  # fmt: skip
    assert "change_hostname" not in suppressed


def test_the_report_carries_the_privilege_section():
    report = build_capability_report(
        {"change_hostname": 1, "get_system_info": 1},
        {"change_hostname": "not_privileged"},
        privilege={"mode": "none", "root": False, "escalation": None},
    )
    assert report["privilege"]["mode"] == "none"
    assert report["unavailable"]["hostname"] == "not_privileged"
    assert "change_hostname" not in report["commands"]


def test_the_report_without_privilege_has_no_section():
    assert "privilege" not in build_capability_report({"get_system_info": 1})


def test_kill_falls_back_to_sudo_for_another_users_process():
    """kill_process: AccessDenied from psutil -> ``sudo -n kill``."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.collection import process_collection as pc

    completed = subprocess.CompletedProcess([], 0, "", "")
    euid, which, system = _as(1001)
    with euid, which, system, patch.object(
        ap.subprocess, "run", return_value=completed
    ) as run:
        assert pc._signal_privileged(
            4242, force=True
        )  # pylint: disable=protected-access
        assert run.call_args.args[0] == ["sudo", "-n", "kill", "-s", "KILL", "4242"]
        assert not pc._signal_privileged(
            1, force=False
        )  # pylint: disable=protected-access
    euid, which, system = _as(0)
    with euid, which, system:
        assert not pc._signal_privileged(
            4242, force=False
        )  # pylint: disable=protected-access
