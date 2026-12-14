# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A firewall the agent could not read is "unknown (could not read: why)",
never "no firewall"; macOS reads its Application Firewall (ROADMAP 28.16,
C9-C11)."""

# pylint: disable=missing-function-docstring,protected-access

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from src.sysmanage_agent.operations import firewall_collector as fc

RUN = "src.sysmanage_agent.operations.firewall_collector.subprocess.run"


def _result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _answers(table):
    """subprocess.run double answering by the tool in argv."""

    def run(argv, **_kwargs):
        for tool, answer in table.items():
            if tool in argv:
                if isinstance(answer, BaseException):
                    raise answer
                return answer
        raise FileNotFoundError(argv[0])

    return run


def _collect(system, table):
    collector = fc.FirewallCollector()
    collector.system = system
    with patch(RUN, side_effect=_answers(table)), patch.object(
        collector.bsd_parsers, "get_pf_ports", return_value=([], [], [], [])
    ):
        return collector.collect_firewall_status()


def test_refused_ufw_is_unknown_not_none():
    status = _collect(
        "Linux",
        {"ufw": _result(1, "", "sudo: a password is required")},
    )
    assert status["firewall_name"].startswith("unknown (could not read: ufw:")
    assert "password is required" in status["read_error"]
    assert status["enabled"] is False


def test_nothing_installed_is_still_no_firewall():
    status = _collect("Linux", {})
    assert status["firewall_name"] is None
    assert "read_error" not in status


def test_sudo_command_not_found_is_no_firewalld_not_a_disabled_one():
    collector = fc.FirewallCollector()
    with patch(
        RUN, return_value=_result(1, "", "sudo: firewall-cmd: command not found")
    ):
        assert collector._collect_firewalld() is None
    assert collector._read_errors == []


def test_refused_firewalld_is_a_read_error():
    collector = fc.FirewallCollector()
    with patch(RUN, return_value=_result(1, "", "sudo: a terminal is required")):
        assert collector._collect_firewalld() is None
    assert collector._read_errors and "firewalld" in collector._read_errors[0]


def test_stopped_firewalld_is_still_disabled():
    collector = fc.FirewallCollector()
    with patch(RUN, return_value=_result(252, "not running\n")):
        status = collector._collect_firewalld()
    assert status["firewall_name"] == "firewalld"
    assert status["enabled"] is False


def test_unloaded_pf_on_freebsd_is_no_firewall():
    status = _collect(
        "FreeBSD",
        {"pfctl": _result(1, "", "pfctl: /dev/pf: No such file or directory")},
    )
    assert status["firewall_name"] is None


def test_refused_pf_on_netbsd_is_unknown():
    status = _collect(
        "NetBSD",
        {
            "npfctl": _result(1, "", "npfctl: open('/dev/npf'): Permission denied"),
            "pfctl": _result(1, "", "pfctl: /dev/pf: No such file or directory"),
        },
    )
    assert status["firewall_name"].startswith("unknown (could not read: npf:")


def test_timeout_is_a_read_error():
    status = _collect("Linux", {"ufw": subprocess.TimeoutExpired("ufw", 5)})
    assert "ufw: timed out" in status["read_error"]


def test_long_reason_fits_the_server_column():
    collector = fc.FirewallCollector()
    collector._read_errors = ["x" * 400]
    assert len(collector._unreadable_status()["firewall_name"]) == 255


_APP_ON = _result(0, "Firewall is enabled. (State = 1)\n")
_APP_OFF = _result(0, "Firewall is disabled. (State = 0)\n")
_PF_ON = _result(0, "Status: Enabled for 0 days\n")
_PF_OFF = _result(0, "Status: Disabled\n")


def test_macos_application_firewall_on_pf_off():
    status = _collect("Darwin", {fc.SOCKETFILTERFW: _APP_ON, "pfctl": _PF_OFF})
    assert status["firewall_name"] == fc.MACOS_APP_FIREWALL
    assert status["enabled"] is True


def test_macos_both_on():
    status = _collect("Darwin", {fc.SOCKETFILTERFW: _APP_ON, "pfctl": _PF_ON})
    assert status["firewall_name"] == f"{fc.MACOS_APP_FIREWALL} + pf (Packet Filter)"
    assert status["enabled"] is True


def test_macos_pf_only():
    status = _collect("Darwin", {fc.SOCKETFILTERFW: _APP_OFF, "pfctl": _PF_ON})
    assert status["firewall_name"] == "pf (Packet Filter)"
    assert status["enabled"] is True


def test_macos_both_off_names_the_application_firewall():
    status = _collect("Darwin", {fc.SOCKETFILTERFW: _APP_OFF, "pfctl": _PF_OFF})
    assert status["firewall_name"] == fc.MACOS_APP_FIREWALL
    assert status["enabled"] is False


def test_macos_block_all_state_is_enabled():
    answer = _result(
        0, "Firewall is blocking all non-essential connections. (State = 2)"
    )
    status = _collect("Darwin", {fc.SOCKETFILTERFW: answer, "pfctl": _PF_OFF})
    assert status["enabled"] is True


def test_macos_nothing_readable_is_unknown():
    status = _collect(
        "Darwin",
        {
            fc.SOCKETFILTERFW: _result(1, "", "socketfilterfw: must be root"),
            "pfctl": _result(1, "", "pfctl: /dev/pf: Permission denied"),
        },
    )
    assert status["firewall_name"].startswith("unknown (could not read:")
    assert "socketfilterfw" in status["read_error"]
    assert "pf:" in status["read_error"]
