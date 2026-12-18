# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Service control and status on every service manager (ROADMAP 28.16,
G-11 Windows restart, G-12 status off systemd)."""

# pylint: disable=missing-function-docstring,protected-access

from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.core import service_manager
from src.sysmanage_agent.core.agent_utils import MessageProcessor

BSD = "src.sysmanage_agent.core.bsd_service_control.bsd_system"


def _result(returncode=0, stdout="", stderr=""):
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _only(*names):
    def which(name):
        return f"/usr/bin/{name}" if name in names else None

    return which


class Recorder:
    """An async runner answering from a list, recording each argv."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    async def __call__(self, argv, timeout=None):
        self.calls.append(list(argv))
        return self.answers.pop(0)


async def _no_sleep(_seconds):
    return None


# ----------------------------------------------------------------------
# control
# ----------------------------------------------------------------------


def test_windows_restart_argv_is_the_start_not_a_stop():
    with patch("shutil.which", side_effect=_only("sc.exe")):
        assert service_manager.build_control_cmd("restart", "Svc") == [
            "/usr/bin/sc.exe",
            "start",
            "Svc",
        ]
        assert service_manager.is_windows_restart("restart")
        assert not service_manager.is_windows_restart("stop")


def test_systemd_restart_is_not_the_windows_dance():
    with patch("shutil.which", side_effect=_only("systemctl", "sc.exe")):
        assert not service_manager.is_windows_restart("restart")


@pytest.mark.asyncio
async def test_windows_restart_stops_waits_then_starts():
    runner = Recorder(
        [
            _result(0, "STATE : 3  STOP_PENDING"),
            _result(0, "STATE              : 3  STOP_PENDING"),
            _result(0, "STATE              : 1  STOPPED"),
            _result(0, "STATE              : 2  START_PENDING"),
        ]
    )
    ok, error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, sleep=_no_sleep
    )
    assert (ok, error) == (True, "")
    assert [call[1] for call in runner.calls] == ["stop", "query", "query", "start"]


@pytest.mark.asyncio
async def test_windows_restart_of_a_stopped_service_starts_it():
    runner = Recorder(
        [
            _result(1062, "[SC] ControlService FAILED 1062"),
            _result(0, "STATE : 1  STOPPED"),
            _result(0, ""),
        ]
    )
    ok, _error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, sleep=_no_sleep
    )
    assert ok


@pytest.mark.asyncio
async def test_windows_restart_reports_a_failed_stop():
    runner = Recorder([_result(5, "[SC] OpenService FAILED 5: Access is denied.")])
    ok, error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, sleep=_no_sleep
    )
    assert not ok
    assert "Access is denied" in error
    assert len(runner.calls) == 1  # never started


@pytest.mark.asyncio
async def test_windows_restart_reports_a_service_that_never_stops():
    runner = Recorder([_result(0)] + [_result(0, "STATE : 3  STOP_PENDING")] * 3)
    ok, error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, wait_seconds=3, sleep=_no_sleep
    )
    assert not ok
    assert "Svc" in error and "3" in error
    assert all(call[1] != "start" for call in runner.calls)


@pytest.mark.asyncio
async def test_windows_restart_reports_a_failed_start():
    runner = Recorder(
        [
            _result(0),
            _result(0, "STATE : 1  STOPPED"),
            _result(1053, "", "[SC] StartService FAILED 1053"),
        ]
    )
    ok, error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, sleep=_no_sleep
    )
    assert not ok
    assert "1053" in error


@pytest.mark.asyncio
async def test_windows_restart_already_running_after_start_is_success():
    runner = Recorder([_result(0), _result(0, "STATE : 1  STOPPED"), _result(1056)])
    ok, _error = await service_manager.windows_restart(
        "sc.exe", "Svc", runner, sleep=_no_sleep
    )
    assert ok


@pytest.mark.asyncio
async def test_processor_windows_restart_runs_stop_and_start():
    processor = MessageProcessor(Mock(), Mock())
    runner = Recorder([_result(0), _result(0, "STATE : 1  STOPPED"), _result(0)])
    with patch("shutil.which", side_effect=_only("sc.exe")), patch(
        BSD, return_value=None
    ), patch(
        "src.sysmanage_agent.core.agent_utils.run_command_async", new=runner
    ), patch(
        "src.sysmanage_agent.core.service_manager.asyncio.sleep", side_effect=_no_sleep
    ):
        result = await processor._process_service_control_action("restart", "Svc")
    assert result["success"] is True
    assert [call[1] for call in runner.calls] == ["stop", "query", "start"]


@pytest.mark.asyncio
async def test_processor_windows_restart_failure_is_reported():
    processor = MessageProcessor(Mock(), Mock())
    runner = Recorder([_result(5, "Access is denied.")])
    with patch("shutil.which", side_effect=_only("sc.exe")), patch(
        BSD, return_value=None
    ), patch("src.sysmanage_agent.core.agent_utils.run_command_async", new=runner):
        result = await processor._process_service_control_action("restart", "Svc")
    assert result == {"success": False, "error": "Access is denied."}


# ----------------------------------------------------------------------
# status
# ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "tools,expected",
    [
        (("systemctl",), ["/usr/bin/systemctl", "is-active", "--", "nginx"]),
        (("rc-service", "rc-update"), ["/usr/bin/rc-service", "nginx", "status"]),
        (("launchctl",), ["/usr/bin/launchctl", "print", "system/nginx"]),
        (("sc.exe",), ["/usr/bin/sc.exe", "query", "nginx"]),
    ],
)
def test_status_argv_per_manager(tools, expected):
    with patch("shutil.which", side_effect=_only(*tools)), patch(
        BSD, return_value=None
    ):
        assert service_manager.status_argv("nginx")[1] == expected


@pytest.mark.parametrize(
    "system,expected",
    [
        ("OpenBSD", ["rcctl", "check", "ntpd"]),
        ("FreeBSD", ["service", "ntpd", "onestatus"]),
        ("NetBSD", ["/etc/rc.d/ntpd", "onestatus"]),
    ],
)
def test_status_argv_on_the_bsds(system, expected):
    with patch(BSD, return_value=system), patch(
        "src.sysmanage_agent.core.bsd_service_control.tool", side_effect=lambda n: n
    ):
        assert service_manager.status_argv("ntpd")[1] == expected


def test_status_argv_none_without_a_manager():
    with patch("shutil.which", return_value=None), patch(BSD, return_value=None):
        assert service_manager.status_argv("nginx") is None


@pytest.mark.parametrize(
    "kind,result,status,active",
    [
        ("systemd", _result(0, "active\n"), "active", True),
        ("systemd", _result(3, "inactive\n"), "inactive", False),
        ("openrc", _result(0, " * status: started"), "active", True),
        ("openrc", _result(3, " * status: stopped"), "inactive", False),
        ("openrc", _result(32, " * status: crashed"), "failed", False),
        ("launchd", _result(0, "system/x = {\n\tstate = running\n}"), "active", True),
        ("launchd", _result(0, "\tstate = not running\n"), "inactive", False),
        ("sc", _result(0, "        STATE              : 4  RUNNING "), "active", True),
        (
            "sc",
            _result(1, "        STATE              : 1  STOPPED "),
            "inactive",
            False,
        ),
        ("sc", _result(0, "STATE : 2  START_PENDING"), "activating", False),
        ("rc", _result(0, "ntpd is running as pid 812."), "active", True),
        ("rc", _result(1, "ntpd is not running."), "inactive", False),
        ("rcctl", _result(0, "ntpd(ok)"), "active", True),
        ("rcctl", _result(1, "ntpd(failed)"), "inactive", False),
    ],
)
def test_parse_status(kind, result, status, active):
    parsed = service_manager.parse_status(kind, result)
    assert parsed == {"success": True, "status": status, "active": active}


@pytest.mark.parametrize(
    "kind,result",
    [
        ("launchd", _result(113, "", "Could not find service")),
        ("sc", _result(1060, "[SC] EnumQueryServicesStatus:OpenService FAILED 1060")),
        ("openrc", _result(1, "", " * rc-service: service `x' does not exist")),
        ("rc", _result(1, "", "x does not exist in /etc/rc.d")),
        ("rcctl", _result(2, "", "rcctl: service x does not exist")),
    ],
)
def test_parse_status_unknown_service_is_an_error(kind, result):
    parsed = service_manager.parse_status(kind, result)
    assert parsed["success"] is False
    assert parsed["status"] == "unknown"
    assert parsed["error"]


@pytest.mark.asyncio
async def test_service_status_rejects_a_bad_bsd_name():
    with patch(BSD, return_value="NetBSD"):
        result = await service_manager.service_status("../../bin/sh", Recorder([]))
    assert result["success"] is False


@pytest.mark.asyncio
async def test_service_status_without_a_manager():
    with patch("shutil.which", return_value=None), patch(BSD, return_value=None):
        result = await service_manager.service_status("nginx", Recorder([]))
    assert result["success"] is False


@pytest.mark.asyncio
async def test_processor_status_on_openrc():
    processor = MessageProcessor(Mock(), Mock())
    runner = Recorder([_result(0, " * status: started")])
    with patch("shutil.which", side_effect=_only("rc-service", "rc-update")), patch(
        BSD, return_value=None
    ), patch("src.sysmanage_agent.core.agent_utils.run_command_async", new=runner):
        result = await processor._detect_single_service_status("sshd")
    assert result == {"success": True, "status": "active", "active": True}
    assert runner.calls == [["/usr/bin/rc-service", "sshd", "status"]]


@pytest.mark.asyncio
async def test_processor_status_error_is_returned():
    processor = MessageProcessor(Mock(), Mock())
    runner = Recorder([_result(1060, "FAILED 1060")])
    with patch("shutil.which", side_effect=_only("sc.exe")), patch(
        BSD, return_value=None
    ), patch("src.sysmanage_agent.core.agent_utils.run_command_async", new=runner):
        result = await processor._detect_single_service_status("Nope")
    assert result["success"] is False


@pytest.mark.parametrize(
    "text, state",
    [
        ("gui/501/x = {\n\tstate = running\n\tpid = 7\n}\n", "running"),
        ("\tstate   =   not running  \n\tstate = running\n", "not running"),
        ("\tstatex = running\n", None),
        ("\tlast exit = 0\n", None),
        ("", None),
    ],
)
def test_launchd_state(text, state):
    assert service_manager.launchd_state(text) == state


def test_launchd_state_stays_linear_on_a_long_line():
    assert service_manager.launchd_state("state =" + " " * 100_000 + "x") == "x"
