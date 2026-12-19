# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Service control and service status for every service manager.

Until ROADMAP 28.16 the status check knew only ``systemctl is-active``, so on
Alpine, the BSDs, macOS and Windows every service read "systemctl not found"
(G-12), and a Windows ``restart`` ran ``sc stop`` alone and reported success
-- the service was left stopped (G-11).

* systemd: ``systemctl <action> <svc>`` / ``systemctl is-active <svc>``.
* OpenRC (Alpine): ``rc-service <svc> <action>``, ``rc-update add|del`` for
  enable/disable, ``rc-service <svc> status``.
* launchd (macOS): ``launchctl kickstart|enable|disable system/<svc>``,
  ``launchctl print system/<svc>``.
* Windows SCM: ``sc start|stop|config``; a restart is a stop, a wait for
  STOPPED, then a start, and reports what the start said; ``sc query``.
* FreeBSD / OpenBSD / NetBSD: control in ``bsd_service_control``; status
  here: ``service <svc> onestatus``, ``rcctl check <svc>``,
  ``/etc/rc.d/<svc> onestatus`` (``one`` so a service that is not enabled
  in rc.conf still answers).

Status reads need no root, so they are never elevated; control commands go
through the privileged runner in the caller.  ``runner`` is
``async_utils.run_command_async`` (or a test double) everywhere here.
"""

import asyncio
import posixpath
import re
import shutil
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from src.i18n import N_, _
from src.sysmanage_agent.core import bsd_service_control

Runner = Callable[..., Awaitable[Any]]

# sc.exe exits with the Win32 error code.
_SC_NOT_ACTIVE = 1062  # ERROR_SERVICE_NOT_ACTIVE: a stop of a stopped service
_SC_ALREADY_RUNNING = 1056  # ERROR_SERVICE_ALREADY_RUNNING
# How long a Windows restart waits for the service to reach STOPPED.
WINDOWS_STOP_WAIT_SECONDS = 30
_SC_STATE = re.compile(r"STATE\s*+:\s*+\d++\s++(\w+)")
_OPENRC_STATE = re.compile(r"status:\s*+(\w+)")

# What a service name may be, per manager (28.2).  The name comes from the
# server and lands in a root command: ``systemctl enable /abs/x.service``
# enabled an arbitrary unit FILE, ``-...`` would be an option, and a ``/``
# in ``system/<svc>`` (launchd) or an rc script name is a path.  Never a
# leading ``-`` or ``.``, never a ``/``.
#   systemd: the unit name grammar (letters, digits, ``: _ . @ -`` and the
#            ``\x2d`` escapes ``systemd-escape`` writes).
#   OpenRC:  an /etc/init.d script name.
#   launchd: a reverse-DNS label (com.example.daemon).
#   sc:      a Windows service key name (``MSSQL$SQLEXPRESS``); no ``=``,
#            which sc reads as an option (``start=``).
_SERVICE_NAMES = {
    "systemd": re.compile(r"\A[A-Za-z0-9:_@\\][A-Za-z0-9:_.@\\-]{0,254}\Z"),
    "openrc": re.compile(r"\A[A-Za-z0-9_@][A-Za-z0-9_.@+-]{0,254}\Z"),
    # re.ASCII: \w is A-Za-z0-9_ only (Unicode letters and digits otherwise).
    "launchd": re.compile(r"\A\w[A-Za-z0-9_.-]{0,254}\Z", re.ASCII),
    "sc": re.compile(r"\A[A-Za-z0-9_$#@{}()][A-Za-z0-9 _.$#@{}()+-]{0,255}\Z"),
}
_INVALID_SERVICE = N_("Invalid service name: %s")
CONTROL_ACTIONS = ("start", "stop", "restart", "enable", "disable")
# One service_control request names at most this many services: each runs
# a root command with up to a minute's timeout, one after another (28.2).
MAX_SERVICES = 50


def service_list_ok(services: Any) -> bool:
    """A non-empty list of at most MAX_SERVICES strings."""
    return (
        isinstance(services, list)
        and 0 < len(services) <= MAX_SERVICES
        and all(isinstance(service, str) for service in services)
    )


class InvalidServiceName(ValueError):
    """A service name the service manager could read as something else."""


def valid_service_name(kind: str, service: Any) -> bool:
    """Is ``service`` a plain service name for manager ``kind``?"""
    pattern = _SERVICE_NAMES.get(kind)
    return (
        pattern is not None
        and isinstance(service, str)
        and bool(pattern.match(service))
        and ".." not in service
    )


def service_names_ok(services: Any) -> bool:
    """Every name is one this host's service manager reads as a service:
    the whole ``service_control`` list is checked before the first action,
    so one bad name never leaves the others half-done (28.2).  With no
    service manager every action fails on its own anyway."""
    if not isinstance(services, list):
        return False
    if bsd_service_control.bsd_system():
        return all(bsd_service_control.valid_service(name) for name in services)
    manager = detect_manager()
    if manager is None:
        return True
    return all(valid_service_name(manager[0], name) for name in services)


# Each manager's words, in systemd's (what the server already shows).
_OPENRC_WORDS = {"started": "active", "stopped": "inactive", "crashed": "failed"}
_SC_WORDS = {
    "RUNNING": "active",
    "STOPPED": "inactive",
    "START_PENDING": "activating",
    "STOP_PENDING": "deactivating",
    "PAUSED": "inactive",
}


def detect_manager() -> Optional[Tuple[str, Any]]:
    """``(kind, tool)`` of the first service manager on PATH, or None.

    Order: systemctl, OpenRC (rc-service AND rc-update), launchctl, sc.exe.
    The BSDs never reach here: ``bsd_service_control`` handles them."""
    systemctl = shutil.which("systemctl")
    if systemctl:
        return "systemd", systemctl
    rc_service = shutil.which("rc-service")
    rc_update = shutil.which("rc-update")
    if rc_service and rc_update:
        return "openrc", (rc_service, rc_update)
    launchctl = shutil.which("launchctl")
    if launchctl:
        return "launchd", launchctl
    sc_path = shutil.which("sc.exe") or shutil.which("sc")
    if sc_path:
        return "sc", sc_path
    return None


def build_control_cmd(action: str, service: str) -> Optional[List[str]]:
    """argv for one action on one service, or None when no manager exists.

    A Windows ``restart`` is not one command (see ``windows_restart``): the
    argv given for it is the start, which the caller runs only after the
    stop has finished."""
    manager = detect_manager()
    if manager is None:
        return None
    kind, tool = manager
    if action not in CONTROL_ACTIONS or not valid_service_name(kind, service):
        raise InvalidServiceName(_(_INVALID_SERVICE) % service)
    if kind == "systemd":
        # ``--``: whatever follows is a unit, never an option.
        return [tool, action, "--", service]
    if kind == "openrc":
        rc_service, rc_update = tool
        if action in ("enable", "disable"):
            return [rc_update, "add" if action == "enable" else "del", service,
                    "default"]  # fmt: skip
        return [rc_service, service, action]
    if kind == "launchd":
        # Service names on macOS are reverse-DNS (com.sysmanage.agent);
        # this form covers the system daemons in /Library/LaunchDaemons.
        mapping = {
            "start": ["start", service],
            "stop": ["stop", service],
            "restart": ["kickstart", "-k", f"system/{service}"],
            "enable": ["enable", f"system/{service}"],
            "disable": ["disable", f"system/{service}"],
        }
        return [tool] + mapping[action]
    mapping = {
        "start": ["start", service],
        "stop": ["stop", service],
        "restart": ["start", service],
        "enable": ["config", service, "start=", "auto"],
        "disable": ["config", service, "start=", "disabled"],
    }
    return [tool] + mapping[action]


def is_windows_restart(action: str) -> bool:
    """Whether ``action`` on this host is the multi-step Windows restart."""
    manager = detect_manager()
    return action == "restart" and manager is not None and manager[0] == "sc"


def _output(result: Any) -> str:
    return (
        (result.stderr or "").strip()
        or (result.stdout or "").strip()
        or _("Unknown error")
    )


def windows_state(text: str) -> str:
    """``RUNNING`` / ``STOPPED`` / ... from ``sc query``; "" when absent."""
    match = _SC_STATE.search(text or "")
    return match.group(1).upper() if match else ""


async def windows_restart(
    sc_path: str,
    service: str,
    runner: Runner,
    wait_seconds: int = WINDOWS_STOP_WAIT_SECONDS,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> Tuple[bool, str]:
    """Stop, wait for STOPPED, start: ``(ok, error)`` of the real outcome.

    A service that was not running is simply started (a restart of a stopped
    service starts it, as systemd's does)."""
    stop = await runner([sc_path, "stop", service], timeout=30.0)
    if stop.returncode not in (0, _SC_NOT_ACTIVE):
        return False, _output(stop)
    for _attempt in range(max(1, wait_seconds)):
        query = await runner([sc_path, "query", service], timeout=10.0)
        if windows_state(query.stdout) == "STOPPED":
            break
        await sleep(1.0)
    else:
        return False, _(
            "Service %(service)s did not stop within %(seconds)d seconds"
        ) % {"service": service, "seconds": wait_seconds}
    start = await runner([sc_path, "start", service], timeout=30.0)
    if start.returncode in (0, _SC_ALREADY_RUNNING):
        return True, ""
    return False, _output(start)


# ----------------------------------------------------------------------
# status
# ----------------------------------------------------------------------


def _status(word: str, active: bool) -> Dict[str, Any]:
    return {"success": True, "status": word, "active": active}


def _status_error(error: str) -> Dict[str, Any]:
    return {"success": False, "status": "unknown", "error": error}


def status_argv(service: str) -> Optional[Tuple[str, List[str]]]:
    """``(kind, argv)`` that reads ``service``'s state here, or None when
    this host has no service manager the agent knows."""
    bsd = bsd_service_control.bsd_system()
    if bsd == "OpenBSD":
        return "rcctl", [bsd_service_control.tool("rcctl"), "check", service]
    if bsd == "FreeBSD":
        return "rc", [bsd_service_control.tool("service"), service, "onestatus"]
    if bsd == "NetBSD":
        script = posixpath.join(bsd_service_control.NETBSD_RC_D, service)
        return "rc", [script, "onestatus"]
    manager = detect_manager()
    if manager is None:
        return None
    kind, tool = manager
    if not valid_service_name(kind, service):
        return None
    if kind == "systemd":
        return kind, [tool, "is-active", "--", service]
    if kind == "openrc":
        return kind, [tool[0], service, "status"]
    if kind == "launchd":
        return kind, [tool, "print", f"system/{service}"]
    return kind, [tool, "query", service]


def _combined(result: Any) -> str:
    """stdout and stderr of one read, joined."""
    return f"{result.stdout or ''}\n{result.stderr or ''}"


def _parse_systemd(result: Any) -> Dict[str, Any]:
    word = (result.stdout or "").strip() or "unknown"
    return _status(word, word == "active")


def _parse_openrc(result: Any) -> Dict[str, Any]:
    match = _OPENRC_STATE.search(_combined(result))
    if not match:
        return _status_error(_output(result))
    word = _OPENRC_WORDS.get(match.group(1).lower(), match.group(1).lower())
    return _status(word, word == "active")


def launchd_state(text: str) -> Optional[str]:
    """The value of the first ``state = <value>`` line of ``launchctl
    print`` output, or None.  Line by line, not a regex: ``(.+?)\\s*$``
    backtracks super-linearly on a long run of blanks."""
    for line in text.split("\n"):
        key, equals, value = line.partition("=")
        if equals and key.strip() == "state" and value:
            return value.strip()
    return None


def _parse_launchd(result: Any) -> Dict[str, Any]:
    if result.returncode != 0:
        return _status_error(_output(result))
    state = launchd_state(result.stdout or "")
    running = state is not None and state.lower() == "running"
    return _status("active" if running else "inactive", running)


def _parse_sc(result: Any) -> Dict[str, Any]:
    state = windows_state(result.stdout)
    if not state:
        return _status_error(_output(result))
    word = _SC_WORDS.get(state, state.lower())
    return _status(word, word == "active")


def _parse_rc(result: Any) -> Dict[str, Any]:
    # rc.d (FreeBSD / NetBSD onestatus) and rcctl check: 0 means running.
    if result.returncode == 0:
        return _status("active", True)
    out = _combined(result)
    if "not running" in out or "(failed)" in out:
        return _status("inactive", False)
    return _status_error(_output(result))


_STATUS_PARSERS = {
    "systemd": _parse_systemd,
    "openrc": _parse_openrc,
    "launchd": _parse_launchd,
    "sc": _parse_sc,
}


def parse_status(kind: str, result: Any) -> Dict[str, Any]:
    """One status read's answer, in systemd's words."""
    return _STATUS_PARSERS.get(kind, _parse_rc)(result)


async def service_status(service: str, runner: Runner) -> Dict[str, Any]:
    """``{"success", "status", "active"}`` (or ``error``) for one service."""
    bsd = bsd_service_control.bsd_system()
    if bsd and not bsd_service_control.valid_service(service):
        return _status_error(_(_INVALID_SERVICE) % service)
    found = status_argv(service)
    if found is None:
        manager = None if bsd else detect_manager()
        if manager is not None and not valid_service_name(manager[0], service):
            return _status_error(_(_INVALID_SERVICE) % service)
        return _status_error(_("systemctl not found"))
    kind, argv = found
    result = await runner(argv, timeout=10.0)
    return parse_status(kind, result)
