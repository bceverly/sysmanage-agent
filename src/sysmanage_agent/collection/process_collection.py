# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Running-process collection and termination for the SysManage agent.

Uses ``psutil`` (already an agent dependency) so the same code path works on
Linux, macOS, the BSDs, and Windows.  Collection takes a two-pass CPU sample
so ``cpu_percent`` is meaningful rather than the 0.0 that a single call
returns, then sorts by resource usage and caps the result so a busy host
doesn't ship tens of thousands of rows every interval.
"""

import logging
import os
import subprocess  # nosec B404 # fixed argv through the privileged runner
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import psutil

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import (
    is_root,
    needs_elevation,
    run_privileged,
)

# Cap the snapshot so a host with thousands of processes doesn't flood the
# server.  We keep the most resource-hungry ones (the ones an operator would
# want to see/kill); truncation is logged, never silent.
MAX_PROCESSES = 1000

# Processes the agent never signals, whoever asks (ROADMAP 28.2): init /
# launchd (PID 1), the kernel's own (PID 0, Windows' System at 4) and the
# Windows processes whose death stops the machine (csrss -> bugcheck).
_PROTECTED_PIDS = frozenset({0, 1})
_WINDOWS_PROTECTED_PIDS = frozenset({4})
_WINDOWS_CRITICAL = frozenset(
    {
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "memory compression",
    }
)

# "caller said nothing", distinct from ``None`` which means "no cap".
_DEFAULT_CAP: Any = object()

# Seconds between the priming pass and the measured pass for CPU sampling.
_CPU_SAMPLE_INTERVAL = 0.5

# Fields pulled in a single ``oneshot()`` to minimize per-process syscalls.
_PROC_ATTRS = [
    "pid",
    "ppid",
    "name",
    "username",
    "status",
    "memory_percent",
    "memory_info",
    "cmdline",
    "create_time",
]


class ProcessCollector:
    """Collects running processes and terminates them on request."""

    def __init__(self, logger: Optional[logging.Logger] = None):
        self.logger = logger or logging.getLogger(__name__)

    def collect_processes(
        self, limit: Optional[int] = _DEFAULT_CAP
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Return ``(processes, truncated)`` for the current host.

        ``processes`` is sorted by CPU% then memory% (descending) and capped at
        ``limit``; ``truncated`` is True when the cap dropped rows.
        Blocking (it sleeps for a CPU sample) -- call via a thread executor.

        ``limit=None`` returns EVERY process. The default keeps the existing
        behavior for the operator-facing snapshot, where the cap exists so a
        busy host does not flood the server. The FACT TABLE needs the
        uncapped list: it is materialized into local SQLite and only a pack's
        QUERY RESULT travels, so the flood argument does not apply -- while a
        capped table silently answers "not running" for a process that is.
        The cap is applied after the (already complete) enumeration, so
        lifting it costs no extra syscalls.
        """
        # Pass 1: prime cpu_percent() so the second read reflects real usage.
        primed = []
        for proc in psutil.process_iter():
            try:
                proc.cpu_percent(None)
                primed.append(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        time.sleep(_CPU_SAMPLE_INTERVAL)

        cpu_count = psutil.cpu_count() or 1
        processes: List[Dict[str, Any]] = []
        for proc in primed:
            try:
                with proc.oneshot():
                    # Normalise to whole-machine percent (psutil reports a
                    # single busy core as ~100% * Ncores otherwise).
                    cpu_percent = proc.cpu_percent(None) / cpu_count
                    info = proc.as_dict(attrs=_PROC_ATTRS)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

            processes.append(self._normalise(info, cpu_percent))

        processes.sort(
            key=lambda p: (p["cpu_percent"] or 0.0, p["memory_percent"] or 0.0),
            reverse=True,
        )

        # Resolved HERE, not in the signature: a default argument binds at
        # import, which silently broke the existing test's
        # ``monkeypatch.setattr(process_collection, "MAX_PROCESSES", 2)``.
        # The sentinel keeps the cap monkeypatchable while still letting a
        # caller ask for no cap at all with ``limit=None``.
        if limit is _DEFAULT_CAP:
            limit = MAX_PROCESSES

        truncated = limit is not None and len(processes) > limit
        if truncated:
            self.logger.info(
                "Process snapshot truncated from %d to %d (cap)",
                len(processes),
                limit,
            )
            processes = processes[:limit]

        return processes, truncated

    @staticmethod
    def _normalise(info: Dict[str, Any], cpu_percent: float) -> Dict[str, Any]:
        """Turn a psutil as_dict() blob into the server's wire format."""
        cmdline = info.get("cmdline") or []
        command_line = " ".join(cmdline) if cmdline else (info.get("name") or "")

        mem_info = info.get("memory_info")
        memory_rss_bytes = getattr(mem_info, "rss", None) if mem_info else None

        create_time = info.get("create_time")
        started_at = None
        if create_time:
            started_at = datetime.fromtimestamp(
                create_time, tz=timezone.utc
            ).isoformat()

        mem_percent = info.get("memory_percent")
        return {
            "pid": info.get("pid"),
            "parent_pid": info.get("ppid"),
            "name": info.get("name") or "",
            "username": info.get("username"),
            "status": info.get("status"),
            "cpu_percent": round(cpu_percent, 2),
            "memory_percent": (
                round(mem_percent, 2) if mem_percent is not None else None
            ),
            "memory_rss_bytes": memory_rss_bytes,
            "command_line": command_line[:4096],  # guard pathological cmdlines
            "started_at": started_at,
        }

    def kill_process(
        self,
        pid: int,
        *,
        force: bool = False,
        expected_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Terminate ``pid``.

        ``force`` sends SIGKILL instead of SIGTERM.  ``expected_name`` is the
        name the operator saw, and it is required (ROADMAP 28.2): without it,
        or when the live process name cannot be read or differs, the kill is
        refused and nothing is signaled (guards against PID reuse between
        the snapshot the operator saw and now).
        """
        refused = _protected_pid(pid) or _name_missing(expected_name)
        if refused:
            self.logger.warning(_("Refused to signal PID %s: %s"), pid, refused)
            return {"success": False, "error": refused}
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return {"success": False, "error": _("No process with PID %d") % pid}

        try:
            actual_name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            actual_name = None

        refused = _live_name_problem(actual_name)
        if refused:
            self.logger.warning(_("Refused to signal PID %s: %s"), pid, refused)
            return {"success": False, "error": refused}

        if actual_name != expected_name:
            return {
                "success": False,
                "error": _(
                    "PID %(pid)d is now '%(actual)s', not '%(expected)s' "
                    "(process may have been recycled); kill refused"
                )
                % {"pid": pid, "actual": actual_name, "expected": expected_name},
            }

        try:
            if force:
                proc.kill()
            else:
                proc.terminate()
            # Best-effort reap so the caller learns if it actually exited.
            try:
                proc.wait(timeout=5)
                exited = True
            except psutil.TimeoutExpired:
                exited = False
        except psutil.AccessDenied:
            # Not the agent's own process: an unprivileged agent signals it
            # through ``sudo -n kill`` (ROADMAP 28.16), then reaps as above.
            if not _signal_privileged(pid, force):
                return {
                    "success": False,
                    "error": _("Access denied terminating PID %d") % pid,
                }
            exited = _wait_gone(proc)
        except psutil.NoSuchProcess:
            # Already gone between lookup and signal -- treat as success.
            exited = True

        self.logger.info(
            "Sent %(sig)s to PID %(pid)d ('%(name)s')",
            {"sig": "SIGKILL" if force else "SIGTERM", "pid": pid, "name": actual_name},
        )
        return {
            "success": True,
            "pid": pid,
            "name": actual_name,
            "signal": "SIGKILL" if force else "SIGTERM",
            "exited": exited,
        }


def _protected_pid(pid: Any) -> Optional[str]:
    """Why ``pid`` is never signaled, or None: not a real process number,
    init / the kernel, or the agent itself."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid < 0:
        return _("not a process number")
    windows = os.name == "nt"
    if pid in _PROTECTED_PIDS or (windows and pid in _WINDOWS_PROTECTED_PIDS):
        return _("a process the system cannot run without")
    if pid == os.getpid():
        return _("the agent's own process")
    return None


def _name_missing(expected_name: Any) -> Optional[str]:
    """Why a kill without the name the operator saw is refused, or None
    (ROADMAP 28.2): the name is what proves the PID still belongs to the
    process the operator chose."""
    if isinstance(expected_name, str) and expected_name.strip():
        return None
    return _("the process name was not sent, so the process cannot be confirmed")


def _live_name_problem(actual_name: Optional[str]) -> Optional[str]:
    """Why the live process is never signaled, by its name, or None: a
    process Windows cannot run without, or one whose name cannot be read
    (so it cannot be confirmed as the one the operator chose)."""
    if _critical_name(actual_name):
        return _("a process the system cannot run without")
    if actual_name is None:
        return _("its name cannot be read, so it cannot be confirmed")
    return None


def _critical_name(name: Optional[str]) -> bool:
    """Whether ``name`` is a Windows process the machine stops without."""
    return os.name == "nt" and bool(name) and name.lower() in _WINDOWS_CRITICAL


def _signal_privileged(pid: int, force: bool) -> bool:
    """``kill -s TERM|KILL <pid>`` through the privileged runner.  Only for a
    real process other than init, and only where it can elevate."""
    argv = ["kill", "-s", "KILL" if force else "TERM", str(int(pid))]
    if pid <= 1 or is_root() or not needs_elevation(argv):
        return False
    try:
        result = run_privileged(argv, capture_output=True, text=True, timeout=10)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def _wait_gone(proc) -> bool:
    try:
        proc.wait(timeout=5)
        return True
    except psutil.TimeoutExpired:
        return False
    except psutil.Error:
        return True  # gone (or no longer ours to wait on): it exited
