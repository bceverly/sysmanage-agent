# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups on Windows: what differs from Unix, in one place.

The agent runs as LocalSystem, so nothing is elevated through sudo: it
writes restate's files itself and protects them the way restate checks them
-- a protected ACL granting full control to SYSTEM and Administrators alone
(restate refuses a job file, or its directory, that anyone else may write,
and a token or key anyone else may read).

A job is ``restate.exe run JOBFILE`` started detached and outside the
agent's own job object, so it outlives an agent restart, and watched by its
process id together with that process's creation time (a reused pid cannot
fake both).  restate writes its result file at the end; that, not an exit
code, is what the agent reports.  A capture is never killed: a terminated
capture cannot delete its shadow copy (restate names the stale one, and the
``vssadmin`` command that removes it, on the next capture).

Inside a job file every path is written as restate names it: the system
drive is ``/`` (``C:\\ProgramData\\x`` is ``/ProgramData/x``) and another
drive ``/D:/...``.
"""

import ntpath
import os
import re
import subprocess  # nosec B404  # fixed argv, no shell
import tempfile
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from src.sysmanage_agent.backup import restate_paths

SYSTEM_SID = "*S-1-5-18"
ADMINISTRATORS_SID = "*S-1-5-32-544"
# The registry hives restate keeps in a capture: restored onto the running
# system they would be in use, so an in-place restore leaves them out (they
# are restored elsewhere and loaded by hand).
REGISTRY_HIVES = "/Windows/System32/config"
# Keys a Windows job never carries: there are no quiesce hooks on Windows
# (VSS writers make databases consistent instead), and restate's result
# files are already private to SYSTEM and Administrators there.
DROPPED_KEYS = ("report_group", "quiesce", "quiesce_with", "hook_option")

# CreateProcess flags: no console, a process group of its own, and outside
# the agent service's job object so stopping the service does not end it.
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
CREATE_NO_WINDOW = 0x08000000
SPAWN_FLAGS = (
    DETACHED_PROCESS
    | CREATE_NEW_PROCESS_GROUP
    | CREATE_BREAKAWAY_FROM_JOB
    | CREATE_NO_WINDOW
)
# psutil's creation times are floats; the same process reads the same value.
CREATED_TOLERANCE = 1.0

_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def state_dir(environ: Optional[Mapping[str, str]] = None) -> str:
    """The agent's backup state on Windows: ``%ProgramData%\\sysmanage-agent``
    (the database lives under Program Files; this is not a database path, so
    creating it changes no database lookup)."""
    return ntpath.join(restate_paths.program_data(environ), "sysmanage-agent")


def native(path: str) -> str:
    """A path the agent built with ``/`` joins, in this system's own form
    (Windows: backslashes throughout)."""
    return os.path.normpath(path)


def restate_form(path: Any, environ: Optional[Mapping[str, str]] = None) -> Any:
    """A drive path as restate names it inside a job file (``/x`` on the
    system drive, ``/D:/x`` on another); anything else unchanged."""
    if not isinstance(path, str) or not _DRIVE.match(path):
        return path
    env = os.environ if environ is None else environ
    drive, rest = ntpath.splitdrive(ntpath.normpath(path))
    rest = rest.replace("\\", "/") or "/"
    system_drive = (env.get("SystemDrive") or "C:").upper()
    if drive.upper() == system_drive:
        return rest
    return f"/{drive.upper()}{rest}"


def adapt_job(
    job: Dict[str, Any], vss: bool, environ: Optional[Mapping[str, str]] = None
) -> Dict[str, Any]:
    """A job as restate runs it on Windows: paths in restate's form, no
    hook keys or report group, a capture read from a shadow copy when VSS is
    there, and an in-place restore that leaves the registry hives alone."""
    out: Dict[str, Any] = {}
    for key, value in job.items():
        if key in DROPPED_KEYS:
            continue
        if isinstance(value, list):
            out[key] = [restate_form(item, environ) for item in value]
        else:
            out[key] = restate_form(value, environ)
    if out.get("command") == "capture" and vss:
        out["from_snapshot"] = True
    if out.get("command") == "restore" and out.get("restore_root") == "/":
        excluded = list(out.get("exclude") or [])
        if REGISTRY_HIVES not in excluded:
            out["exclude"] = excluded + [REGISTRY_HIVES]
    return out


def protect_argv(path: str, directory: bool = False) -> List[str]:
    """``icacls``: only SYSTEM and Administrators, nothing inherited."""
    rights = "(OI)(CI)F" if directory else "F"
    return [
        "icacls",
        native(path),
        "/inheritance:r",
        "/grant:r",
        f"{SYSTEM_SID}:{rights}",
        f"{ADMINISTRATORS_SID}:{rights}",
    ]


def protect(path: str, directory: bool = False, run: Callable = subprocess.run) -> None:
    """Give ``path`` the protected ACL; PermissionError when icacls fails."""
    done = run(  # nosec B603  # fixed argv
        protect_argv(path, directory), capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        raise PermissionError(
            (done.stderr or done.stdout or "").strip()
            or f"icacls exited {done.returncode}"
        )


def write_file(content: str, dest: str, run: Callable = subprocess.run) -> None:
    """Write ``content`` to ``dest`` with the protected ACL.  A missing
    directory is made protected first, so the file is never open to anyone
    else even before its own ACL is set."""
    dest = native(dest)
    directory = os.path.dirname(dest)
    if not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
        protect(directory, directory=True, run=run)
    handle, staged = tempfile.mkstemp(dir=directory, prefix=".sysmanage-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as out:
            out.write(content)
        os.replace(staged, dest)
    finally:
        if os.path.exists(staged):
            os.unlink(staged)
    protect(dest, run=run)


def remove_file(path: str) -> None:
    try:
        os.remove(native(path))
    except FileNotFoundError:
        pass


def _create_time(pid: int) -> float:
    import psutil  # pylint: disable=import-outside-toplevel

    return float(psutil.Process(pid).create_time())


def spawn(
    argv: List[str],
    log_path: str,
    popen: Callable = subprocess.Popen,
    create_time: Callable[[int], float] = _create_time,
) -> Tuple[int, float]:
    """Start ``argv`` detached, its output to ``log_path``; ``(pid, created)``.

    Breaking away from the service's job object is refused where that job
    does not allow it; the run then starts inside it (it still outlives the
    agent's own restarts, though not the service's job being closed)."""
    with open(native(log_path), "ab") as log:
        kwargs = {
            "stdin": subprocess.DEVNULL,
            "stdout": log,
            "stderr": subprocess.STDOUT,
            "close_fds": True,
            "cwd": restate_paths.program_data(),
        }
        try:
            proc = popen(argv, creationflags=SPAWN_FLAGS, **kwargs)
        except OSError:
            proc = popen(
                argv, creationflags=SPAWN_FLAGS & ~CREATE_BREAKAWAY_FROM_JOB, **kwargs
            )
    return proc.pid, create_time(proc.pid)


def process_running(pid: Any, created: Any, psutil_module: Any = None) -> bool:
    """Is the process this run started still going?  The same pid AND the
    same creation time: a pid Windows has since given to another process
    is not this run."""
    if psutil_module is None:
        import psutil as psutil_module  # pylint: disable=import-outside-toplevel
    if not isinstance(pid, int) or not isinstance(created, (int, float)):
        return False
    try:
        proc = psutil_module.Process(pid)
        if abs(float(proc.create_time()) - float(created)) > CREATED_TOLERANCE:
            return False
        return proc.status() != psutil_module.STATUS_ZOMBIE
    except psutil_module.NoSuchProcess:
        return False
    except psutil_module.AccessDenied:
        return True  # it exists; the 12-hour server sweep ends a stuck run


def registry_install_path() -> Optional[str]:
    """restate's installer records its folder in HKLM\\SOFTWARE\\restate."""
    try:
        import winreg  # pylint: disable=import-outside-toplevel,import-error
    except ImportError:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\restate") as key:
            value = winreg.QueryValueEx(key, "InstallPath")[0]
    except OSError:
        return None
    return str(value) if value else None


def locate_restate(
    lookup: Callable,
    exists: Callable = os.path.exists,
    registry: Callable[[], Optional[str]] = registry_install_path,
    environ: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """restate.exe: where its installer says, then Program Files, then PATH
    (a running service does not see the PATH an install just changed)."""
    env = os.environ if environ is None else environ
    candidates = []
    folder = registry()
    if folder:
        candidates.append(ntpath.join(folder, "restate.exe"))
    program_files = env.get("ProgramFiles") or "C:\\Program Files"
    candidates.append(ntpath.join(program_files, "restate", "restate.exe"))
    found = next((path for path in candidates if exists(path)), None)
    return found or lookup("restate")


def vss_available(features: Optional[Dict[str, Any]]) -> bool:
    """restate can read this capture from a shadow copy (it says so)."""
    windows = (features or {}).get("windows")
    return isinstance(windows, dict) and windows.get("vss") is True
