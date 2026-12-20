# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A reboot waits for the backup jobs running on this host (2026-12-20).

macbookair's eight-hour full-read verification was 38% through when an
update's ``reboot_system`` arrived and the host rebooted at once, throwing
the pass away (production, 2026-12-19).  Now every way this agent reboots
the host asks here first:

* ``reboot_system`` (the UI's Reboot, bulk and fleet reboots, an update
  policy's reboot, a maintenance window's, a parent's orchestrated reboot)
  answers "deferred" at once and reboots in the background once no restate
  job is running (``defer_reboot``);
* a release upgrade, macOS ``softwareupdate --restart`` and Fedora's
  ``dnf system-upgrade reboot`` -- which reboot the host themselves -- wait
  before they start (``wait_until_idle`` / ``wait_until_idle_sync``).

The wait is bounded: MAX_WAIT_SECONDS (12 hours, the server's own limit for
a backup run before it calls the run stuck, ``backup_tick.STUCK_AFTER``),
so a hung job never holds a reboot forever.  A forced ``reboot_system``
("Reboot now anyway") ends every wait at once; the reboot then stops the
running job the way any shutdown stops a service, and the job is reported
as interrupted by a restart, which the server retries in 30 minutes.

What is waiting, and on which job, goes to the server with every heartbeat
(``view``), so the host's page can say so.  A reboot deferral is kept on
disk: an agent restarted meanwhile (an upgrade) picks it up (``resume``).
"""

import asyncio
import json
import logging
import os
import posixpath
import subprocess  # nosec B404  # systemctl show, fixed argv
import threading
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional

from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_runner
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import windows_backup

logger = logging.getLogger(__name__)

MAX_WAIT_SECONDS = 12 * 60 * 60
POLL_SECONDS = 30
INFLIGHT_FILE = "inflight.json"
DEFERRAL_FILE = "reboot_deferred.json"
PROGRESS_TAIL_BYTES = 4096
# What is waiting: a reboot the server asked for, or a job that reboots.
REBOOT, RELEASE_UPGRADE, OS_UPGRADE = "reboot", "release_upgrade", "os_upgrade"
KINDS = (REBOOT, RELEASE_UPGRADE, OS_UPGRADE)
_UNIT_ACTIVE = ("active", "activating", "deactivating", "reloading")

_state: Dict[str, Any] = {"dir": None, "task": None}
_waits: Dict[int, Dict[str, Any]] = {}  # id -> {"kind", "since", "deadline"}
_waits_lock = threading.Lock()
_release = threading.Event()  # set by a forced reboot: stop waiting


def configure(state_dir: Optional[str]) -> None:
    """Where BackupOperations keeps its state (``<dir>/backup``)."""
    _state["dir"] = state_dir


def _backup_path(name: str) -> Optional[str]:
    base = _state.get("dir")
    return posixpath.join(base, "backup", name) if base else None


def _load(name: str) -> Dict[str, Any]:
    path = _backup_path(name)
    if not path:
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _unit_active(unit: str) -> bool:
    try:
        out = subprocess.run(  # nosec B603 B607  # fixed argv, validated unit
            ["systemctl", "show", unit, "-p", "ActiveState", "--value"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return out.stdout.strip() in _UNIT_ACTIVE


def record_active(record: Dict[str, Any]) -> bool:
    """Is this in-flight run's restate still going?  The same tests the
    job watcher uses (job_lifecycle_mixin._job_state), synchronously."""
    if record.get("process"):
        return windows_backup.process_running(record.get("pid"), record.get("created"))
    if record.get("pidfile"):
        return job_runner.pidfile_locked(record["pidfile"])
    if record.get("unit"):
        return _unit_active(record["unit"])
    return False


def _progress(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The run's newest progress line (the end of its NDJSON file)."""
    base = _state.get("dir")
    if not base:
        return None
    path = job_builder.progress_path(base, record["policy_id"], record["action"])
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - PROGRESS_TAIL_BYTES))
            lines = handle.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    return contract.last_progress(lines)


def _percent(progress: Optional[Dict[str, Any]]) -> Optional[int]:
    total = (progress or {}).get("total_bytes")
    read = (progress or {}).get("read_bytes")
    if not isinstance(total, (int, float)) or not isinstance(read, (int, float)):
        return None
    if total <= 0 or read > total:
        return None
    return int(read * 100 // total)


def describe(record: Dict[str, Any]) -> Dict[str, Any]:
    """What the UI says about a running job: which, since when, how far."""
    progress = _progress(record) or {}
    return {
        "action": str(record.get("action") or "")[:32],
        "started_at": record.get("started_at"),
        "phase": progress.get("phase"),
        "paths": progress.get("paths"),
        "read_bytes": progress.get("read_bytes"),
        "total_bytes": progress.get("total_bytes"),
        "percent": _percent(progress),
    }


def active_jobs() -> List[Dict[str, Any]]:
    """The restate jobs running on this host now, oldest first."""
    found = []
    for record in _load(INFLIGHT_FILE).values():
        if not isinstance(record, dict) or not record.get("policy_id"):
            continue
        try:
            running = record_active(record)
        except Exception:  # pylint: disable=broad-exception-caught
            running = False
        if running:
            found.append(record)
    found.sort(key=lambda r: float(r.get("started") or 0))
    return found


def _iso(when: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def view() -> Optional[Dict[str, Any]]:
    """For the heartbeat: what waits, since when, until when at most, and
    the job it waits for -- or None when nothing waits.  Never raises."""
    try:
        with _waits_lock:
            waits = sorted(_waits.values(), key=lambda w: w["since"])
        if not waits:
            return None
        first = waits[0]
        jobs = active_jobs()
        return {
            "kind": first["kind"],
            "since": _iso(first["since"]),
            "deadline": _iso(first["deadline"]),
            "job": describe(jobs[0]) if jobs else None,
            "jobs": len(jobs),
        }
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _begin(kind: str, since: Optional[float] = None, deadline=None) -> int:
    now = time.time()
    since = since or now
    entry = {"kind": kind, "since": since,
             "deadline": deadline or since + MAX_WAIT_SECONDS}  # fmt: skip
    with _waits_lock:
        key = id(entry)
        _waits[key] = entry
    return key


def _end(key: int) -> None:
    with _waits_lock:
        _waits.pop(key, None)
        if not _waits:
            _release.clear()


def _should_wait(key: int) -> bool:
    with _waits_lock:
        entry = _waits.get(key)
    if entry is None or _release.is_set() or time.time() >= entry["deadline"]:
        return False
    return bool(active_jobs())


def _log_waiting(kind: str) -> None:
    jobs = active_jobs()
    names = ", ".join(str(j.get("action")) for j in jobs)
    logger.info("%s waits for backup job(s) to finish: %s", kind, names)


async def wait_until_idle(kind: str) -> bool:
    """Wait (bounded) until no backup job runs; True when it waited."""
    if not active_jobs():
        return False
    _log_waiting(kind)
    key = _begin(kind)
    try:
        while _should_wait(key):
            await asyncio.sleep(POLL_SECONDS)
    finally:
        _end(key)
    return True


def wait_until_idle_sync(kind: str, sleep=time.sleep) -> bool:
    """``wait_until_idle`` for code on an executor thread (updates)."""
    if not active_jobs():
        return False
    _log_waiting(kind)
    key = _begin(kind)
    try:
        while _should_wait(key):
            sleep(POLL_SECONDS)
    finally:
        _end(key)
    return True


def _save_deferral(entry: Optional[Dict[str, Any]]) -> None:
    path = _backup_path(DEFERRAL_FILE)
    if not path:
        return
    try:
        if entry is None:
            if os.path.exists(path):
                os.unlink(path)
            return
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(entry, handle)
    except OSError as error:
        logger.warning("Could not keep the reboot deferral: %s", error)


def deferred_reboot() -> Optional[Dict[str, Any]]:
    """The reboot deferral running now (its wait), or None."""
    with _waits_lock:
        for entry in _waits.values():
            if entry["kind"] == REBOOT:
                return dict(entry)
    return None


async def _wait_then_reboot(
    key: int, reboot: Callable[[], Awaitable[Dict[str, Any]]]
) -> None:
    try:
        while _should_wait(key):
            await asyncio.sleep(POLL_SECONDS)
    finally:
        _end(key)
        _save_deferral(None)
    result = await reboot()
    if not result.get("success"):
        logger.warning("The deferred reboot did not start: %s", result.get("error"))


def defer_reboot(
    reboot: Callable[[], Awaitable[Dict[str, Any]]],
    since: Optional[float] = None,
    deadline: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Reboot later, in the background, once no backup job runs.  Returns
    the heartbeat view of the deferral, or None when nothing runs (reboot
    now).  A second request while one waits joins it."""
    if deferred_reboot() is not None:
        return view()
    if not active_jobs():
        return None
    _log_waiting(REBOOT)
    key = _begin(REBOOT, since, deadline)
    entry = deferred_reboot() or {}
    _save_deferral({"since": entry.get("since"), "deadline": entry.get("deadline")})
    _state["task"] = asyncio.ensure_future(_wait_then_reboot(key, reboot))
    return view()


def release() -> bool:
    """A forced reboot: every wait ends now.  True when one was waiting."""
    with _waits_lock:
        waiting = bool(_waits)
    if waiting:
        _release.set()
    return waiting


def resume(reboot: Callable[[], Awaitable[Dict[str, Any]]]) -> None:
    """After an agent restart: carry on a reboot deferral it left on disk
    (the host did not reboot meanwhile, or the file would be stale)."""
    saved = _load(DEFERRAL_FILE)
    if not saved:
        return
    since, deadline = saved.get("since"), saved.get("deadline")
    if not isinstance(since, (int, float)) or not isinstance(deadline, (int, float)):
        _save_deferral(None)
        return
    if _booted_after(since):
        _save_deferral(None)  # the host restarted: that reboot happened
        return
    if defer_reboot(reboot, since, deadline) is None:
        _save_deferral(None)  # nothing runs any more: reboot now
        _state["task"] = asyncio.ensure_future(reboot())


def _booted_after(when: float) -> bool:
    try:
        import psutil  # pylint: disable=import-outside-toplevel

        return float(psutil.boot_time()) > when
    except Exception:  # pylint: disable=broad-exception-caught
        return False
