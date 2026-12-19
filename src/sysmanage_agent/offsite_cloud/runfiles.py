# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The files a detached off-site run keeps (server ROADMAP 27.3).

Under ``<agent state>/offsite-cloud/<copy id>/`` (0700, the agent's own):

* ``run.lock``    -- held (flock) for as long as a run lives: "is it
  running" is "is it locked", which a reused pid cannot fake;
* ``job.json``    -- what the agent asked for (no secret in it);
* ``state.json``  -- an upload's progress, so an interrupted one RESUMES:
  the snapshot it took and, per dataset, the parts already in the bucket;
* ``status.json`` -- what it is doing now, read for progress reports;
* ``result.json`` -- how it ended, read and reported by the agent, then
  removed;
* ``run.log``     -- its output.

The secrets never touch these files: the agent writes them to the run's
standard input, and the run keeps them in memory only.
"""

import contextlib
import errno
import json
import os
import tempfile
import uuid
from typing import Any, Dict, Optional

LOCK, JOB, STATE, STATUS, RESULT, LOG = (
    "run.lock", "job.json", "state.json", "status.json", "result.json", "run.log",
)  # fmt: skip
SPOOL = "spool"


def run_dir(state_root: str, copy_id: str) -> str:
    return os.path.join(state_root, "offsite-cloud", copy_id)


class RunDirError(ValueError):
    """A path that is not one copy's run directory."""


def checked_run_dir(path: str) -> str:
    """``path`` resolved, when it is a copy's run directory -- an existing
    ``.../offsite-cloud/<copy uuid>`` -- or RunDirError.  The detached runner
    is handed its directory on the command line; nothing outside a run
    directory is ever read, written or locked through it."""
    resolved = os.path.realpath(path)
    parent, name = os.path.split(resolved)
    try:
        canonical = str(uuid.UUID(name))
    except ValueError as error:
        raise RunDirError("not a run directory: " + path) from error
    if (canonical != name or os.path.basename(parent) != "offsite-cloud"
            or not os.path.isdir(resolved)):  # fmt: skip
        raise RunDirError("not a run directory: " + path)
    return os.path.join(parent, canonical)


def ensure(directory: str) -> str:
    os.makedirs(directory, mode=0o700, exist_ok=True)
    # Owner only: tighter than anything the rule asks for.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(directory, 0o700)
    return directory


# The JSON files a run directory holds; nothing else is read or written
# through ``read_json`` / ``write_json``.
JSON_FILES = frozenset({JOB, STATE, STATUS, RESULT})


def run_file(path: str) -> str:
    """``path`` resolved, when it names one of a run directory's JSON files
    and is no symlink (one planted in the directory would point the agent at
    any file); else RunDirError."""
    name = os.path.basename(path)
    if name not in JSON_FILES:
        raise RunDirError("not a run file: " + path)
    directory = os.path.realpath(os.path.dirname(path))
    resolved = os.path.realpath(os.path.join(directory, name))
    if resolved != os.path.join(directory, name):
        raise RunDirError("not a run file: " + path)
    return resolved


def read_json(path: str) -> Optional[Dict[str, Any]]:
    """A run file's object; None when it is missing, unreadable or not one."""
    try:
        with open(run_file(path), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_json(path: str, data: Dict[str, Any]) -> None:
    """Atomically (a temporary file renamed over it), 0600."""
    path = run_file(path)
    directory = os.path.dirname(path)
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".tmp-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(data, out, sort_keys=True)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        if os.path.exists(temporary):
            os.unlink(temporary)
        raise


def remove(path: str) -> None:
    # Already gone is the goal.
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def _lock_path(directory: str) -> str:
    """The run's lock file, resolved inside ``directory`` (never through a
    symlink out of it)."""
    base = os.path.realpath(directory)
    path = os.path.realpath(os.path.join(base, LOCK))
    if not path.startswith(base + os.sep):
        raise RunDirError("the lock is outside its run directory: " + directory)
    return path


def take_lock(directory: str):
    """The run's lock, held by the returned file; None when another run holds
    it."""
    import fcntl  # pylint: disable=import-outside-toplevel  # Unix only

    # pylint: disable-next=consider-using-with
    handle = open(_lock_path(directory), "a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as error:
        handle.close()
        if error.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            return None
        raise
    return handle


def running(directory: str) -> bool:
    """Whether a run holds this copy's lock now."""
    path = os.path.join(directory, LOCK)
    if not os.path.exists(path):
        return False
    held = take_lock(directory)
    if held is None:
        return True
    held.close()
    return False
