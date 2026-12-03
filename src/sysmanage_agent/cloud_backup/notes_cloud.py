# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""iCloud Notes from iCloud itself, on the backup storage host (server
ROADMAP 27.5) -- no Mac needed.

The work is ``notes_cloud_helper``, run with the pinned pyicloud venv's
Python (``-I``); this side gives it the job on stdin (the Apple ID password
with it, fetched from the server for this run only), passes its progress on
and turns its result into the server's.

* **One sign-in for Photos and Notes.**  icloudpd (Photos) and pyicloud keep
  the same two files of an Apple ID sign-in -- its session (the session and
  trust tokens, ``<name>.session``, the same JSON keys) and its cookies (an
  LWP cookie jar: icloudpd's is ``<name>``, pyicloud's ``<name>.cookiejar``).
  Both rewrite them on every request, each its own way, so they are never
  pointed at the same files: before each run the Notes session takes a COPY
  of Photos' whenever Photos' has changed since the last copy (a Connect,
  or a nightly download).  Photos' files are only ever read.  So the
  account's Connect -- the two-factor code typed once -- serves both, and a
  Notes run that would need a code is "Needs sign-in" on the account, as
  for Photos;
* **the sync cursor** (CloudKit's sync token for the Notes zone) is kept in
  the Notes session directory, and moves only when a run ended well: the
  next run reads only what changed since.
"""

import asyncio
import json
import os
import posixpath
import re
import shutil
from typing import Any, Awaitable, Callable, Dict, Optional

from src.sysmanage_agent.cloud_backup import prompt_runner as pr

HELPER = posixpath.join(posixpath.dirname(__file__), "notes_cloud_helper.py")
RUN_SECONDS = 6 * 3600
CURSOR = "cursor.json"
SEEDED = "seeded.json"
LINE_LIMIT = 1024 * 1024
_WORD = re.compile(r"\w")
DETAIL_KEYS = ("notes", "locked", "unreadable", "recently_deleted", "deleted_kept")


def account_file(apple_id: str) -> str:
    """The file name both libraries give an Apple ID's sign-in: its word
    characters."""
    return "".join(c for c in apple_id if _WORD.match(c))


def _read_json(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def _write_json(path: str, data: Dict[str, Any]) -> None:
    handle = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(data, out)
    os.replace(path + ".tmp", path)


def _copy_private(source: str, target: str) -> None:
    handle = os.open(target + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "wb") as out, open(source, "rb") as src:
        shutil.copyfileobj(src, out)
    os.replace(target + ".tmp", target)


def seed_from_photos(photos_dir: str, notes_dir: str, apple_id: str) -> bool:
    """Copy Photos' sign-in into the Notes session when it changed since the
    last copy; True when copied.  Photos' files are only read."""
    name = account_file(apple_id)
    session = posixpath.join(photos_dir, name + ".session")
    cookies = posixpath.join(photos_dir, name)
    try:
        stamp = os.stat(session).st_mtime_ns
    except OSError:
        return False  # Photos has no sign-in: Notes keeps its own, if any
    seeded_path = posixpath.join(notes_dir, SEEDED)
    if _read_json(seeded_path).get("photos_session") == stamp:
        return False
    _copy_private(session, posixpath.join(notes_dir, name + ".session"))
    if os.path.isfile(cookies):
        _copy_private(cookies, posixpath.join(notes_dir, name + ".cookiejar"))
    _write_json(seeded_path, {"photos_session": stamp})
    return True


def read_cursor(notes_dir: str) -> Optional[str]:
    value = _read_json(posixpath.join(notes_dir, CURSOR)).get("cursor")
    return value if isinstance(value, str) and value else None


def write_cursor(notes_dir: str, cursor: Optional[str]) -> None:
    if isinstance(cursor, str) and cursor:
        _write_json(posixpath.join(notes_dir, CURSOR), {"cursor": cursor})


def helper_job(job: Dict[str, Any], password: str) -> Dict[str, Any]:
    return {
        "action": job["action"],
        "apple_id": job["apple_id"],
        "password": password,
        "cookie_dir": job["session_dir"],
        "output": job["directory"],
        "earlier": job["earlier"],
        "cursor": read_cursor(job["session_dir"]),
    }


def outcome_of(helper: Dict[str, Any], tail) -> Dict[str, Any]:
    """The helper's result as the server's: counts, details, the reason."""
    outcome = pr.Outcome()
    for line in tail:
        pr.keep(outcome, line)
    status = helper.get("status")
    if status not in (pr.OK, pr.FAILED, pr.NEEDS_SIGN_IN):
        outcome.stop(
            pr.FAILED, "tool_failed", "the Notes download ended without a result"
        )
        return outcome.as_dict()
    summary = helper.get("summary") if isinstance(helper.get("summary"), dict) else {}
    outcome.downloaded = int(summary.get("written") or 0)
    outcome.present = int(summary.get("unchanged") or 0)
    outcome.failed = int(summary.get("failed") or 0)
    outcome.details = {
        key: summary[key] for key in DETAIL_KEYS if isinstance(summary.get(key), int)
    }
    for line in summary.get("failures") or []:
        pr.keep(outcome, str(line))
    outcome.stop(status, helper.get("reason"), helper.get("message"))
    return outcome.as_dict()


async def _lines(stream, on_line: Callable[[str], Awaitable[None]]) -> None:
    while True:
        line = await stream.readline()
        if not line:
            return
        await on_line(line.decode("utf-8", "replace").rstrip("\n"))


async def run(  # pylint: disable=too-many-locals
    python: str,
    job: Dict[str, Any],
    *,
    secret: Callable[[str], Awaitable[str]],
    progress: Callable[[Dict[str, Any]], Awaitable[None]],
    seconds: int = RUN_SECONDS,
) -> Dict[str, Any]:
    """One Notes job (check or download); the outcome for the server."""
    session = job["session_dir"]
    seed_from_photos(posixpath.dirname(session), session, job["apple_id"])
    try:
        password = await secret("password")
    except Exception as error:  # pylint: disable=broad-except
        return {"status": pr.FAILED, "reason": "password_unavailable",
                "message": f"The password could not be had from the server: {error}"}  # fmt: skip
    scrub = pr.Scrubber()
    scrub.add(password)
    found: Dict[str, Any] = {}
    tail: list = []

    async def on_out(line: str) -> None:
        try:
            message = json.loads(line)
        except ValueError:
            tail.append(scrub(line)[-pr.LINE_LIMIT :])
            return
        if isinstance(message, dict) and isinstance(message.get("progress"), dict):
            await progress(message["progress"])
        elif isinstance(message, dict) and isinstance(message.get("result"), dict):
            found.update(message["result"])

    async def on_err(line: str) -> None:  # NOSONAR - async required by caller interface
        tail.append(scrub(line)[-pr.LINE_LIMIT :])

    process = await asyncio.create_subprocess_exec(
        python, "-I", HELPER,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE, start_new_session=True,
        env=pr.child_env(session), cwd=session, limit=LINE_LIMIT,
    )  # fmt: skip
    process.stdin.write((json.dumps(helper_job(job, password)) + "\n").encode())
    await process.stdin.drain()
    process.stdin.close()
    password = ""
    try:
        await asyncio.wait_for(
            asyncio.gather(
                _lines(process.stdout, on_out), _lines(process.stderr, on_err)
            ),
            seconds,
        )
        code = await process.wait()
    except asyncio.TimeoutError:
        pr._kill(process)  # pylint: disable=protected-access
        await process.wait()
        return {"status": pr.FAILED, "reason": "timed_out",
                "message": f"The Notes download took longer than {seconds // 3600} hours "
                "and was stopped; it carries on next time."}  # fmt: skip
    result = outcome_of(found, tail[-pr.TAIL_LINES :])
    result["exit_code"] = code
    if result["status"] == pr.OK and job["action"] == "download":
        summary = found.get("summary") or {}
        write_cursor(session, summary.get("cursor"))
    return result
