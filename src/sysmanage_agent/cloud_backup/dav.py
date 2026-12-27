# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""iCloud Contacts and Calendars by vdirsyncer (server ROADMAP 27.5).

CardDAV (``contacts.icloud.com``) and CalDAV (``caldav.icloud.com``) with
the account's APP-SPECIFIC password: no two-factor prompt, and outside
Advanced Data Protection's end-to-end encryption by Apple's design, so it
works for every account.  One ``.vcf`` per contact, one ``.ics`` per event
(and per task, where an older account keeps Reminders in CalDAV), in one
directory per address book or calendar.

* **check** -- ``vdirsyncer discover``: proves the password and lists what
  the account has;
* **download** -- ``discover`` (new address books and calendars are picked
  up), then ``sync`` of this kind's pair alone.

vdirsyncer asks for the password on a prompt (``password.fetch = ["prompt",
...]``); with no terminal it reads stdin, where the runner writes the
password the server released for this run, once per job.  iCloud is
read-only to it, the local side never deletes, and a conflict goes iCloud's
way (``kind_layout.vdirsyncer_config``).
"""

import os
import posixpath
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.cloud_backup import kind_layout
from src.sysmanage_agent.cloud_backup import prompt_runner as pr

_PROMPT = re.compile(re.escape(kind_layout.DAV_PROMPT) + r":\s*$")
# vdirsyncer's discover lists each collection as:  - "id" ("Display name")
_COLLECTION = re.compile(r'^\s*-\s+"([^"]+)"(?:\s+\("(.*)"\))?\s*\Z')
_UPLOADED = "Copying (uploading) item"
_UPDATED = "Copying (updating) item"
SIGN_IN_MARKERS = ("401", "Unauthorized", "Forbidden", "403")
MAX_PROMPTS = 2


class DavRun:
    """One Contacts or Calendars job's prompt and output."""

    def __init__(
        self,
        job: Dict[str, Any],
        secret: Callable[[str], Awaitable[str]],
        progress: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.job = job
        self.secret = secret
        self.progress = progress
        self.outcome = pr.Outcome()
        self.scrub = pr.Scrubber()
        self._password: Optional[str] = None
        self.prompts = 0
        self.collections: List[str] = []
        self._remote = kind_layout.dav_names(job["kind"])["remote"]
        self._listing = False

    async def answer(self, pending: str, _recent, _idle: bool) -> Optional[str]:
        """The app-specific password, at vdirsyncer's prompt only."""
        if not _PROMPT.search(pending):
            return None
        self.prompts += 1
        if self.prompts > MAX_PROMPTS:
            raise pr.Stop(pr.NEEDS_SIGN_IN, "app_password_rejected",
                          _("iCloud did not accept the app-specific password."))  # fmt: skip
        if self._password is None:
            try:
                self._password = self.scrub.add(await self.secret("app_password"))
            except Exception as error:  # pylint: disable=broad-except
                raise pr.Stop(pr.FAILED, "password_unavailable",
                              _("The app-specific password could not be had from "
                                "the server: %s") % error) from error  # fmt: skip
        return self._password

    async def on_line(  # NOSONAR - async required by caller interface
        self, line: str
    ) -> None:
        # discover lists iCloud's side under "<remote>:", then the local one.
        heading = line.rstrip()
        if line and not line[0].isspace() and heading.endswith(":"):
            self._listing = heading == self._remote + ":"
        match = _COLLECTION.match(line) if self._listing else None
        if match:
            name = match.group(2) or match.group(1)
            if name not in self.collections:
                self.collections.append(name[:200])
        if _UPLOADED in line or _UPDATED in line:
            self.outcome.downloaded += 1
        if line.lower().startswith("debug"):
            return
        pr.keep(self.outcome, line)

    def judge(self) -> None:
        outcome = self.outcome
        if outcome.status is not None:
            return
        outcome.details["collections"] = list(self.collections)
        text = "\n".join(outcome.tail)
        if outcome.exit_code == 0:
            outcome.stop(pr.OK, None, None)
        elif any(marker in text for marker in SIGN_IN_MARKERS):
            outcome.stop(pr.NEEDS_SIGN_IN, "app_password_rejected",
                         _("iCloud did not accept the app-specific password. Make a "
                           "new one at account.apple.com (Sign-In and Security, "
                           "App-Specific Passwords) and enter it with Edit."))  # fmt: skip
        else:
            outcome.stop(pr.FAILED, "tool_failed",
                         _("vdirsyncer exited with status %s") % outcome.exit_code)  # fmt: skip


def write_config(job: Dict[str, Any], urls=None) -> str:
    """vdirsyncer's configuration (no secret in it), owner-only."""
    os.makedirs(job["session_dir"], mode=0o700, exist_ok=True)
    path = posixpath.join(job["session_dir"], "vdirsyncer.conf")
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(kind_layout.vdirsyncer_config(job, urls))
    return path


def local_size(directory: str, extension: str) -> tuple:
    """``(items, bytes)``: the ``.vcf`` or ``.ics`` files kept."""
    count = total = 0
    for root, _dirs, files in os.walk(directory):
        for name in files:
            if not name.endswith(extension):
                continue
            try:
                total += os.lstat(posixpath.join(root, name)).st_size
            except OSError:
                continue
            count += 1
    return count, total


async def run(
    executable: str,
    job: Dict[str, Any],
    *,
    secret: Callable[[str], Awaitable[str]],
    progress: Callable[[Dict[str, Any]], Awaitable[None]],
    urls=None,
) -> Dict[str, Any]:
    """One Contacts or Calendars job; the outcome as a dict."""
    state = DavRun(job, secret, progress)
    write_config(job, urls)
    try:
        for argv in kind_layout.vdirsyncer_steps(executable, job):
            state.prompts = 0  # each process asks once
            state.outcome.exit_code = await pr.run_process(
                argv, answer=state.answer, on_line=state.on_line,
                scrub=state.scrub, home=job["session_dir"], cwd=job["session_dir"],
            )  # fmt: skip
            if state.outcome.exit_code != 0:
                break
    except pr.Stop as stop:
        state.outcome.stop(stop.status, stop.reason, stop.message)
    finally:
        state._password = None  # pylint: disable=protected-access
    state.judge()
    extension = (urls or kind_layout.DAV_URLS)[job["kind"]][2]
    items, size = local_size(job["directory"], extension)
    result = state.outcome.as_dict()
    result.update(items_local=items, bytes_local=size)
    return result
