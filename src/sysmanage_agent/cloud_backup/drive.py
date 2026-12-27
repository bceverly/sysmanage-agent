# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""iCloud Drive by rclone's ``iclouddrive`` backend (server ROADMAP 27.5).

* **connect** -- a new rclone configuration in the account's session
  directory, ENCRYPTED with a key the server keeps in OpenBAO (``drive_key``),
  then the remote made in it.  rclone asks, on stdin: the configuration
  password (the key), the Apple ID password (``password``) and Apple's
  two-factor code, which the operator types into SysManage and the server
  relays (as icloudpd's).  The trust token rclone keeps lasts about 30 days.
* **download** -- ``rclone copy`` into ``icloud-<id>/drive``; rclone asks only
  for the configuration password.  An expired trust token, or Apple refusing
  the sign-in, is ``needs_sign_in``, never "nothing new"; Apple's throttling
  is ``apple_busy`` (the server waits it out, as for photos).

rclone's prompts and log lines here are from its 1.76.0 source; the live
sign-in against a real Apple ID is still to be proven (the 27.5 spike).
"""

import json
import re
import time
from typing import Any, Awaitable, Callable, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.cloud_backup import kind_layout
from src.sysmanage_agent.cloud_backup import prompt_runner as pr

CODE_POLL_SECONDS = 3
# How often a running copy tells the server it is alive (rclone's stats come
# every 30 s; the server fails a run silent for hours).
PROGRESS_SECONDS = 60
CODE_WAIT_SECONDS = 15 * 60

# What rclone 1.76.0 prints when it waits for an answer.
_PASSWORD = re.compile(r"(?:^|\n)password:\s*$")
_CONFIG_PASSWORD_CONTEXT = re.compile(r"configuration password", re.IGNORECASE)
_APPLE_PASSWORD_CONTEXT = re.compile(r"(Enter|Confirm) the password", re.IGNORECASE)
# rclone's stdout is no terminal, so it prints no "name>" before reading a
# line: a question is known by the lines it printed before going quiet.
_OPTION = re.compile(r"^Option (\w+)\.\Z", re.ASCII)
_ASKS = ("Enter a ", "Choose a number from below", "Press Enter")
# Option questions and their fixed answers (the Apple ID is the job's own).
_FIXED = {"service": "drive"}
_CODE_OPTIONS = ("config_2fa", "config_2fa_sms")
_PHONE_OPTION = "config_2fa_phone"
# Menus (CommandDefault) by their last choice line, and the choice made.
_MENUS = (
    ("g) Generate random password", "y"),  # type in the Apple ID password
    ("n) No, leave this optional password blank", "y"),
    ("n) No (default)", "n"),  # "Edit advanced config?": no
    ("d) Delete this remote", "y"),  # "Keep this remote?": yes
)

SIGN_IN_MARKERS = (
    "trust token expired", "missing icloud trust token", "please reauth",
    "rclone config reconnect", "Invalid email/password", "invalid_grant",
    "401 Unauthorized", "status code 401", "auth session state lost",
    "Couldn't decrypt configuration",
)  # fmt: skip
CODE_MARKERS = ("Incorrect verification code", "-21669", "verification code")
WEB_ACCESS_MARKERS = (
    "Access iCloud Data on the Web", "ZONE_NOT_FOUND",
    "Advanced Data Protection", "PCS cookies",
)  # fmt: skip
APPLE_BUSY_MARKERS = ("503 Service Unavailable", "status code 503", "429 Too Many")
# The storage host could not reach Apple at all (seen with rclone 1.76.0's
# sign-in, 2026-12-01: "authStart: Get ...: dial tcp ...: connection refused").
NETWORK_MARKERS = ("dial tcp", "no such host", "connection refused", "i/o timeout")


class DriveRun:  # pylint: disable=too-many-instance-attributes
    """One Drive job's prompts and output."""

    def __init__(
        self,
        job: Dict[str, Any],
        secret: Callable[[str], Awaitable[str]],
        code: Callable[[], Awaitable[Optional[str]]],
        progress: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        self.job = job
        self.secret = secret
        self.code = code
        self.progress = progress
        self.outcome = pr.Outcome()
        self.scrub = pr.Scrubber()
        self._held: Dict[str, str] = {}
        self.code_given = False
        self.stats: Dict[str, Any] = {}
        self._reported_at = 0.0

    async def _secret(self, which: str) -> str:
        """Each secret fetched once per job, then held in memory only."""
        if which not in self._held:
            try:
                value = await self.secret(which)
            except Exception as error:  # pylint: disable=broad-except
                raise pr.Stop(pr.FAILED, "password_unavailable",
                              _("The %(secret)s could not be had from the "
                                "server: %(error)s")
                              % {"secret": which, "error": error}) from error  # fmt: skip
            self._held[which] = self.scrub.add(value)
        return self._held[which]

    async def _password(self, pending: str) -> str:
        before = pending[: pending.rfind("password:")]
        context = before.strip().splitlines()[-1] if before.strip() else ""
        if _CONFIG_PASSWORD_CONTEXT.search(context):
            return await self._secret("drive_key")
        if _APPLE_PASSWORD_CONTEXT.search(context) and self.job["action"] == "connect":
            return await self._secret("password")
        if "configuration password" in pending.lower():
            return await self._secret("drive_key")
        raise pr.Stop(pr.FAILED, "unexpected_prompt",
                      _("rclone asked for a password SysManage does not give it"))  # fmt: skip

    async def _code(self) -> str:
        if self.job["action"] != "connect":
            raise pr.Stop(pr.NEEDS_SIGN_IN, "session_expired",
                          _("Apple wants a new sign-in for iCloud Drive. Press "
                            "Connect and enter the two-factor code."))  # fmt: skip
        if self.code_given:
            raise pr.Stop(pr.NEEDS_SIGN_IN, "code_rejected",
                          _("Apple did not accept the two-factor code."))  # fmt: skip
        await self._report("waiting_code")
        waited = 0.0
        while waited < CODE_WAIT_SECONDS:
            value = await self.code()
            if value:
                self.code_given = True
                await self._report("signing_in")
                return value
            await _sleep(CODE_POLL_SECONDS)
            waited += CODE_POLL_SECONDS
        raise pr.Stop(pr.NEEDS_SIGN_IN, "no_code",
                      _("No two-factor code was entered in time."))  # fmt: skip

    async def answer(self, pending: str, recent, idle: bool) -> Optional[str]:
        """What to write for the question rclone is waiting on, if any."""
        if _PASSWORD.search(pending):
            text = "\n".join(recent[-2:] + [pending])
            return await self._password(text)
        if not idle or pending.strip() or not recent:
            return None
        last = recent[-1].strip()
        for line, choice in _MENUS:
            if last.startswith(line):
                return choice
        option = _last_option(recent)
        if option is None or not any(ask in "\n".join(recent) for ask in _ASKS):
            return None  # quiet, but not a question: rclone is working
        return await self._option(option)

    async def _option(self, name: str) -> str:
        if name == "apple_id":
            return self.job["apple_id"]
        if name in _FIXED:
            return _FIXED[name]
        if name in _CODE_OPTIONS:
            return await self._code()
        if name == _PHONE_OPTION:
            return "1"  # the first trusted number; its code is relayed as above
        raise pr.Stop(pr.FAILED, "unexpected_prompt",
                      _("rclone asked a question SysManage does not answer: %s")
                      % name)  # fmt: skip

    async def _report(self, phase: str) -> None:
        try:
            await self.progress({"phase": phase, "downloaded": self.outcome.downloaded,
                                 "present": self.outcome.present,
                                 "failed": self.outcome.failed})  # fmt: skip
        except Exception:  # pylint: disable=broad-except
            pass  # progress is a courtesy

    async def on_line(  # NOSONAR - async required by caller interface
        self, line: str
    ) -> None:
        """Count one line of rclone's JSON log (or plain text), keep it."""
        message, level = line, None
        if line.startswith("{"):
            try:
                entry = json.loads(line)
            except ValueError:
                entry = None
            if isinstance(entry, dict):
                message = str(entry.get("msg", ""))
                level = entry.get("level")
                self._count(entry, message)
                if isinstance(entry.get("stats"), dict):
                    await self._heartbeat()
        if level == "debug":
            return
        pr.keep(self.outcome, line if level is None else f"{level}: {message}")

    async def _heartbeat(self) -> None:
        """Tell the server the copy is alive, at most every PROGRESS_SECONDS.

        rclone prints its stats every 30 s; before this nothing reached the
        server during a download, so a first full copy that ran longer than
        the server's 12-hour silence limit was failed as stuck while rclone
        was still copying (2026-12-04)."""
        now = time.monotonic()
        if now - self._reported_at < PROGRESS_SECONDS:
            return
        self._reported_at = now
        self.outcome.present = max(0, int(self.stats.get("checks") or 0))
        await self._report("downloading")

    def _count(self, entry: Dict[str, Any], message: str) -> None:
        if message.startswith(("Copied (new)", "Copied (replaced")):
            self.outcome.downloaded += 1
        if isinstance(entry.get("stats"), dict):
            self.stats = entry["stats"]

    def judge(self) -> None:
        """The run's status from its exits and output, unless decided."""
        outcome = self.outcome
        if outcome.status is not None:
            return
        text = "\n".join(outcome.tail)
        if outcome.exit_code == 0 or self._partial(text):
            outcome.failed = int(self.stats.get("errors") or 0)
            outcome.present = max(0, int(self.stats.get("checks") or 0))
            outcome.stop(pr.OK, "some_failed" if outcome.failed else None,
                         _("%d file(s) could not be downloaded; they are tried "
                           "again next time") % outcome.failed
                         if outcome.failed else None)  # fmt: skip
            return
        judge_failure(outcome, text, self.job["action"])

    def _partial(self, text: str) -> bool:
        """rclone exits 1 when any file failed, however many were copied: a
        download that copied files and failed only some, for no reason that
        stops every file (sign-in, Apple busy, no network), is a good run
        with those files counted and tried again next time -- not "Failed"
        for the whole of iCloud Drive."""
        lowered = text.lower()
        stopping = (
            SIGN_IN_MARKERS + APPLE_BUSY_MARKERS + WEB_ACCESS_MARKERS + NETWORK_MARKERS
        )
        return (
            self.job["action"] == "download"
            and self.outcome.exit_code == 1
            and int(self.stats.get("errors") or 0) > 0
            and int(self.stats.get("transfers") or 0)
            + int(self.stats.get("checks") or 0)
            > 0
            and not any(m.lower() in lowered for m in stopping)
        )


def _last_option(recent) -> Optional[str]:
    """The option rclone is asking about: its last "Option NAME." line."""
    for line in reversed(recent):
        match = _OPTION.match(line.strip())
        if match:
            return match.group(1)
    return None


def judge_failure(outcome: pr.Outcome, text: str, action: str) -> None:
    """A failed rclone run, read from what it said."""
    lowered = text.lower()
    if any(m.lower() in lowered for m in APPLE_BUSY_MARKERS):
        outcome.stop(pr.FAILED, "apple_busy",
                     _("Apple is limiting downloads for this account. Nothing is "
                       "lost: the download is tried again after a cooldown."))  # fmt: skip
    elif action == "connect" and any(m.lower() in lowered for m in CODE_MARKERS):
        outcome.stop(pr.NEEDS_SIGN_IN, "code_rejected",
                     _("Apple did not accept the two-factor code."))  # fmt: skip
    elif any(m.lower() in lowered for m in SIGN_IN_MARKERS):
        outcome.stop(pr.NEEDS_SIGN_IN, "auth_failed",
                     _("Apple did not accept the iCloud Drive sign-in. Check the "
                       "Apple ID password, then press Connect and enter the "
                       "two-factor code."))  # fmt: skip
    elif any(m.lower() in lowered for m in WEB_ACCESS_MARKERS):
        outcome.stop(pr.FAILED, "web_access_off",
                     _("iCloud data is not reachable from the web for this account. "
                       "With Advanced Data Protection on, turn on \"Access iCloud "
                       "Data on the Web\" on the iPhone (Settings, your name, "
                       "iCloud), then try again."))  # fmt: skip
    elif any(m in lowered for m in NETWORK_MARKERS):
        outcome.stop(pr.FAILED, "no_network",
                     _("The storage host could not reach iCloud. Check its "
                       "internet connection, then try again."))  # fmt: skip
    else:
        outcome.stop(pr.FAILED, "tool_failed",
                     _("rclone exited with status %s") % outcome.exit_code)  # fmt: skip


async def _sleep(seconds: float) -> None:
    # pylint: disable=import-outside-toplevel
    import asyncio

    await asyncio.sleep(seconds)


async def run(
    executable: str,
    job: Dict[str, Any],
    *,
    secret: Callable[[str], Awaitable[str]],
    code: Callable[[], Awaitable[Optional[str]]],
    progress: Callable[[Dict[str, Any]], Awaitable[None]],
) -> Dict[str, Any]:
    """One Drive job (connect or download); the outcome as a dict."""
    state = DriveRun(job, secret, code, progress)
    if job["action"] == "connect":
        steps = kind_layout.rclone_connect_steps(executable, job)
    else:
        steps = [kind_layout.rclone_copy(executable, job)]
    try:
        for argv in steps:
            state.outcome.exit_code = await pr.run_process(
                argv, answer=state.answer, on_line=state.on_line,
                scrub=state.scrub, home=job["session_dir"], cwd=job["session_dir"],
            )  # fmt: skip
            if state.outcome.exit_code != 0:
                break
    except pr.Stop as stop:
        state.outcome.stop(stop.status, stop.reason, stop.message)
    finally:
        state._held.clear()  # pylint: disable=protected-access
    state.judge()
    return state.outcome.as_dict()
