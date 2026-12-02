# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run a tool that asks for its secrets on a prompt (server ROADMAP 27.5).

rclone and vdirsyncer, like icloudpd (``runner``), run as the agent's own
account in a session of their own with NO controlling terminal, so each
reads its passwords from stdin.  This reads their output as it comes and,
when the unread text ends in a prompt, asks the job's ``answer`` what to
write: a secret fetched from the server for this run only, the operator's
two-factor code, or a plain choice.  A secret is never in argv, the
environment, a file or a log; any kept line that should somehow carry one
is scrubbed first.  A prompt the job does not know stops the run (never a
hang, never a guess).
"""

import asyncio
import os
import signal
import time
from collections import deque
from typing import Any, Awaitable, Callable, Deque, Dict, List, Optional

OK, FAILED, NEEDS_SIGN_IN = "ok", "failed", "needs_sign_in"
TAIL_LINES = 60
READ_SIZE = 4096
LINE_LIMIT = 500


class Stop(Exception):
    """The run must end now, with this outcome."""

    def __init__(self, status: str, reason: str, message: str):
        super().__init__(message)
        self.status, self.reason, self.message = status, reason, message


class Scrubber:
    """Removes every secret given to a tool from any text kept."""

    def __init__(self) -> None:
        self._secrets: List[str] = []

    def add(self, secret: str) -> str:
        if secret and secret not in self._secrets:
            self._secrets.append(secret)
        return secret

    def __call__(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[redacted]")
        return text


class Outcome:
    """What a run did; ``as_dict`` is what the server is told."""

    def __init__(self) -> None:
        self.status: Optional[str] = None
        self.reason: Optional[str] = None
        self.message: Optional[str] = None
        self.exit_code: Optional[int] = None
        self.downloaded = 0
        self.present = 0
        self.failed = 0
        self.details: Dict[str, Any] = {}
        self.tail: Deque[str] = deque(maxlen=TAIL_LINES)
        self.started = time.monotonic()

    def stop(self, status: str, reason: Optional[str], message: Optional[str]):
        if self.status is None:
            self.status, self.reason, self.message = status, reason, message

    def as_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "message": self.message,
            "exit_code": self.exit_code,
            "downloaded": self.downloaded,
            "present": self.present,
            "failed": self.failed,
            "details": dict(self.details),
            "detail": "\n".join(self.tail),
            "duration": int(time.monotonic() - self.started),
        }


def child_env(home: str) -> Dict[str, str]:
    """A plain environment: no secret, nothing of the agent's but a proxy."""
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",
    }
    for name in ("TMPDIR", "TZ", "HTTPS_PROXY", "https_proxy", "SSL_CERT_FILE"):
        if os.environ.get(name):
            env[name] = os.environ[name]
    return env


# ``answer(pending, recent, idle)``: the unread partial line, the last few
# complete lines, and whether the tool has gone quiet -- rclone, whose stdout
# is no terminal, prints no prompt before it reads a line, so its questions
# are known by the lines before the silence.
Answer = Callable[[str, List[str], bool], Awaitable[Optional[str]]]
OnLine = Callable[[str], Awaitable[None]]
IDLE_SECONDS = 2.0
RECENT_LINES = 12


def _kill(process) -> None:
    if process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, AttributeError):
        try:
            process.kill()
        except ProcessLookupError:
            pass


async def _chunk(process) -> Optional[bytes]:
    """The next output, or None when the tool has been quiet a while."""
    try:
        return await asyncio.wait_for(process.stdout.read(READ_SIZE), IDLE_SECONDS)
    except asyncio.TimeoutError:
        return None


async def _read(process, answer: Answer, on_line: OnLine, scrub: Scrubber) -> None:
    pending = ""
    recent: Deque[str] = deque(maxlen=RECENT_LINES)
    while True:
        chunk = await _chunk(process)
        if chunk == b"":
            break
        idle = chunk is None
        if not idle:
            pending += chunk.decode("utf-8", "replace")
            *lines, pending = pending.split("\n")
            for line in lines:
                clean = scrub(line.rstrip("\r"))
                recent.append(clean)
                await on_line(clean)
        reply = await answer(pending, list(recent), idle)
        if reply is not None:
            process.stdin.write((reply + "\n").encode("utf-8"))
            await process.stdin.drain()
            await on_line(scrub(pending.strip()))  # the prompt, never the reply
            pending = ""
            recent.clear()
    if pending.strip():
        await on_line(scrub(pending))


async def run_process(  # pylint: disable=too-many-arguments
    argv: List[str],
    *,
    answer: Answer,
    on_line: OnLine,
    scrub: Scrubber,
    home: str,
    cwd: str = "/",
) -> int:
    """Run one tool to its end; its exit code.  ``Stop`` from ``answer`` or
    ``on_line`` kills it and is raised again."""
    process = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        start_new_session=True,  # no controlling terminal: prompts read stdin
        env=child_env(home),
        cwd=cwd,
    )
    try:
        await _read(process, answer, on_line, scrub)
    except BaseException:
        _kill(process)
        await process.wait()
        raise
    return await process.wait()


def keep(outcome: Outcome, line: str) -> None:
    """Keep one (already scrubbed) line in the tail, bounded."""
    text = line.strip()
    if text:
        outcome.tail.append(text[-LINE_LIMIT:])
