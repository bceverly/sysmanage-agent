# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's side of its narrow root helper (``sysmanage-agent-helper``).

An agent that reaches root through its sudoers allowlist (``privilege_mode()
== "sudo"``) applies configuration profiles, imports and removes OpenPGP keys
in a named user's (or root's) keyring, and quarantines or restores another
user's file through one root-owned helper (``installer/common/agent-helper``),
which checks every request against its own root-owned rules before acting.
The request goes on the helper's standard input as JSON; sudoers allows the
helper with one fixed word, ``request``, and nothing else.

A root agent (Alpine, OpenBSD, macOS) keeps its direct path, and so does a
host without the helper (a source checkout, an older package).  The helper's
answer is a dict: ``{"ok": True, ...}`` or ``{"ok": False, "code", "detail"}``.
"""

import asyncio
import contextvars
import json
import logging
import os
import shlex
import subprocess  # nosec B404 # the helper's fixed argv
from typing import Any, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.core import agent_privileges

# Its own root-owned name, never inside the agent's directory (the agent's
# user owns /opt/sysmanage-agent): a helper it could rewrite would be root.
HELPER_PATHS = (
    "/usr/sbin/sysmanage-agent-helper",  # Linux packages
    "/usr/local/sbin/sysmanage-agent-helper",  # FreeBSD, OpenBSD, macOS
    "/usr/pkg/sbin/sysmanage-agent-helper",  # NetBSD
)
VERB = "request"
DEFAULT_TIMEOUT = 300
# Refusal and failure codes the helper answers with when it cannot run.
CODE_NO_ANSWER = "helper_failed"
# The helper's rules file has no section for the op, and it is not one the
# helper adds by itself (a section newer than the file's "version": upgrade-rules
# in agent-helper-crypto), so default deny refuses it: the answer names what to add.
CODE_SECTION_MISSING = "rules_section_missing"

logger = logging.getLogger(__name__)

# The server's message being handled, signature and all: a signed playbook is
# handed to the helper inside it, so the helper checks the server's own
# signature rather than taking the agent's word for the playbook.
_CURRENT_MESSAGE: contextvars.ContextVar = contextvars.ContextVar(
    "sysmanage_current_message", default=None
)
# The agent handling it: its saved command-keys document goes with the
# message, so the helper can check the server's signature under its own pin.
_CURRENT_AGENT: contextvars.ContextVar = contextvars.ContextVar(
    "sysmanage_current_agent", default=None
)


def set_current_message(message: Optional[Dict[str, Any]], agent: Any = None):
    """Mark ``message`` (and the agent handling it) as the one being
    handled; returns the reset token."""
    return _CURRENT_MESSAGE.set(message), _CURRENT_AGENT.set(agent)


def reset_current_message(token) -> None:
    if isinstance(token, tuple):
        _CURRENT_MESSAGE.reset(token[0])
        _CURRENT_AGENT.reset(token[1])
        return
    _CURRENT_MESSAGE.reset(token)


def signed_fields(agent: Any = None) -> Dict[str, Any]:
    """The server's signed message being handled and its command keys, as
    the helper's signed ops take them (``envelope``, ``announcement``)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import command_guard

    agent = agent if agent is not None else _CURRENT_AGENT.get()
    return {"envelope": current_message(),
            "announcement": command_guard.signed_document(agent)}  # fmt: skip


def explain(answer: Dict[str, Any]) -> Dict[str, Any]:
    """A refusal for a missing rules section, said so the admin can fix it:
    which section to add, to which file, and its text (default deny stays)."""
    if answer.get("code") != CODE_SECTION_MISSING:
        return answer
    example = answer.get("example")
    text = json.dumps(example)[1:-1] if isinstance(example, dict) else ""
    detail = _(
        'The root helper refused this because its rules file %(file)s has no '
        '"%(section)s" section, and the helper adds only a section the file has '
        "never had (never one that was removed, and nothing to a file without a "
        '"version"). As root, add this to that file and try again: %(text)s'
    ) % {"file": answer.get("rules_file") or "", "section": answer.get("section") or "",
         "text": text}  # fmt: skip
    return {**answer, "detail": detail}


def reason(answer: Dict[str, Any]) -> str:
    """Why the helper said no, for a report."""
    return str(answer.get("detail") or answer.get("code") or CODE_NO_ANSWER)


def current_message() -> Optional[Dict[str, Any]]:
    """The server message being handled (None outside a command)."""
    return _CURRENT_MESSAGE.get()


def current_agent() -> Any:
    """The agent handling the current message (None outside a command)."""
    return _CURRENT_AGENT.get()


def find_helper(exists=os.path.exists) -> Optional[str]:
    """The installed helper, or None."""
    return next((path for path in HELPER_PATHS if exists(path)), None)


def available(exists=os.path.exists) -> bool:
    """Use the helper: the agent elevates through sudo (doas) and the helper
    is installed.  Root agents and Windows keep their direct paths."""
    if agent_privileges.privilege_mode() != agent_privileges.PRIV_SUDO:
        return False
    return find_helper(exists) is not None


def shell_request(payload: Dict[str, Any]) -> Optional[str]:
    """``request`` as one step of a shell command line the agent runs later
    (a release upgrade, a FIPS switch): the JSON piped to the elevated
    helper, whose exit status is 0 only when it did it.  None without a
    helper."""
    helper = find_helper()
    if helper is None:
        return None
    text = shlex.quote(json.dumps(payload, separators=(",", ":")))
    return f"printf '%s\\n' {text} | {shlex.join(agent_privileges.elevate([helper, VERB]))}"


def parse_answer(stdout: bytes, returncode: int) -> Dict[str, Any]:
    """The helper's JSON answer; a structured failure when there is none."""
    text = (stdout or b"").decode("utf-8", "replace").strip()
    try:
        answer = json.loads(text.splitlines()[-1]) if text else None
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        return {
            "ok": False,
            "code": CODE_NO_ANSWER,
            "detail": f"the root helper gave no answer (exit {returncode})",
        }
    return explain(answer)


def _warn(payload: Dict[str, Any], answer: Dict[str, Any], err: bytes) -> None:
    if not answer.get("ok"):
        logger.warning(
            "Root helper %s: %s (%s) %s",
            payload.get("op"),
            answer.get("code"),
            answer.get("detail"),
            (err or b"").decode("utf-8", "replace")[-300:],
        )


def request_sync(
    payload: Dict[str, Any], timeout: int = DEFAULT_TIMEOUT
) -> Dict[str, Any]:
    """``request`` for blocking code (a thread, the detached off-site run)."""
    helper = find_helper()
    if helper is None:
        return {"ok": False, "code": CODE_NO_ANSWER, "detail": "no root helper"}
    try:
        done = subprocess.run(  # nosec B603 # fixed argv, the request on stdin
            agent_privileges.elevate([helper, VERB]),
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "timeout", "detail": "the root helper timed out"}
    except OSError as error:
        return {"ok": False, "code": CODE_NO_ANSWER, "detail": str(error)}
    answer = parse_answer(done.stdout, done.returncode)
    _warn(payload, answer, done.stderr)
    return answer


async def request(
    payload: Dict[str, Any],
    timeout: int = DEFAULT_TIMEOUT,  # NOSONAR S7497 - kills the helper on expiry
) -> Dict[str, Any]:
    """Send one request to the helper and return its answer (never raises
    for the helper itself failing).

    ``timeout`` is a parameter rather than a caller's ``asyncio.timeout()``:
    on expiry the helper process is killed and reaped here, which a
    cancellation from outside would skip (leaving a root child running)."""
    helper = find_helper()
    if helper is None:
        return {"ok": False, "code": CODE_NO_ANSWER, "detail": "no root helper"}
    argv = agent_privileges.elevate([helper, VERB])
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(
                proc.communicate(json.dumps(payload).encode("utf-8")), timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return {
                "ok": False,
                "code": "timeout",
                "detail": "the root helper timed out",
            }
    except OSError as error:
        return {"ok": False, "code": CODE_NO_ANSWER, "detail": str(error)}
    answer = parse_answer(out, proc.returncode)
    _warn(payload, answer, err)
    return answer
