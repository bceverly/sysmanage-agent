# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Bounds on an ``execute_command_sequence`` (ROADMAP 28.2), checked for the
whole sequence before its first step runs, so a bad step never leaves the
earlier ones half-applied:

* at most MAX_STEPS steps;
* a shell or wait-condition timeout is a number of seconds from 1 up to a
  day (``shell_bounds``);
* a wait-condition interval is a number of seconds above 0 and at most an
  hour: 0 or a negative interval polled forever;
* the progress message type is one the agent sends, never a type the
  server picks;
* every step is an object of a known type with what that type needs (a
  command, or a deploy path and text content): a step that could only fail
  when it was reached left the steps before it applied (28.2 fuzz).
"""

from typing import Any, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.operations import protected_paths, shell_bounds
from src.sysmanage_agent.utils import log_redaction

MAX_STEPS = 500
MAX_INTERVAL = 3600
PROGRESS_TYPES = frozenset(
    {"command_sequence_progress", "child_host_creation_progress"}
)
DEFAULT_PROGRESS = "command_sequence_progress"
WAIT_TIMEOUT = 120
WAIT_INTERVAL = 5


def interval_seconds(value: Any) -> Optional[float]:
    """A wait-condition interval, or None when it is not an allowed one."""
    if value is None:
        return WAIT_INTERVAL
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if not 0 < seconds <= MAX_INTERVAL:  # also false for NaN
        return None
    return seconds


STEP_TYPES = ("shell", "deploy_file", "wait_condition")


def _text(value: Any) -> bool:
    """A non-empty string."""
    return isinstance(value, str) and bool(value)


def _command_refusal(kind: str, step: Dict[str, Any]) -> Optional[str]:
    """A shell or wait-condition step: a command and bounded timings."""
    if kind == "shell":
        if not _text(step.get("command")):
            return _("Empty shell command")
        if shell_bounds.timeout_seconds(step.get("timeout")) is None:
            return _("Invalid timeout")
        return None
    if not _text(step.get("command")):
        return _("Empty wait_condition command")
    if not isinstance(step.get("match", ""), str):
        return _("Invalid wait condition")
    # An explicit null is not the default here: the step reads it with
    # float(), which raised when the step was reached.
    timeout = step.get("timeout", WAIT_TIMEOUT)
    if timeout is None or shell_bounds.timeout_seconds(timeout) is None:
        return _("Invalid timeout")
    if interval_seconds(step.get("interval")) is None:
        return _("Invalid wait interval")
    return None


MAX_ID = 4294967294


def _utf8(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate: the write would fail
        return False
    return True


def _owner_ok(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, int)
        and (0 <= value <= MAX_ID)
    )


def file_spec_refusal(
    spec: Dict[str, Any], content_default: Any = None
) -> Optional[str]:
    """Why one file to deploy (a ``deploy_files`` entry or a ``deploy_file``
    step) is refused before anything is written, or None: a path, UTF-8 text
    content and numeric owners.  ``content_default``: what an absent
    ``content`` means (a step writes an empty file; an entry needs one)."""
    path = spec.get("path")
    content = spec.get("content", content_default)
    if not _text(path) or "\x00" in path:
        return _("A file to deploy needs a path and text content")
    # The agent's own settings, keys, rules and state (28.2).
    protected = protected_paths.protected_path(path)
    if protected:
        return protected_paths.refusal_message(protected)
    if not isinstance(content, str) or not _utf8(content):
        return _("A file to deploy needs a path and text content")
    if not all(
        _owner_ok(spec[key]) for key in ("owner_uid", "owner_gid") if key in spec
    ):
        return _("A file's owner must be a numeric uid and gid")
    expected = spec.get("expected_sha256")
    if expected is not None and not isinstance(expected, str):
        return _("A file's expected SHA-256 is not text")
    return None


def _step_refusal(step: Any) -> Optional[str]:
    if not isinstance(step, dict):
        return _("Unknown step type: %s") % type(step).__name__
    kind = step.get("type", "shell")
    if not isinstance(kind, str) or kind not in STEP_TYPES:
        return _("Unknown step type: %s") % log_redaction.one_line(kind, 64)
    if kind == "deploy_file":
        return file_spec_refusal(step, "")
    return _command_refusal(kind, step)


def steps_refusal(steps: Any) -> Optional[str]:
    """Why the sequence's steps are refused, or None."""
    if not isinstance(steps, list):
        return _("No steps provided")
    if len(steps) > MAX_STEPS:
        return _("Too many steps in the command sequence")
    for step in steps:
        refused = _step_refusal(step)
        if refused:
            return refused
    return None


def progress_type(value: Any) -> str:
    """The outbound progress message type: the server's choice only when it
    is one the agent sends anyway."""
    if isinstance(value, str) and value in PROGRESS_TYPES:
        return value
    return DEFAULT_PROGRESS
