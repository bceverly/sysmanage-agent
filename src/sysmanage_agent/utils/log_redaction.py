# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Keep secrets out of the agent's logs and diagnostics bundles (ROADMAP 28.2).

Commands carry secrets: a new user's password, an Ubuntu Pro token, an
armored GPG key, a script body, the contents of deployed files.  The agent
used to log every command's full parameters at INFO, and DEBUG logged every
raw frame; ``collect_diagnostics`` then shipped that log, and a server could
point the log at a remote syslog host.

One set of rules, used everywhere:

* ``describe_parameters`` -- what the message processor logs for a command:
  the parameter NAMES, with values only for a short allow-list of harmless
  keys.
* ``redact`` -- a copy of a structure with every value under a secret-looking
  key replaced and every string passed through ``redact_text``.  Diagnostics
  bundles go through it before they leave the host.
* ``redact_text`` -- PEM blocks, ``Bearer`` tokens, ``secret_key: value``
  pairs and the tail of the old full-parameter log lines.
* ``RedactingFilter`` -- ``redact_text`` on every record a log handler emits
  (file, console, journald, syslog, remote syslog), so a log call anywhere
  that formats a secret-named pair cannot write it in clear.
"""

import logging
import re
from typing import Any, List, Optional, Tuple

REDACTED = "[REDACTED]"

# Key-name fragments whose values are never logged or shipped.
_SECRET_NAME = re.compile(
    r"pass(?:word|wd|phrase)?|secret|token|credential|private|armored|content"
    r"|api[_-]?key|access[_-]?key|authorization|cookie|signature"
    r"|(?:^|[_.-])keys?(?:$|[_.-])",
    re.IGNORECASE,
)

# Keys whose values describe WHAT a command does, never a secret.  Only
# these values reach the log; every other parameter is logged by name.
SAFE_VALUE_KEYS = frozenset(
    {
        "action",
        "collection_id",
        "collection_types",
        "command_type",
        "execution_id",
        "execution_uuid",
        "group_name",
        "package_manager",
        "package_name",
        "plan_id",
        "script_name",
        "service_name",
        "services",
        "shell_type",
        "target_username",
        "timeout",
        "username",
    }
)

_VALUE_LIMIT = 80
_NAME_LIMIT = 64

_PEM_END = r"-----END [A-Z0-9 ]+-----"
# A PEM block: its BEGIN line, everything up to the first END line, and that
# END line; with no END line, everything to the end of the text.
_PEM = re.compile(
    rf"-----BEGIN [A-Z0-9 ]+-----(?:(?!{_PEM_END}).)*(?:{_PEM_END})?", re.DOTALL
)
# [A-Z] is case-insensitive here, so it covers a-z as well.
_BEARER = re.compile(r"\b(bearer|basic)\s+[A-Z0-9._~+/=-]+", re.IGNORECASE)
# Old full-dump log lines: everything after the marker, to the end of the line.
# Two patterns, each applied in turn: "with parameters:" in any case, and
# "Received:" in this case only.  The result is the same as one pattern
# cutting the line after whichever marker comes first.
_DUMP_MARKERS = (
    re.compile(r"(with (?:parameters|params|data):)[^\n]*", re.IGNORECASE),
    re.compile(r"(\bReceived:)[^\n]*"),
)
# A "key: value" or "key=value" pair whose key names a secret.  Found in
# linear steps rather than one pattern: a single regex with an open run
# before the secret word ("[\\w.-]*?password[\\w.-]*") tried it from every
# character of a long word, so one 20 KB blob in command output took seconds
# to scrub (quadratic).  A key is a whole word (never part of one), with the
# quote before it if there is one; each word is read once, and what may
# follow it (a closing quote, then ":" or "=") is matched only at its end,
# so no pattern is ever retried from inside a run it already read.
_KEY_WORD = re.compile(r"(?<![\w.-])[\w.-]+")
_KEY_TAIL = re.compile(r"""(?:\\?["'])?(?P<sep>\s*[:=]\s*)""")
_SECRET_WORD = re.compile(
    r"""pass(?:word|wd|phrase)?|secret|token|credential|private|armored"""
    r"""|content|api[_-]?key|access[_-]?key|authorization|cookie|_keys?\b""",
    re.IGNORECASE,
)
_PAIR_VALUE = re.compile(
    r"""\\"(?:[^"\\\n]|\\[^"\n])*(?:\\")?"""
    r"""|"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?"""
    r"""|\{[^{}\n]*\}?|\[[^\[\]\n]*\]?|[^\s,;&}\]]+""",
    re.IGNORECASE,
)


def is_secret_key(name: Any) -> bool:
    """Does a key with this name hold a secret (by its name)?"""
    return isinstance(name, str) and bool(_SECRET_NAME.search(name))


def one_line(value: Any, limit: int = _VALUE_LIMIT) -> str:
    """``value`` as one short printable line (no newline can forge a log line)."""
    text = value if isinstance(value, str) else repr(value)
    text = text.encode("unicode_escape", "replace").decode("ascii", "replace")
    return text if len(text) <= limit else text[:limit] + "..."


def _shown_value(key: Any, value: Any) -> bool:
    if key not in SAFE_VALUE_KEYS or is_secret_key(key):
        return False
    if isinstance(value, (list, tuple)):
        return all(isinstance(item, (str, int, float, bool)) for item in value)
    return isinstance(value, (str, int, float, bool)) or value is None


def _describe_one(key: Any, value: Any) -> str:
    name = one_line(str(key), _NAME_LIMIT)
    if _shown_value(key, value):
        return f"{name}={one_line(value)}"
    if isinstance(value, (list, tuple)):
        return f"{name}[{len(value)}]"
    if isinstance(value, dict):
        return f"{name}{{{len(value)}}}"
    return name


def describe_parameters(parameters: Any) -> str:
    """A command's parameters as they may be logged: names, plus the values
    of ``SAFE_VALUE_KEYS`` only (lists and mappings as their size)."""
    if not isinstance(parameters, dict) or not parameters:
        return "no parameters"
    return ", ".join(
        _describe_one(key, parameters[key]) for key in sorted(parameters, key=str)
    )


def _next_key(text: str, pos: int) -> Optional[Tuple[int, int, str]]:
    """The first ``key: `` / ``key=`` at or after ``pos``: ``(start of the
    key, end of the key and separator, separator)``, or None."""
    for word in _KEY_WORD.finditer(text, pos):
        tail = _KEY_TAIL.match(text, word.end())
        if tail:
            start = word.start()
            if start > pos and text[start - 1] in "\"'":
                start -= 1  # the key's opening quote
            return start, tail.end(), tail.group("sep")
    return None


def _redact_pairs(text: str) -> str:
    """Every secret-named pair's value replaced; the key and separator kept."""
    out: List[str] = []
    done = 0
    found = _next_key(text, 0)
    while found:
        start, end, sep = found
        key = text[start : end - len(sep)]
        # The value is read only for a secret key: reading every key's value
        # made "a=a=a=..." quadratic.
        secret = _SECRET_WORD.search(key.strip("\"'\\"))
        value = _PAIR_VALUE.match(text, end) if secret else None
        if value:
            quote = value.group()[0] if value.group()[:1] in ("'", '"') else ""
            out.append(text[done:start])
            out.append(f"{key}{sep}{quote}{REDACTED}{quote}")
            done = value.end()
            found = _next_key(text, done)
        else:
            found = _next_key(text, end)
    out.append(text[done:])
    return "".join(out)


def redact_text(text: Any) -> Any:
    """``text`` with secrets cut out; non-strings are returned unchanged."""
    if not isinstance(text, str) or not text:
        return text
    text = _PEM.sub("[REDACTED PEM BLOCK]", text)
    for marker in _DUMP_MARKERS:
        text = marker.sub(lambda match: f"{match.group(1)} {REDACTED}", text)
    text = _BEARER.sub(lambda match: f"{match.group(1)} {REDACTED}", text)
    return _redact_pairs(text)


def redact(value: Any, _depth: int = 0) -> Any:
    """A copy of ``value`` with secret-named keys' values replaced and every
    string run through ``redact_text``.  Very deep structures are cut off
    rather than recursed into without bound."""
    if _depth > 32:
        return REDACTED
    if isinstance(value, dict):
        return {
            key: (
                REDACTED
                if is_secret_key(key) and item not in (None, "", [], {})
                else redact(item, _depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, _depth + 1) for item in value]
    return redact_text(value)


class RedactingFilter(logging.Filter):  # pylint: disable=too-few-public-methods
    """Run ``redact_text`` over each record's message before a handler
    writes it.  Never drops a record."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact ``record`` in place; always ``True`` (keep the record)."""
        _redact_record(record)
        return True


def _redact_record(record: logging.LogRecord) -> None:
    """Replace ``record``'s message with its redacted text, if that differs.
    A record whose message cannot be formatted is left alone: the handler
    reports the formatting error itself."""
    try:
        message = record.getMessage()
    except Exception:  # pylint: disable=broad-exception-caught
        return
    cleaned = redact_text(message)
    if cleaned != message:
        record.msg = cleaned
        record.args = None


def attach_redaction(logger: logging.Logger) -> None:
    """Put a ``RedactingFilter`` on every handler of ``logger`` (once)."""
    for handler in logger.handlers:
        if not any(isinstance(item, RedactingFilter) for item in handler.filters):
            handler.addFilter(RedactingFilter())
