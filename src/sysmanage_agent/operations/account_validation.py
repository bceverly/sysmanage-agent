# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What the server may ask the agent to create or delete as an account.

The names, ids and full names of ``create_host_user`` / ``create_host_group``
(and the names of the deletes) go into argv of useradd, pw, dscl and
``net user``.  Checked here, before any platform code runs (ROADMAP 28.2):

* a name follows the POSIX portable user-name grammar (letters, digits,
  ``_ . -``, not starting with ``-``, at most 32), so it can never be read
  as an option or as a path element of ``/Users/<name>``; Windows names
  follow Windows' own rules instead (spaces are allowed there);
* an id is a whole number, never 0 (no second root), and on macOS never
  below 500 (the range macOS keeps for itself);
* a full name holds no control characters (and no ``:`` where it lands in
  /etc/passwd).

The same rules the root helper applies to its ``user_add`` op.
"""

import re
from typing import Any, Dict, Optional

from src.i18n import _

# \Z, not $: "$" also matches before a trailing newline.
POSIX_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\Z")
# re.ASCII: \d is 0-9 only (any Unicode digit otherwise).
GROUP_REF = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_.-]{0,31}|\d{1,10})\Z", re.ASCII)

# Characters Windows refuses in a local user or group name.
_WINDOWS_FORBIDDEN = frozenset('"/\\[]:;|=,+*?<>@')
_WINDOWS_USER_MAX = 20
_WINDOWS_GROUP_MAX = 256

MAX_ID = 4294967294
MACOS_MIN_ID = 500
_FULL_NAME_MAX = 256


def _has_control(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _windows_name_ok(name: str, longest: int) -> bool:
    if not name or len(name) > longest or name.strip(" .") == "":
        return False
    if name[0] in "-/" or _has_control(name):
        return False
    return not any(char in _WINDOWS_FORBIDDEN for char in name)


def name_ok(name: Any, system: str, group: bool = False) -> bool:
    """Whether ``name`` is an account name the agent will act on."""
    if not isinstance(name, str):
        return False
    if system == "Windows":
        return _windows_name_ok(
            name, _WINDOWS_GROUP_MAX if group else _WINDOWS_USER_MAX
        )
    return bool(POSIX_NAME.match(name))


def id_ok(value: Any, system: str) -> bool:
    """Whether a requested uid or gid may be used (absent is fine)."""
    if value in (None, ""):
        return True
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return False
    text = str(value)
    if not text.isdigit():
        return False
    lowest = MACOS_MIN_ID if system == "Darwin" else 1
    return lowest <= int(text) <= MAX_ID


def _full_name_ok(value: Any, system: str) -> bool:
    if value in (None, ""):
        return True
    if not isinstance(value, str) or len(value) > _FULL_NAME_MAX:
        return False
    if _has_control(value):
        return False
    return system in ("Windows", "Darwin") or ":" not in value


def _primary_group_ok(value: Any, system: str) -> bool:
    """A primary group by name or number, never gid 0 (root's group)."""
    if value in (None, "") or system == "Windows":
        return True
    if not isinstance(value, str) or not GROUP_REF.match(value):
        return False
    return not (value.isdigit() and int(value) == 0)


def _refusal(message: str) -> Dict[str, Any]:
    return {"success": False, "error": message}


def check_new_user(parameters: Dict[str, Any], system: str) -> Optional[Dict]:
    """The refusal for a ``create_host_user`` the agent must not run."""
    if not name_ok(parameters.get("username"), system):
        return _refusal(_("Refused: not a valid user name"))
    if not id_ok(parameters.get("uid"), system):
        return _refusal(_uid_message(system))
    if not _primary_group_ok(parameters.get("primary_group"), system):
        return _refusal(_("Refused: not a valid primary group"))
    if not _full_name_ok(parameters.get("full_name"), system):
        return _refusal(_("Refused: the full name holds characters it may not"))
    return None


def check_new_group(parameters: Dict[str, Any], system: str) -> Optional[Dict]:
    """The refusal for a ``create_host_group`` the agent must not run."""
    if not name_ok(parameters.get("group_name"), system, group=True):
        return _refusal(_("Refused: not a valid group name"))
    if not id_ok(parameters.get("gid"), system):
        return _refusal(_uid_message(system))
    return None


def check_name(name: Any, system: str, group: bool = False) -> Optional[Dict]:
    """The refusal for a delete whose name is not an account name."""
    if name_ok(name, system, group):
        return None
    if group:
        return _refusal(_("Refused: not a valid group name"))
    return _refusal(_("Refused: not a valid user name"))


def _uid_message(system: str) -> str:
    if system == "Darwin":
        return _("Refused: on macOS a uid or gid must be 500 or above")
    return _("Refused: a uid or gid must be a whole number above 0")
