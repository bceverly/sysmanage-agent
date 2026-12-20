# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which Ubuntu release upgrades a host's own policy allows (2026-12-20).

Ubuntu keeps the policy in ``/etc/update-manager/release-upgrades``:
``Prompt=lts`` (from one LTS release to the next only), ``Prompt=normal``
(every release) or ``Prompt=never``.  ``do-release-upgrade -c`` already
reads it, but SysManage checks it again for itself, so a host set to LTS
only is never offered an interim release (26.04 -> 26.10) whatever the
tool or its announcement file says, and nothing older than or equal to the
running release is ever offered.
"""

import re
from typing import Callable, Optional, Tuple

POLICY_FILE = "/etc/update-manager/release-upgrades"
LTS, NORMAL, NEVER = "lts", "normal", "never"
_PROMPT = re.compile(r"^\s*Prompt\s*=\s*(\w+)\s*$", re.IGNORECASE | re.MULTILINE)
_VERSION = re.compile(r"^(\d+)\.(\d+)")


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(65536)
    except OSError:
        return ""


def prompt(read: Callable[[str], str] = _read) -> str:
    """The host's policy.  An LTS install ships the file with ``Prompt=lts``;
    with no readable setting this is ``normal``, as for the tool itself."""
    match = _PROMPT.search(read(POLICY_FILE) or "")
    value = match.group(1).lower() if match else NORMAL
    return value if value in (LTS, NORMAL, NEVER) else NORMAL


def _key(version: str) -> Optional[Tuple[int, int]]:
    match = _VERSION.match(str(version or "").strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def is_lts(version: str) -> bool:
    """Ubuntu LTS releases are the April release of even years (YY.04)."""
    key = _key(version)
    return key is not None and key[0] % 2 == 0 and key[1] == 4


def allowed(current: str, target: str, policy: str) -> bool:
    """May ``current`` be offered ``target`` under ``policy``?"""
    have, want = _key(current), _key(target)
    if have is None or want is None or want <= have:
        return False  # only ever an upgrade
    if policy == NEVER:
        return False
    if policy == LTS:
        return is_lts(target)
    return True
