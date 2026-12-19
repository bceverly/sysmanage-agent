# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run a read-only Homebrew command as the user who owns Homebrew.

brew refuses to run as root, and a privileged macOS agent runs as root under
launchd with no SUDO_USER and a PATH without /opt/homebrew/bin.  The role
detector used to run ``brew services list`` / ``brew list`` as root (or as
SUDO_USER, which launchd never sets), so both always failed and service
status fell back to a process scan (server ROADMAP 28.5).  As every other
Homebrew call in the agent does, a root agent runs brew as its owner, found
from the owner of the brew binary; an unprivileged agent runs it directly.
"""

import os
import re
import shutil
from typing import Callable, List, Optional

try:
    import pwd
except ImportError:  # Windows
    pwd = None  # type: ignore[assignment]

HOMEBREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")
_USERNAME = re.compile(r"[a-z_][a-z0-9_.-]{0,31}\Z", re.IGNORECASE)


def find_brew(
    exists: Optional[Callable[[str], bool]] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
) -> Optional[str]:
    """Homebrew's binary: the known install paths first (launchd's PATH has
    neither), then PATH."""
    exists = exists or os.path.exists
    found = next((p for p in HOMEBREW_PATHS if exists(p)), None)
    return found or (which or shutil.which)("brew")


def brew_argv(
    brew_path: str,
    args: List[str],
    euid: Optional[Callable[[], int]] = None,
    stat: Optional[Callable] = None,
) -> Optional[List[str]]:
    """``brew <args>`` as an argv the agent can run, or None when it cannot
    run at all (root, and Homebrew's owner unknown or root itself)."""
    command = [brew_path] + list(args)
    # os.geteuid is POSIX-only: never touch it at import time.
    euid = euid or getattr(os, "geteuid", lambda: -1)
    if euid() != 0:
        return command
    if pwd is None:
        return None
    try:
        owner = pwd.getpwuid((stat or os.stat)(brew_path).st_uid).pw_name
    except (KeyError, OSError):
        return None
    if not owner or owner == "root" or not _USERNAME.match(owner):
        return None
    return ["sudo", "-n", "-u", owner, "-H"] + command
