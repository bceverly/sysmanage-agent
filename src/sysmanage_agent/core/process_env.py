# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own environment, made whole before anything runs a tool.

launchd starts the macOS agent with only what its plist names, so HOME was
unset, and Homebrew refuses to run without it ("$HOME must be set to run
brew").  Every brew call failed: the lookup's ``brew --version`` probe exited
1, it fell back to a bare ``brew`` that is not on the PATH, and ClamAV's
deployment failed with "No such file or directory: 'brew'" (macbookair,
production, 2026-11-30).  Package inventory and update detection ran brew the
same way.  Setting HOME here mends every one of them, on Macs already
installed as well as new ones."""

import os
from typing import Callable, MutableMapping, Optional

try:
    import pwd
except ImportError:  # Windows
    pwd = None  # type: ignore[assignment]


def _own_home() -> Optional[str]:
    """The home directory of the account this process runs as."""
    if pwd is None or not hasattr(os, "geteuid"):
        return None
    try:
        return pwd.getpwuid(os.geteuid()).pw_dir or None
    except (KeyError, OSError):
        return None


def ensure_home(
    environ: Optional[MutableMapping[str, str]] = None,
    home: Callable[[], Optional[str]] = _own_home,
) -> Optional[str]:
    """Set HOME from the account database when it is unset or empty.

    Returns the HOME it set, or None when it left the environment alone.  An
    existing HOME is never replaced, and nothing changes on Windows."""
    env = os.environ if environ is None else environ
    if env.get("HOME"):
        return None
    found = home()
    if not found:
        return None
    env["HOME"] = found
    return found
