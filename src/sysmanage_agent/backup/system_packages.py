# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""This host's system package manager, by the name restate gives it.

A backup is "full" when a restore can reinstall the host's packages, not
only list them: restate says which managers it reinstalls
(``restore_package_managers`` in ``restate features``), and this says which
one is the host's own.  Named as ``restate packages`` names them, and found
the way restate finds them: by the package database on disk.
"""

import os
import platform
from typing import Callable, Optional

# Linux: the first database present.  dpkg's is apt's.
LINUX_DATABASES = (
    ("apt", "/var/lib/dpkg/status"),
    ("rpm", "/var/lib/rpm"),
    ("rpm", "/usr/lib/sysimage/rpm"),
    ("pacman", "/var/lib/pacman/local"),
    ("apk", "/lib/apk/db/installed"),
)
# The BSDs' own (macOS and Windows have no system package manager restate
# could reinstall from: their software comes with the OS or by hand).
BSD_MANAGERS = {"FreeBSD": "pkg", "OpenBSD": "pkg", "NetBSD": "pkgsrc"}


def system_manager(
    system: Optional[str] = None, exists: Callable[[str], bool] = os.path.exists
) -> Optional[str]:
    """``apt``, ``rpm``, ``pacman``, ``apk``, ``pkg``, ``pkgsrc`` or None."""
    system = system or platform.system()
    if system == "Linux":
        return next((name for name, path in LINUX_DATABASES if exists(path)), None)
    return BSD_MANAGERS.get(system)
