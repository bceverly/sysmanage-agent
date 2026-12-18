# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The person logged in at a Mac's screen, and running a program as them.

The macOS agent runs as root (a LaunchDaemon), but much of what a Mac holds
belongs to the person at the screen: their virtual machines (Parallels, UTM,
VMware Fusion, VirtualBox), their Docker Desktop and podman machines, and the
Homebrew they would install.  Those tools refuse to run as root or see
nothing there, so they are run as the console user, inside that user's
login session (``launchctl asuser``: UTM and Docker Desktop talk to their
running app through it).

The console user is the owner of /dev/console -- root, ``_mbsetupuser`` or
another system account (uid below 501) when nobody is logged in, in which
case there is no one to run anything as.
"""

from __future__ import annotations

import os
import re
from typing import Callable, List, Optional, Tuple

# macOS gives people uids from 501; below that are root and system accounts
# (_mbsetupuser at the setup assistant, loginwindow's own).
FIRST_PERSON_UID = 501
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")


def console_user(
    stat: Callable = os.stat, getpwuid: Optional[Callable] = None
) -> Optional[Tuple[str, int]]:
    """``(name, uid)`` of the person logged in at the screen, or None."""
    try:
        uid = stat("/dev/console").st_uid
    except OSError:
        return None
    if uid < FIRST_PERSON_UID:
        return None
    if getpwuid is None:
        import pwd  # pylint: disable=import-outside-toplevel,import-error

        getpwuid = pwd.getpwuid
    try:
        name = getpwuid(uid).pw_name
    except (KeyError, OSError):
        return None
    return (name, uid) if _SAFE_NAME.match(name or "") else None


def as_user(argv: List[str], user: Tuple[str, int]) -> Optional[List[str]]:
    """``argv`` run as ``user`` in their login session, or None when this
    process cannot (it is neither root nor that user)."""
    name, uid = user
    geteuid = getattr(os, "geteuid", None)
    euid = -1 if geteuid is None else geteuid()
    if euid == uid:
        return list(argv)
    if euid != 0:
        return None
    return ["launchctl", "asuser", str(uid), "sudo", "-n", "-u", name, "-H", *argv]
