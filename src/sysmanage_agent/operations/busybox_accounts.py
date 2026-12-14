# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""User and group commands for a host with busybox instead of shadow.

Alpine's base system is busybox: it has ``adduser``/``addgroup``/``deluser``/
``delgroup`` and no ``useradd`` family unless the ``shadow`` package was
installed, so every account command failed there with "No such file"
(ROADMAP 28.16, G-2).  ``busybox_argv`` turns the shadow argv the handlers
build into the busybox one, only when the shadow tool is absent and busybox's
is present -- a host with shadow installed keeps using it.
"""

import shutil
from typing import Callable, List, Optional

_SHADOW_TO_BUSYBOX = {
    "useradd": "adduser",
    "groupadd": "addgroup",
    "userdel": "deluser",
    "groupdel": "delgroup",
}

# useradd option -> busybox adduser option.
_USERADD_OPTIONS = {"-u": "-u", "-g": "-G", "-d": "-h", "-s": "-s", "-c": "-g"}


def _adduser(argv: List[str]) -> List[str]:
    out = ["adduser", "-D"]  # -D: no password (the account starts locked)
    create_home = False
    words = iter(argv[1:])
    for word in words:
        if word == "-m":
            create_home = True
        elif word in _USERADD_OPTIONS:
            out.extend([_USERADD_OPTIONS[word], next(words, "")])
        else:
            out.append(word)
    if not create_home:
        out.insert(2, "-H")
    return out


def busybox_argv(
    argv: List[str], which: Optional[Callable[[str], Optional[str]]] = None
) -> List[str]:
    """``argv`` for this host: unchanged unless it is a shadow account tool
    that is missing while busybox's equivalent is installed."""
    which = which or shutil.which
    if not argv or argv[0] not in _SHADOW_TO_BUSYBOX or which(argv[0]):
        return list(argv)
    replacement = _SHADOW_TO_BUSYBOX[argv[0]]
    if not which(replacement):
        return list(argv)
    if argv[0] == "useradd":
        return _adduser(argv)
    return [replacement, *argv[1:]]
