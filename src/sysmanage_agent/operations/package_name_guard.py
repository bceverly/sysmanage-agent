# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Refuse package names that are not package names (Lucky 13 #1 / #3).

The agent runs package managers as root with argv lists, never a shell, so a
name cannot inject a command.  It can still be read as something other than
a name: ``-o APT::...`` or ``--allow-unauthenticated`` as an OPTION, and
``./evil.deb`` or ``/tmp/x.rpm`` as a local FILE to install (apt, dnf and
zypper all accept paths).  A name arrives from the server, so it is checked
here before any package manager sees it.

Allowed: anything a real package name, id or spec uses -- letters, digits and
``. _ + - : @ = / ~ ,`` (``pkg=1.2``, ``pkg/stable``, ``user/tap/formula``,
``Microsoft.PowerShell``, ``python3.11``) -- up to 256 characters, never
starting with ``-`` or ``.`` or ``/``, and never containing ``..``.

Not a name either, though every character is allowed (28.2): a URL
(``https://host/x.rpm`` -- dnf, yum, zypper and pkg_add install a URL as
root), a package FILE (``x.rpm``, ``tmp/x.deb``: dnf and zypper read a
``.rpm`` argument as a file relative to the working directory, apt a
``.deb`` with a ``/``, brew a ``.rb``), and a ``/`` for a manager whose
names never have one.  ``/`` is a name form only for apt (``pkg/stable``),
Homebrew (``user/tap/formula``), FreeBSD pkg (origin ``category/port``),
pacman (``repo/pkg``) and flatpak (refs); for every other manager it can
only be a path.  A caller that does not know the manager yet (``auto``)
passes none and the ``/`` check waits for the manager to be resolved
(``UpdateDetector.install_package`` checks again).

A ``softwareupdate`` label ("macOS Sequoia 15.8.3-24H241") is a title, not a
name: macOS hands it to ``softwareupdate --install <label>`` as one argv
item, so spaces and parentheses are safe there.  ``label_problem`` allows
those and still refuses an option, a path and anything outside printable
ASCII (macbookair, 2026-12-02: every macOS update was refused).
"""

import re
from typing import Any, Optional

MAX_PACKAGE_NAME = 256
# \A ... \Z, not ^ ... $: ``$`` also matches before a final newline, so
# ``"pkg\n"`` passed (28.2).
_ALLOWED = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+\-:@=/~,]*\Z")
_LABEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9 ._+\-:(),]*\Z")
# ``scheme://`` anywhere, or a URL scheme a package manager fetches from
# written without the slashes (``file:/x.rpm``).  Not ``name:arch``: that
# needs a ``/`` after the colon to match.
_URL = re.compile(
    r"://|^(?:https?|ftps?|file|scp|sftp|ssh|rsync|s3|smb|nfs|git):/",
    re.IGNORECASE,
)
# Package files and build files a manager installs from a path.
_PACKAGE_FILE = re.compile(
    r"\.(?:rpm|deb|udeb|ddeb|changes|dsc|apk|ipk|tgz|tbz|tbz2|txz|tar|gz|bz2"
    r"|xz|zst|pkg|msi|msix|appx|appxbundle|nupkg|exe|snap|flatpak|flatpakref"
    r"|flatpakrepo|rb)$",
    re.IGNORECASE,
)
# Managers whose names (not only paths) may contain ``/``.
SLASH_MANAGERS = frozenset(
    {"apt", "apt-get", "brew", "homebrew", "pkg", "pacman", "flatpak"}
)


def package_name_problem(name: Any, manager: Optional[str] = None) -> Optional[str]:
    """Why ``name`` is refused, or None when it is acceptable.

    ``manager`` (``apt``, ``dnf``, ...) decides whether ``/`` may appear;
    None (not known yet) leaves that check to a later call that knows it."""
    if not isinstance(name, str) or not name:
        return "package name is empty or not a string"
    if len(name) > MAX_PACKAGE_NAME:
        return f"package name is longer than {MAX_PACKAGE_NAME} characters"
    if ".." in name:
        return "package name contains '..'"
    if not _ALLOWED.match(name):
        return "package name has characters a package name cannot have"
    if _URL.search(name):
        return "package name is a URL"
    if _PACKAGE_FILE.search(name):
        return "package name is a package file"
    if "/" in name and not _slash_manager(manager):
        return "package name contains '/', which this package manager reads as a path"
    return None


def _slash_manager(manager: Any) -> bool:
    """Whether ``manager`` may take a ``/`` in a name, or is not known yet.
    The manager is the server's value too: a list raised TypeError here
    (unhashable) instead of a refusal (28.2 fuzz)."""
    if manager in (None, "auto"):
        return True
    return isinstance(manager, str) and manager in SLASH_MANAGERS


def label_problem(label: Any) -> Optional[str]:
    """Why a ``softwareupdate`` label is refused, or None when acceptable."""
    if not isinstance(label, str) or not label:
        return "update label is empty or not a string"
    if len(label) > MAX_PACKAGE_NAME:
        return f"update label is longer than {MAX_PACKAGE_NAME} characters"
    if ".." in label:
        return "update label contains '..'"
    if not _LABEL.match(label):
        return "update label has characters an update label cannot have"
    return None


# One request may name this many packages (an "update all" of a neglected
# host is a few hundred); each entry must be an object (28.2: a non-object
# entry raised part-way through validation).
MAX_PACKAGES = 2000


def package_list_problem(packages: Any) -> Optional[str]:
    """Why a request's package list is refused, or None when acceptable."""
    if not isinstance(packages, list):
        return "packages is not a list"
    if len(packages) > MAX_PACKAGES:
        return f"more than {MAX_PACKAGES} packages in one request"
    if not all(isinstance(package, dict) for package in packages):
        return "a package entry is not an object"
    return None
