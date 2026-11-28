# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Reading dpkg's package state.

``dpkg-query -W`` lists every package dpkg has a record of, including ones
removed with their configuration files left behind (``rc``).  Those have no
code on the system and nothing to patch, so whatever reports installed
packages asks for ``${db:Status-Abbrev}`` and keeps only the installed ones.
"""


def dpkg_installed(status: str) -> bool:
    """Whether a ``${db:Status-Abbrev}`` (``ii``, ``rc``, ``iU`` ...) means
    the package's files are on the system.  Its second letter is the state:
    ``n`` (not installed) and ``c`` (config files only) are not; installed,
    unpacked, half-configured and trigger-waiting packages are.  An empty or
    unreadable status counts as installed, as before it was asked for."""
    status = status.strip()
    return len(status) < 2 or status[1] not in ("n", "c")
