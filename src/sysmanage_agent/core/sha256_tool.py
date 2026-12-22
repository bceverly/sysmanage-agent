# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A file's SHA-256 by this OS's own base tool, for a file only root can read.

NetBSD and OpenBSD have no ``sha256sum``.  ROADMAP 28.3 (Bryan's decision
2026-12-22): the agent calls each OS's base program rather than depend on a
package, with a matching grant:

* Linux, FreeBSD 14+ and the rest: ``sha256sum -- <path>`` (sudoers grants
  ``sha256sum -- *``), output ``<hex>  <path>``;
* NetBSD: ``/usr/bin/sha256 -q -- <path>`` (sudoers: exactly that form),
  output ``<hex>``;
* OpenBSD: ``sha256 -q -- <path>`` (/bin/sha256) through the root helper's
  ``run`` (doas could grant it only with any arguments, and ``sha256 -h
  <file>`` writes a file as root), output ``<hex>``.

``core.agent_privileges.elevate`` adds the escalation; this module only
builds the argv and reads the answer.
"""

import platform
from typing import Callable, Dict, List, Optional, Tuple

# platform.system() -> the words before the path.
_COMMANDS: Dict[str, Tuple[str, ...]] = {
    "NetBSD": ("/usr/bin/sha256", "-q", "--"),
    "OpenBSD": ("sha256", "-q", "--"),
}
_DEFAULT = ("sha256sum", "--")

Parser = Callable[[str], str]


def first_word(output: str) -> str:
    """The digest a tool printed: its first word, lowercase.  GNU sha256sum
    starts the line with a backslash when the name holds one (escaped)."""
    words = (output or "").split()
    return words[0].lstrip("\\").lower() if words else ""


def sha256_argv(path: str, system: Optional[str] = None) -> Tuple[List[str], Parser]:
    """``(argv, parser)``: the argv that prints ``path``'s SHA-256 on this OS
    (before elevation), and the function that reads the digest from its
    standard output."""
    words = _COMMANDS.get(system or platform.system(), _DEFAULT)
    return [*words, path], first_word
