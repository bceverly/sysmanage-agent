# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Run the read-only health tools as root through ``sudo -n``.

A packaged agent runs as the unprivileged ``sysmanage-agent`` user, and every
drive came back "not judged -- the health log could not be read": the NVMe
log needs the admin ioctl (root), ``smartctl`` cannot open a disk, ``lvs``
cannot take LVM's lock, ``btrfs device stats`` and ``ipmitool`` need root
(beast and nas, 2026-10-16).  The sudoers allowlists grant exactly the
argument forms below; anything else runs as before.  A refused ``sudo``
(older allowlist, no sudo) falls back to the plain call, so a host is never
worse off than without this.

FreeBSD and NetBSD packages run unprivileged too (ROADMAP 28.16, C15 / C16):
there ``nvmecontrol logpage`` and ``smartctl`` (FreeBSD) and ``bioctl`` /
``raidctl -s`` (NetBSD) are escalated the same way, in exactly the forms
their sudoers files allow -- ``nvmecontrol devlist`` and the version probes
stay unprivileged.
"""

import os
import platform
import posixpath
from typing import Callable, Dict, Optional, Tuple

from src.sysmanage_agent.collection.hardware_identity import _tool
from src.sysmanage_agent.core.agent_privileges import elevate

Runner = Callable[[list], Tuple[int, str]]

# Tools whose health reads need root.  Their version probes do not, and stay
# unprivileged so "is it installed?" never depends on the sudo allowlist.
SUDO_TOOLS = frozenset({"smartctl", "btrfs", "lvs", "ipmitool"})
# Per OS: tool -> the first argument that needs root (None: every call but a
# version probe).  Linux keeps SUDO_TOOLS; the BSDs only what their sudoers
# grant.
_SUDO_FORMS: Dict[str, Dict[str, Optional[str]]] = {
    "Linux": {tool: None for tool in SUDO_TOOLS},
    "FreeBSD": {"smartctl": None, "nvmecontrol": "logpage"},
    "NetBSD": {"bioctl": None, "raidctl": "-s"},
}
_UNPRIVILEGED_ARGS = frozenset({"--version", "-V"})

# What sudo / sudo-rs print when the allowlist does not cover a command.
_REFUSED = (
    "a password is required",
    "interactive authentication is required",  # sudo 1.9.15+ with -n
    "is not allowed to execute",
    "may not run sudo",
    "can't do that",
    "not in the sudoers",
)


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0  # Windows: not here


def refused(out: str) -> bool:
    """Whether ``out`` is sudo / sudo-rs declining the command (the allowlist
    does not cover it), as opposed to the command itself failing."""
    text = (out or "").lower()
    return text.startswith("sudo") and any(marker in text for marker in _REFUSED)


_refused = refused  # the name the health runner below has always used


def needs_root(argv, system: str) -> bool:
    """Whether this health read is one the OS's sudoers file escalates."""
    forms = _SUDO_FORMS.get(system, {})
    tool = argv[0] if argv else ""
    if tool not in forms:
        return False
    if len(argv) > 1 and argv[1] in _UNPRIVILEGED_ARGS:
        return False
    first = forms[tool]
    return first is None or (len(argv) > 1 and argv[1] == first)


def privileged_runner(run: Runner, root=None, system: Optional[str] = None) -> Runner:
    """``run``, escalating the OS's root-only health reads (:func:`needs_root`)
    with ``sudo -n`` when not root.

    The returned runner carries ``escalates = True`` so collectors that used
    to skip a read without root (btrfs stats, the BMC) know to try it."""
    if is_root() if root is None else root:
        return run
    system = system or platform.system()

    def escalated(argv) -> Tuple[int, str]:
        if not needs_root(argv, system):
            return run(argv)
        path = _tool(argv[0])
        # posixpath: only Linux and the BSDs escalate (``_SUDO_FORMS``).
        if not posixpath.isabs(path):
            return -1, ""  # not installed -- same answer the plain call gives
        elevated = elevate([path, *argv[1:]], system)
        if elevated[0] not in ("sudo", "doas"):
            return run(argv)  # no sudo here: the plain call, as before
        rc, out = run(elevated)
        if rc == -1 or (rc != 0 and _refused(out)):
            return run(argv)
        return rc, out

    escalated.escalates = True  # type: ignore[attr-defined]
    return escalated


def escalates(run) -> bool:
    return bool(getattr(run, "escalates", False))
