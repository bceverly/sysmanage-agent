# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A deployment plan's root step and root-owned file, through the root
helper (server ROADMAP 28.24).

The sudoers files used to grant systemd-run, find, GNU sed, rsync, curl,
chmod, chown, install and mv with any arguments: each a way for the agent's
account to become root.  They were there for the server's plans (the
open-source plan builders and the Pro+ engines), which run them as root.  An
agent that elevates through sudo (doas) now hands such a step to its root
helper with the server's signed plan (op ``plan_step``), and the helper runs
it only if that plan holds exactly this step as root, once per occurrence.
A file of a signed plan (``deploy_files``, a command sequence's
``deploy_file``) that the agent cannot write itself is written by the helper
from the signed content (op ``plan_file``) instead of ``sudo install``.

A root agent, and a step without root, runs as before.
"""

import os
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.core import root_files, root_helper
from src.sysmanage_agent.core.agent_privileges import is_root

# The programs the helper's plan_step runs (installer/common/agent-helper-plan
# PLAN_TOOLS): sudoers grants none of them any more.
PLAN_TOOLS = frozenset(
    {
        "systemd-run",
        "find",
        "sed",
        "rsync",
        "curl",
        "chmod",
        "chown",
        "install",
        "mv",
        "useradd",
        "snap",
        "skopeo",
        # 28.3: sudoers grants these in the agent's own forms only (the
        # helper's ``run``) or not at all; a plan's step goes to plan_step.
        "apt-get",
        "apt",
        "dnf",
        "yum",
        "zypper",
        "pacman",
        "systemctl",
        "ln",
        "nginx",
        "groupadd",
        "hostname",
        "yum-config-manager",
        "apt-mirror",
        "reposync",
        "createrepo_c",
        "createrepo",
        # 28.3 (2026-12-20): sudoers took any arguments to these (mount
        # --bind over /etc, mkdir -m 777, dpkg -i of the agent's own package,
        # growisofs -Z /dev/sda=..., firewall-cmd / pfctl / npfctl / ipfw
        # loading any rules); the plans that run them as root come here.
        "mkdir",
        "mount",
        "umount",
        "dpkg",
        "growisofs",
        "eject",
        # The air-gap collector's ISO build (a top-level step); the KVM plans'
        # seed discs still run xorriso by name inside their shells on Linux.
        "xorriso",
        "firewall-cmd",
        "pfctl",
        "npfctl",
        "ipfw",
        # A bhyve VM's zvol, ``zfs create -V`` / ``zfs destroy`` as top-level
        # steps (Pro+ virtualization_engine): no sudoers rule ever took those
        # forms (28.3, 2026-12-20, found with the zfs review).
        "zfs",
        # The air-gap ISO's and the apk mirror's ``sudo sha256sum <file>``:
        # sudoers grants only ``-c -`` and ``-- <files>`` (28.3, 2026-12-22).
        "sha256sum",
    }
)
ESCALATORS = ("sudo", "doas")
# The helper's own start-up and the signature checks, on top of the step.
MARGIN = 60


def program(argv: List[str]) -> Optional[str]:
    """The program a step runs (``sudo`` / ``doas`` and ``-n`` dropped)."""
    words = [str(w) for w in argv]
    if words[:1] and words[0] in ESCALATORS:
        words = words[2:] if words[1:2] == ["-n"] else words[1:]
    return os.path.basename(words[0]) if words else None


# A plan's two sha256sum forms on the systems without it (28.3): the same
# table as agent-helper-plan's BSD_SHA256 (tests/test_plan_steps_root.py
# keeps them equal), for an agent that runs as root and so not through the
# helper.  (digest of files, check of a list)
BSD_SHA256 = {
    "openbsd": (["-r", "--"], ["-q", "-c", "--"]),
    "netbsd": (["-n", "--"], ["-c", "--"]),
}


def _native_sha256(words: List[str], system: str) -> List[str]:
    forms = BSD_SHA256.get(system.lower())
    if forms is None or os.path.basename(words[0]) != "sha256sum":
        return words
    rest = words[1:]
    if len(rest) == 3 and rest[:2] == ["-c", "--quiet"] and not rest[2].startswith("-"):
        return ["sha256", *forms[1], rest[2]]
    names = rest[1:] if rest[:1] == ["--"] else rest
    if names and not any(name.startswith("-") for name in names):
        return ["sha256", *forms[0], *names]
    return words  # any other form: as written, and it fails there


def as_root(argv: List[str], system: str) -> List[str]:
    """The step a ROOT agent runs: a plan's leading ``sudo`` / ``doas``
    (``-n``) dropped, since root needs neither and OpenBSD has no sudo, and
    sha256sum as the base sha256 on NetBSD / OpenBSD, as the helper does
    for an unprivileged agent."""
    words = [str(w) for w in argv]
    if words[:1] and words[0] in ESCALATORS:
        words = words[2:] if words[1:2] == ["-n"] else words[1:]
    if not words:
        return list(argv)
    return _native_sha256(words, system)


def uses_helper() -> bool:
    """Root work goes through the helper: not root, and the helper is here."""
    return not is_root() and root_files.use_helper()


def through_helper(argv: List[str], spec: Dict[str, Any]) -> bool:
    """This step runs one of PLAN_TOOLS as root, and the helper is the way."""
    as_root = spec.get("sudo") is True or (bool(argv) and argv[0] in ESCALATORS)
    return as_root and program(argv) in PLAN_TOOLS and uses_helper()


def _timeout(spec: Dict[str, Any]) -> int:
    try:
        return max(1, int(spec.get("timeout", 60)))
    except (TypeError, ValueError, OverflowError):  # Infinity (28.2 fuzz)
        return 60


async def run(
    argv: List[str],
    spec: Dict[str, Any],
    ok_exit_codes: tuple,
    extras: Dict[str, Any],
) -> tuple:
    """``(result, error message or None, hard failure)`` as the plan runner
    reports a command."""
    description = spec.get("description") or " ".join(str(w) for w in argv)
    ignore_errors = bool(spec.get("ignore_errors", False))
    payload = {"op": "plan_step", "argv": list(argv), **root_helper.signed_fields()}
    answer = await root_helper.request(payload, timeout=_timeout(spec) + MARGIN)
    ran = "exit_code" in answer
    code = int(answer.get("exit_code", 1)) if ran else 1
    stdout = str(answer.get("stdout") or "")
    stderr = str(answer.get("stderr") or "")
    if not ran:
        stderr = root_helper.reason(answer)
    success = ran and code in ok_exit_codes
    result = {
        "argv": argv,
        "description": description,
        "returncode": code,
        "stdout": stdout[-2000:],
        "stderr": stderr[-2000:],
        "success": success,
        **extras,
    }
    if success:
        return result, None, False
    return (
        result,
        f"Command '{description}' exited {code}: {stderr[:300]}",
        not ignore_errors,
    )


async def write_file(path: str) -> Dict[str, Any]:
    """The signed command's file at ``path``, written by the helper from the
    signed content (keeping ``<path>.sysmanage.bak`` first when the signed
    spec asks for a backup)."""
    payload = {"op": "plan_file", "path": path, "action": "write",
               **root_helper.signed_fields()}  # fmt: skip
    return await root_helper.request(payload)


async def restore_file(path: str) -> Dict[str, Any]:
    """``<path>.sysmanage.bak`` put back in place by the helper."""
    payload = {"op": "plan_file", "path": path, "action": "restore",
               **root_helper.signed_fields()}  # fmt: skip
    return await root_helper.request(payload)
