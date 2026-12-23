# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Would the agent's account get to run this argv as root on this OS?

ROADMAP 28.3: a privileged argv reaches root one of two ways.  Package
managers, systemctl, groupadd, hostname, leapp and freebsd-update go to the
root helper's ``run`` verb (core.sudo_allowlist.HELPER_RUN_GRANTS), which
checks the shape itself; everything else goes to sudo, whose packaged
sudoers file decides (tests/sudoers_policy.py, a faithful matcher).  Tests
that used to look for a rule in a sudoers file ask :func:`refusal` instead.
"""

import os
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from src.sysmanage_agent.core import agent_privileges
from src.sysmanage_agent.core.sudo_allowlist import (
    HELPER_RUN_GRANTS,
    HELPER_RUN_SUBCOMMANDS,
    SUDOERS_GRANTS,
    tool_name,
    tools_for,
)
from tests import sudoers_policy
from tests.agent_helper_support import load_helper

# platform.system() -> the helper's sys.platform (its run shapes differ per OS).
PLATFORMS = {"Linux": "linux", "FreeBSD": "freebsd14", "NetBSD": "netbsd10",
             "OpenBSD": "openbsd8"}  # fmt: skip
FAMILIES: Dict[str, Sequence[str]] = {
    "Linux": ("debian", "rhel", "suse", "arch"),
    "FreeBSD": ("freebsd",),
    "NetBSD": ("netbsd",),
    "OpenBSD": ("openbsd",),
}


@lru_cache(maxsize=None)
def run_part():
    """The helper's run part (find_tool answering for
    every program, freebsd-update's own configuration not written)."""
    where = Path(tempfile.mkdtemp(prefix="agent-run-policy-")) / "helper"
    helper = load_helper(where)
    helper.TRUSTED_UID = os.getuid()
    part = helper.load_part("run")
    part["SYSTEM"] = "linux"  # refusal() sets the OS it checks
    part["HELPER"]["find_tool"] = lambda names, path=None: "/usr/bin/" + names[0]
    part["freebsd_update_conf"] = lambda *args: "/var/db/sysmanage-agent-helper/f.conf"
    # No pool on the machine running the tests: zfs snapshot / create are
    # held to their shapes here (test_sudoers_escalations_28_3 checks the rest).
    part["_zfs_points"] = dict
    return part


def refusal(
    argv: List[str], system: str, families: Optional[Sequence[str]] = None
) -> Optional[str]:
    """Why ``argv`` would be refused on this OS, or None when it runs."""
    tool = tool_name(argv[0])
    if tool not in tools_for(system):
        return None  # not elevated: runs as the agent
    routed = agent_privileges._helper_run_words(  # pylint: disable=protected-access
        list(argv),
        HELPER_RUN_GRANTS.get(system, frozenset()),
        HELPER_RUN_SUBCOMMANDS.get(system),
    )
    if routed is not None:
        part = run_part()
        part["SYSTEM"] = PLATFORMS.get(system, "linux")
        try:
            part["run_argv"](routed)
        except part["Refused"] as error:
            return f"the helper's run refuses it ({error.code}: {error.detail})"
        finally:
            part["SYSTEM"] = "linux"
        return None
    if system == "OpenBSD":
        return None if sudoers_policy.doas_allows(argv) else "doas.conf refuses it"
    wanted = families or FAMILIES[system]
    grants = [f for f in wanted if any(tool_name(p) == tool for p in SUDOERS_GRANTS[f])]
    if not grants:
        # Elevated (a helper program in a form the helper's run is not given,
        # such as ``nsenter ... systemctl``), and no sudoers file grants it.
        return "no sudoers file grants it"
    refusing = [f for f in grants if not sudoers_policy.sudo_allows(f, argv)]
    return f"sudoers refuses it on {', '.join(refusing)}" if refusing else None
