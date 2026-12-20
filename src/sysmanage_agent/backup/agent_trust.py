# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own trust configuration: never put back by a restore (28.2).

A restore into place writes as root over the host's files.  These are the
files that decide what the agent (and its root helper) will obey: its
settings (``security.require_signed_commands``, the pinned server identity),
its certificate store (pins, command keys, client certificate), its sudo or
doas rules, the helper's rules, state and programs.  Putting back an older
copy of any of them would roll back the agent's security: a snapshot taken
before signed commands were enforced would switch enforcement off again.
So every restore into place leaves them all out, whatever it was asked to
include, on every platform; the operator changes them by hand, not through a
restore.

The Unix list covers every Unix platform's locations at once (Linux, the
BSDs, macOS and its ``/private`` twins, the snaps): a path this host does not
have excludes nothing, and a snapshot from another platform's layout cannot
slip past a list chosen for this one.
"""

import ntpath
import os
import platform
from typing import List, Mapping, Optional

from src.sysmanage_agent.backup import restate_paths

# The helper and the separate parts it loads, beside it (installer/common).
_HELPER_PARTS = ("", "-crypto", "-repos", "-files", "-plan", "-run", "-ops", "-backup")
_HELPER_DIRS = ("/usr/sbin", "/usr/local/sbin", "/usr/pkg/sbin")
_ETC_DIRS = ("/etc", "/private/etc", "/usr/local/etc", "/usr/pkg/etc")


def _unix_paths() -> List[str]:
    paths: List[str] = []
    for etc in _ETC_DIRS:
        paths += [
            f"{etc}/sysmanage-agent.yaml",
            # The certificate store: server pins, command keys, client cert.
            f"{etc}/sysmanage-agent",
            f"{etc}/sudoers.d/sysmanage-agent",
            f"{etc}/doas.d/sysmanage-agent",
            f"{etc}/sysmanage-agent-helper.json",
        ]
    paths += [
        # The helper's own state (its pins and the nonces it has obeyed).
        "/var/lib/sysmanage-agent-helper",
        "/var/db/sysmanage-agent-helper",
        # The snaps keep their settings and state here.
        "/var/snap/sysmanage-agent/common",
        "/var/snap/sysmanage-agent-strict/common",
    ]
    paths += [
        f"{directory}/sysmanage-agent-helper{part}"
        for directory in _HELPER_DIRS
        for part in _HELPER_PARTS
    ]
    return paths


UNIX_PATHS = tuple(_unix_paths())

# What a deployment (deploy_files, a plan's file or step, a command
# sequence's file) may never write, move over, remove or re-own (28.2): the
# trust configuration above and the agent's own database and state, so the
# server cannot turn the host's own switches (script_execution.enabled,
# config_management.enabled, security.require_signed_commands) back on.  The
# root helper keeps a copy of this list (installer/common/agent-helper-plan
# and -files, AGENT_TRUST); a test holds the copies equal.
# And the markers of the role grants the root helper puts in place (28.3).
STATE_DIRS = (
    "/var/lib/sysmanage-agent",
    "/var/db/sysmanage-agent",
    "/var/lib/sysmanage-agent-grants",
)
DEPLOY_PROTECTED_UNIX = UNIX_PATHS + STATE_DIRS
# Windows keeps settings and the certificate store as files directly in
# %ProgramData%\SysManage (beside files a deployment may write, such as
# certs\ and ca\), its backup state in %ProgramData%\sysmanage-agent and its
# database in the install directory.
_WINDOWS_STORE_FILES = (
    "sysmanage-agent.yaml",
    "client.crt",
    "client.key",
    "ca.crt",
    "server_pins.json",
    "server_pq_channel.json",
    "server_command_keys.json",
)
DATABASE_FILES = ("agent.db", "agent.db-wal", "agent.db-shm", "agent.db-journal")
_WINDOWS_INSTALL = "SysManage Agent"


def deploy_protected(
    system: Optional[str] = None, environ: Optional[Mapping[str, str]] = None
) -> List[str]:
    """What a deployment on ``system`` (this one by default) may never
    change: each entry is a file or a whole directory tree."""
    if (system or platform.system()) != "Windows":
        return list(DEPLOY_PROTECTED_UNIX)
    data = restate_paths.program_data(environ)
    env = os.environ if environ is None else environ
    files = env.get("ProgramFiles") or "C:\\Program Files"
    paths = [ntpath.join(data, "SysManage", name) for name in _WINDOWS_STORE_FILES]
    paths.append(ntpath.join(data, "sysmanage-agent"))
    paths += [ntpath.join(files, _WINDOWS_INSTALL, name) for name in DATABASE_FILES]
    return paths


def restore_excludes(
    system: Optional[str] = None, environ: Optional[Mapping[str, str]] = None
) -> List[str]:
    """What a restore into place on ``system`` (this one by default) leaves
    out to keep the agent's trust configuration as it is now."""
    if (system or platform.system()) == "Windows":
        # Settings and certificate store (core/config.py, certificate_store).
        return [ntpath.join(restate_paths.program_data(environ), "SysManage")]
    return list(UNIX_PATHS)
