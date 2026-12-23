# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A package file the agent downloaded is installed as root only with the
server's signed word for its SHA-256 (ROADMAP 28.3, Bryan's decision
2026-12-18).

Equip's restate release package and the agent's own self-upgrade package are
files the agent downloads into a directory of its own.  sudoers used to let
the agent's account install such a file (``pkg add -f``, ``pkg install *``,
``pkg_add *``, ``apk add --allow-untrusted``, ``dnf``/``zypper``/``apt-get
install`` of the file): code running as that account could put a package of
its own making there, and its scripts ran as root.

Now an agent that reaches root through sudo (doas) asks the server for the
package's hash (``POST /api/agent/package-hashes``): the server reads it from
the package's publisher itself -- the restate release's ``SHA256SUMS``, the
agent repository's ``.sha512`` and ``.sha256`` -- for the newest release
only, and answers
with a ``package_hashes`` command it signed for this host.  The root helper
(op ``package_install``, installer/common/agent-helper-plan) checks that
signature, copies the file where only root can reach it, hashes the copy and
installs that copy with its own command.  A root agent installs as before.
"""

import json
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

from src.i18n import _
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import is_root

ROUTE = "/api/agent/package-hashes"
KIND_AGENT = "agent"
KIND_RESTATE = "restate"
# The helper's start-up, the copy and the hash, on top of the install.
INSTALL_TIMEOUT = 3600
REQUEST_FILE = "install-request.json"


class VouchError(Exception):
    """The server did not vouch for the package (shown to the operator)."""


def needed(exists=os.path.exists) -> bool:
    """Install through the helper: not root, and the helper is installed.
    (Not ``privilege_mode``: an OpenBSD agent runs as _sysmanage.)"""
    return not is_root() and root_helper.find_helper(exists) is not None


def _host_id(agent: Any) -> str:
    approval = agent.registration_manager.get_host_approval_from_db()
    host_id = str(getattr(approval, "host_id", "") or "")
    if not host_id:
        raise VouchError(_("This host is not approved yet"))
    return host_id


async def signed_hashes(
    agent: Any, kind: str, names: Sequence[str], channel: Optional[str] = None
) -> Dict[str, Any]:
    """The server's signed ``package_hashes`` command for these published
    file names (``channel``: the agent repository's, for kind "agent")."""
    # pylint: disable=import-outside-toplevel
    import aiohttp

    from src.sysmanage_agent.communication import sealed_rest
    from src.sysmanage_agent.core.server_endpoint import ServerEndpoint

    endpoint = ServerEndpoint(agent.config)
    body = {"host_id": _host_id(agent), "kind": kind, "names": list(names),
            "channel": channel}  # fmt: skip
    async with aiohttp.ClientSession(**endpoint.session_kwargs()) as session:
        status, answer = await sealed_rest.post(agent, session, endpoint, ROUTE, body)
    envelope = answer.get("envelope") if isinstance(answer, dict) else None
    if status != 200 or not isinstance(envelope, dict):
        detail = answer.get("detail") if isinstance(answer, dict) else None
        reason = str(detail or _("no reason given"))[:200]
        raise VouchError(
            _("The server did not vouch for the package: %s")
            % f"HTTP {status}, {reason}"
        )
    return envelope


def payload(
    tool: str,
    files: Sequence[Tuple[str, str]],
    envelope: Dict[str, Any],
    announcement: Any,
    option: Optional[str] = None,
) -> Dict[str, Any]:
    """The helper's package_install request: ``files`` are ``(local path,
    published name)`` pairs, ``announcement`` the server's command keys."""
    return {
        "op": "package_install",
        "tool": tool,
        "option": option,
        "files": [{"path": path, "name": name} for path, name in files],
        "envelope": envelope,
        "announcement": announcement,
    }


def announcement_of(agent: Any) -> Any:
    """The server's command-keys document this agent holds."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.communication import command_guard

    return command_guard.signed_document(agent)


async def install(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    agent: Any,
    kind: str,
    tool: str,
    files: List[Tuple[str, str]],
    channel: Optional[str] = None,
    option: Optional[str] = None,
) -> Tuple[int, str]:
    """``(exit code, output)`` of installing ``files`` through the helper,
    as the agent's runner reports a command (1 and the reason when the
    server or the helper said no)."""
    try:
        envelope = await signed_hashes(agent, kind, [n for _p, n in files], channel)
    except (VouchError, OSError) as error:
        return 1, str(error)
    except Exception as error:  # pylint: disable=broad-except  # aiohttp's own
        return (
            1,
            _("The server could not be asked for the package checksum: %s") % error,
        )
    answer = await root_helper.request(
        payload(tool, files, envelope, announcement_of(agent), option),
        timeout=INSTALL_TIMEOUT,
    )
    output = str(answer.get("stdout") or "") + str(answer.get("stderr") or "")
    if "exit_code" not in answer:
        return 1, root_helper.reason(answer)
    return int(answer["exit_code"]), output


def write_request(workdir: str, request: Dict[str, Any]) -> str:
    """The request saved in an upgrade's workdir (its owner's only) for the
    detached runner's ``stdin:`` step; its file name."""
    path = os.path.join(workdir, REQUEST_FILE)
    handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        json.dump(request, out)
    return REQUEST_FILE
