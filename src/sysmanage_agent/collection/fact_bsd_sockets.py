# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``listening_ports`` on an unprivileged FreeBSD or NetBSD agent (28.16 C21).

psutil run unprivileged sees only the caller's own sockets there, so the
table was reported ``insufficient_privilege`` and port queries could not run
on those hosts.  The base system's ``sockstat`` run through ``sudo -n``
(exactly ``sockstat -46l`` on FreeBSD and ``sockstat -l`` on NetBSD, the
forms their sudoers files grant) lists every listener with its process.
"""

import platform
import socket
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.core import agent_privileges

SYSTEMS = ("FreeBSD", "NetBSD")
COMMANDS = {"FreeBSD": ["sockstat", "-46l"], "NetBSD": ["sockstat", "-l"]}
_PROTOCOLS = {"tcp": int(socket.IPPROTO_TCP), "udp": int(socket.IPPROTO_UDP)}
_ANY = {int(socket.AF_INET): "0.0.0.0", int(socket.AF_INET6): "::"}  # nosec B104


def applies(system: Optional[str] = None) -> bool:
    """An unprivileged FreeBSD / NetBSD agent that can elevate."""
    system = system or platform.system()
    return (
        system in SYSTEMS
        and not agent_privileges.is_root()
        and agent_privileges.privilege_mode() == agent_privileges.PRIV_SUDO
    )


def _family(proto: str) -> int:
    return int(socket.AF_INET6 if "6" in proto else socket.AF_INET)


def _split_address(local: str, system: str):
    """``*:22`` / ``[::1]:25`` (FreeBSD) or ``*.22`` / ``::1.25`` (NetBSD)
    -> (address, port), or None."""
    separator = "." if system == "NetBSD" else ":"
    address, _sep, port = local.rpartition(separator)
    if not port.isdigit() or not address:
        return None
    return address.strip("[]"), int(port)


def parse_sockstat(text: str, system: str) -> List[Dict[str, Any]]:
    """osquery ``listening_ports`` rows from sockstat's table."""
    rows = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 7 or fields[4][:3] not in _PROTOCOLS:
            continue
        found = _split_address(fields[5], system)
        if found is None:
            continue
        family = _family(fields[4])
        address = _ANY[family] if found[0] == "*" else found[0]
        rows.append(
            {
                "pid": int(fields[2]) if fields[2].isdigit() else None,
                "port": found[1],
                "address": address,
                "protocol": _PROTOCOLS[fields[4][:3]],
                "family": family,
                "fd": int(fields[3]) if fields[3].isdigit() else None,
            }
        )
    return rows


def listening_ports(system: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every inet listener, read as root.  Raises when sockstat fails, so
    the table answers with an error instead of a silently short list."""
    system = system or platform.system()
    result = subprocess.run(  # nosec B603 # fixed argv
        agent_privileges.elevate(COMMANDS[system], system),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or "sockstat failed").strip()[:300])
    return parse_sockstat(result.stdout, system)
