# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A restore drill's probes, run on the sandbox copy (server 27.2).

The server clones a host's newest snapshot into a sandbox VM; once the copy
has booted and enrolled, its agent is asked (``backup_run`` action
``drill_probe``) to run the drill's probes on itself and report what it
found.  Each probe only looks -- nothing is started, stopped or written:

* ``service``: whether a service is running (``systemctl is-active``, or
  the copy's own service manager: ``core/service_manager``);
* ``port``: whether something answers on a TCP port on this machine;
* ``file``: a file's SHA-256 (read by the agent, or, when the agent's
  account cannot read it, by the OS's own tool as root: ``sha256sum`` through
  ``sudo -n``, base ``sha256`` on NetBSD and OpenBSD; core/sha256_tool).

The server judges the answers against what was expected.
"""

import asyncio
import hashlib
import re
from types import SimpleNamespace
from typing import Any, Awaitable, Callable, Dict, List, Tuple

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.core import bsd_service_control, service_manager
from src.sysmanage_agent.core.sha256_tool import sha256_argv

ACTION = "drill_probe"
MAX_PROBES = 20
PORT_TIMEOUT = 5.0
_UNIT = re.compile(r"^[A-Za-z0-9@_.:-]{1,128}\Z")
_HEX = re.compile(r"^[0-9a-f]{64}\Z")

Runner = Callable[[List[str]], Awaitable[Tuple[int, str, str]]]


def _one(probe: Any) -> Dict[str, Any]:
    kind = probe.get("kind") if isinstance(probe, dict) else None
    if kind == "service" and _UNIT.match(str(probe.get("unit") or "")):
        return {"kind": kind, "unit": probe["unit"]}
    port = probe.get("port") if kind == "port" else None
    if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
        return {"kind": kind, "port": port}
    path = probe.get("path") if kind == "file" else None
    if isinstance(path, str) and path.startswith("/") and len(path) <= 4096:
        if "\n" not in path and "\0" not in path:
            return {"kind": kind, "path": path}
    raise v.PolicyError("a probe must be a service, a port or a file")


def check(params: Any) -> List[Dict[str, Any]]:
    """The probes asked for, each one checked; nothing run yet."""
    probes = params.get("probes") if isinstance(params, dict) else None
    if not isinstance(probes, list) or len(probes) > MAX_PROBES:
        raise v.PolicyError(f"probes must be a list of at most {MAX_PROBES}")
    return [_one(probe) for probe in probes]


async def _service(probe: Dict[str, Any], run: Runner) -> Dict[str, Any]:
    """systemd's ``is-active``, or the copy's own service manager: OpenRC,
    the BSDs' rc.d / rcctl, launchd, Windows SCM (ROADMAP 28.16 D14 -- every
    service probe failed on a copy that is not systemd)."""
    unit = probe["unit"]
    found = service_manager.status_argv(unit)
    if found is None or found[0] == "systemd":
        code, out, _err = await run(["systemctl", "is-active", "--", unit])
        state = (out or "").strip().splitlines()[:1]
        return dict(probe, ok=code == 0, state=state[0] if state else None)
    bsd = bsd_service_control.bsd_system()
    if unit.startswith("-") or (bsd and not bsd_service_control.valid_service(unit)):
        return dict(probe, ok=False, state=None, error="invalid service name")
    kind, argv = found
    code, out, err = await run(argv)
    status = service_manager.parse_status(
        kind, SimpleNamespace(returncode=code, stdout=out, stderr=err)
    )
    return dict(probe, ok=bool(status.get("active")), state=status.get("status"))


async def _port(probe: Dict[str, Any]) -> Dict[str, Any]:
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", probe["port"]), PORT_TIMEOUT
        )
    except asyncio.TimeoutError:  # its own class before 3.11, OSError's after
        return dict(probe, ok=False, error="timeout")
    except OSError as error:
        return dict(probe, ok=False, error=str(error)[:200] or "timeout")
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass
    return dict(probe, ok=True)


def _digest(path: str) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


async def _file(probe: Dict[str, Any], run: Runner, privileged) -> Dict[str, Any]:
    try:
        return dict(probe, sha256=_digest(probe["path"]))
    except PermissionError:
        pass  # the agent's own account cannot read it: ask sudo -n
    except OSError as error:
        return dict(probe, sha256=None, error=str(error)[:200])
    argv, parse = sha256_argv(probe["path"])
    code, out, err = await run(privileged(argv))
    digest = parse(out)
    if code == 0 and _HEX.match(digest):
        return dict(probe, sha256=digest)
    return dict(probe, sha256=None, error=(err or "unreadable").strip()[:200])


async def run_probes(
    probes: List[Dict[str, Any]], run: Runner, privileged
) -> List[Dict[str, Any]]:
    """What each probe found."""
    found = []
    for probe in probes:
        if probe["kind"] == "service":
            found.append(await _service(probe, run))
        elif probe["kind"] == "port":
            found.append(await _port(probe))
        else:
            found.append(await _file(probe, run, privileged))
    return found
