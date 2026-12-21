# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Virtual machines and containers on macOS and NetBSD (ROADMAP 28.16 G-26).

The child-host report used to stop early on both: macOS and NetBSD hosts
showed no guests although they ran them.  This module lists them, read-only
(nothing is started, stopped or created), for
``ChildHostReporter.send_child_hosts_update``:

macOS -- every tool that is installed, run as the person at the screen
(core/macos_console; the VMs and containers are theirs, and the tools see
nothing as root).  With nobody logged in nothing is listed.

* Parallels Desktop: ``prlctl list --all --json``
* VirtualBox: ``VBoxManage list vms`` and ``list runningvms``
* VMware Fusion: ``vmrun list`` (running machines; vmrun knows no others)
* UTM: ``utmctl list``
* Docker Desktop: ``docker ps --all`` (its containers)
* podman: ``podman machine list --format json``

NetBSD --

* NVMM and plain QEMU guests: the running ``qemu-system-*`` processes (``ps``
  needs no privilege); ``-accel nvmm`` makes it an NVMM guest.
* Xen guests on a dom0: ``xl list`` through sudo (the package grants exactly
  that); on a host that is not a dom0 it fails and lists nothing.

Each row is ``{"child_name", "child_type", "status"}``, the shape the
listing shell's parsers produce for the other hypervisors.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess  # nosec B404 # fixed argvs, no shell
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.communication import child_host_macs
from src.sysmanage_agent.core import macos_console
from src.sysmanage_agent.core.agent_privileges import elevate

logger = logging.getLogger(__name__)

LIST_SECONDS = 20
Row = Dict[str, Any]
Run = Callable[[List[str]], Tuple[int, str]]

# Where each macOS tool lives when root's PATH does not have it.
_MACOS_TOOLS = {
    "prlctl": ("/usr/local/bin/prlctl",),
    "VBoxManage": ("/usr/local/bin/VBoxManage",
                   "/Applications/VirtualBox.app/Contents/MacOS/VBoxManage"),
    "vmrun": ("/Applications/VMware Fusion.app/Contents/Library/vmrun",),
    "utmctl": ("/Applications/UTM.app/Contents/MacOS/utmctl",),
    "docker": ("/usr/local/bin/docker", "/opt/homebrew/bin/docker",
               "/Applications/Docker.app/Contents/Resources/bin/docker"),
    "podman": ("/opt/homebrew/bin/podman", "/usr/local/bin/podman",
               "/opt/podman/bin/podman"),
}  # fmt: skip
# xentools from pkgsrc; the sudoers rule names this path.
XL = "/usr/pkg/sbin/xl"

_RUNNING = ("running", "up", "started")
_STOPPED = ("stopped", "exited", "shut", "off", "halted", "created", "dead")


def _status(state: Optional[str]) -> str:
    """``state`` (None when a JSON listing has ``null``) in the server's words."""
    word = str(state or "").strip().lower().split(" ")[0]
    if word in _RUNNING:
        return "running"
    if word in _STOPPED:
        return "stopped"
    return word or "unknown"


def _row(name: str, kind: str, state: Optional[str]) -> Row:
    return {"child_name": name, "child_type": kind, "status": _status(state)}


def _run(argv: List[str]) -> Tuple[int, str]:
    try:
        done = subprocess.run(  # nosec B603
            argv, capture_output=True, text=True, timeout=LIST_SECONDS, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        logger.debug("%s failed: %s", argv[0], error)
        return 127, ""
    return done.returncode, done.stdout or ""


# --- parsers --------------------------------------------------------------------


def parse_prlctl(text: str) -> List[Row]:
    try:
        machines = json.loads(text or "[]")
    except ValueError:
        return []
    if not isinstance(machines, list):
        return []  # ``null``, a number or an object is no listing
    return [_row(m["name"], "parallels", m.get("status", ""))
            for m in machines if isinstance(m, dict) and m.get("name")]  # fmt: skip


def _vbox_names(text: str) -> List[str]:
    """``"Name" {uuid}`` lines -> names."""
    names = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith('"') and '"' in line[1:]:
            names.append(line[1 : line.index('"', 1)])
    return names


def parse_vbox(all_vms: str, running: str, long_listing: str = "") -> List[Row]:
    up = set(_vbox_names(running))
    rows = [_row(name, "virtualbox", "running" if name in up else "stopped")
            for name in _vbox_names(all_vms)]  # fmt: skip
    # Each VM's MACs (28.5): the server's proof before it links the VM.
    child_host_macs.attach(rows, child_host_macs.vbox_long_macs(long_listing))
    return rows


def parse_vmrun(text: str) -> List[Row]:
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if line.lower().endswith(".vmx"):
            rows.append(_row(os.path.basename(line)[:-4], "vmware", "running"))
    return rows


def parse_utmctl(text: str) -> List[Row]:
    rows = []
    for line in (text or "").splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].upper() != "UUID":
            rows.append(_row(parts[2].strip(), "utm", parts[1]))
    return rows


def parse_docker(text: str) -> List[Row]:
    rows = []
    for line in (text or "").splitlines():
        name, _sep, state = line.partition("\t")
        if name.strip():
            rows.append(_row(name.strip(), "docker", state))
    return rows


def parse_podman_machines(text: str) -> List[Row]:
    try:
        machines = json.loads(text or "[]")
    except ValueError:
        return []
    if not isinstance(machines, list):
        return []  # ``null``, a number or an object is no listing
    return [
        _row(str(m["Name"]).rstrip("*"), "podman",
             "running" if m.get("Running") else "stopped")
        for m in machines if isinstance(m, dict) and m.get("Name")
    ]  # fmt: skip


def _qemu_name(words: List[str], pid: str) -> str:
    """``-name guest=web,debug-threads=on`` / ``-name web`` -> ``web``."""
    if "-name" in words[:-1]:
        value = words[words.index("-name") + 1]
        for part in value.split(","):
            if part.startswith("guest="):
                return part[len("guest=") :]
        return value.split(",")[0]
    return f"qemu-{pid}"


def parse_qemu_processes(text: str) -> List[Row]:
    """``ps -ax -o pid,args`` -> one row per running qemu-system-* guest."""
    rows = []
    for line in (text or "").splitlines():
        words = line.split()
        if len(words) < 2 or not os.path.basename(words[1]).startswith("qemu-system-"):
            continue
        kind = "nvmm" if any("nvmm" in word for word in words[2:]) else "qemu"
        rows.append(_row(_qemu_name(words[2:], words[0]), kind, "running"))
    return rows


def _xl_state(flags: str) -> str:
    if "r" in flags or "b" in flags:
        return "running"
    if "p" in flags:
        return "paused"
    if "c" in flags:
        return "crashed"
    return "stopped"


def parse_xl(text: str) -> List[Row]:
    """``xl list``: ``Name ID Mem VCPUs State Time(s)``, dom0 left out."""
    rows = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] in ("Name", "Domain-0"):
            continue
        rows.append(_row(parts[0], "xen", _xl_state(parts[-2])))
    return rows


# --- listing ---------------------------------------------------------------------


def _macos_tool(name: str, which: Optional[Callable] = None) -> Optional[str]:
    found = (which or shutil.which)(name)
    if found:
        return found
    return next((p for p in _MACOS_TOOLS[name] if os.path.exists(p)), None)


def _macos_queries(path: Dict[str, str]) -> List[Tuple[List[List[str]], Callable]]:
    """(argvs, parser) for each installed tool; the parser takes each
    argv's output in order."""
    queries = []
    if "prlctl" in path:
        queries.append(([[path["prlctl"], "list", "--all", "--json"]], parse_prlctl))
    if "VBoxManage" in path:
        vbox = path["VBoxManage"]
        queries.append(
            (
                [
                    [vbox, "list", "vms"],
                    [vbox, "list", "runningvms"],
                    [vbox, "list", "-l", "vms"],
                ],
                parse_vbox,
            )
        )
    if "vmrun" in path:
        queries.append(([[path["vmrun"], "list"]], parse_vmrun))
    if "utmctl" in path:
        queries.append(([[path["utmctl"], "list"]], parse_utmctl))
    if "docker" in path:
        docker = [path["docker"], "ps", "--all", "--format", "{{.Names}}\t{{.State}}"]
        queries.append(([docker], parse_docker))
    if "podman" in path:
        podman = [path["podman"], "machine", "list", "--format", "json"]
        queries.append(([podman], parse_podman_machines))
    return queries


def list_macos(
    run: Optional[Run] = None,
    user: Optional[Tuple[str, int]] = None,
    which: Optional[Callable] = None,
) -> List[Row]:
    """Every installed hypervisor's guests, as the person at the screen."""
    user = user or macos_console.console_user()
    if user is None:
        logger.debug("Nobody is logged in at the console; no guests listed")
        return []
    paths = {name: _macos_tool(name, which) for name in _MACOS_TOOLS}
    paths = {name: found for name, found in paths.items() if found}
    rows: List[Row] = []
    for argvs, parser in _macos_queries(paths):
        outputs = []
        for argv in argvs:
            full = macos_console.as_user(argv, user)
            code, out = (run or _run)(full) if full else (1, "")
            outputs.append(out if code == 0 else "")
        rows.extend(parser(*outputs))
    return rows


def list_netbsd(
    run: Optional[Run] = None, exists: Optional[Callable] = None
) -> List[Row]:
    """Running NVMM / QEMU guests, and Xen guests on a dom0."""
    run, exists = run or _run, exists or os.path.exists
    rows: List[Row] = []
    code, out = run(["ps", "-axww", "-o", "pid,args"])
    if code == 0:
        rows.extend(parse_qemu_processes(out))
    if exists(XL):
        code, out = run(elevate([XL, "list"], "NetBSD"))
        if code == 0:
            rows.extend(parse_xl(out))
    return rows


# platform.system().lower() of the hosts listed here.
SYSTEMS = ("darwin", "netbsd")


def list_children(system: str) -> List[Row]:
    """The guests on a macOS (``darwin``) or NetBSD (``netbsd``) host."""
    if system == "darwin":
        return list_macos()
    if system == "netbsd":
        return list_netbsd()
    return []
