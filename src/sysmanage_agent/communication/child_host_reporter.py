# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Periodic agent-driven child host listing reporter (post-cutover home).

Drop-in replacement for ``communication/child_host_collector.ChildHostCollector``
that does not depend on the legacy ``operations/child_host_*`` cluster.

Responsibilities (mirroring the legacy collector's public surface):

* :meth:`send_child_hosts_update` -- runs the same hypervisor-listing
  shell that the engine's ``build_list_child_hosts_plan`` emits, parses
  the section-delimited stdout, enriches bhyve rows from
  ``/vm/metadata/<name>.json``, and ships a ``child_host_list_update``
  message to the server.

* :meth:`child_host_heartbeat` -- periodic 60 s loop calling
  :meth:`send_child_hosts_update`.  On Windows hosts it also drives
  the WSL keep-alive lifecycle (``~/.wslconfig`` + per-distro
  ``sleep infinity`` Popen) via :class:`WslKeepalive`.

Switching from the legacy collector is a one-line import change in
``data_collector.py``:

    # before:
    from src.sysmanage_agent.communication.child_host_collector import ChildHostCollector
    self.child_host_collector = ChildHostCollector(agent_instance)

    # after:
    from src.sysmanage_agent.communication.child_host_reporter import ChildHostReporter
    self.child_host_collector = ChildHostReporter(agent_instance)

The legacy collector and this reporter MUST NOT both be wired in
concurrently -- they each ship periodic ``child_host_list_update``
messages and would generate duplicates.

The hypervisor-listing shell is duplicated from the engine here so the
reporter doesn't need the engine ``.so`` to be loadable on the agent
side (which would be odd -- the engine is server-side Pro+ binary, not
agent-side).  When the engine adds new sections in the future, mirror
the change here.
"""

import asyncio
import json
import logging
import platform
import subprocess  # nosec B404 # required for hypervisor list shell
from typing import Any, Dict, List, TYPE_CHECKING

from src.sysmanage_agent.communication import child_host_desktop, child_host_macs
from src.sysmanage_agent.core.agent_privileges import elevate_shell
from src.i18n import _
from src.sysmanage_agent.wsl.keepalive import WslKeepalive, is_windows

if TYPE_CHECKING:
    from main import SysManageAgent  # noqa: F401


# Same shell as virtualization_engine container_engine.build_list_child_hosts_plan.
# Kept duplicated rather than imported from the engine because the engine is a
# server-side Pro+ binary and we don't want the agent to depend on it being
# loadable agent-side.  Update both when adding new sections.
_LISTING_SHELL = (
    "set +e\n"
    "echo '===LXD==='\n"
    "command -v lxc >/dev/null 2>&1 && lxc list --format json 2>/dev/null || echo '[]'\n"
    "echo '===KVM==='\n"
    "command -v virsh >/dev/null 2>&1 && {virsh} 2>/dev/null || true\n"
    "{kvm_macs}"
    "echo '===BHYVE==='\n"
    "command -v vm >/dev/null 2>&1 && {vm} 2>/dev/null || true\n"
    "echo '===BHYVE_META==='\n"
    "if [ -d /vm/metadata ]; then\n"
    "  for f in /vm/metadata/*.json; do\n"
    '    [ -f "$f" ] || continue\n'
    '    cat "$f"\n'
    "    echo\n"
    "  done\n"
    "fi\n"
    "{bhyve_macs}"
    "echo '===VMM==='\n"
    "command -v vmctl >/dev/null 2>&1 && {vmctl} 2>/dev/null || true\n"
    "echo '===WSL==='\n"
    "command -v wsl >/dev/null 2>&1 && wsl --list --verbose 2>/dev/null || true\n"
    "exit 0\n"
)


# platform.system().lower() of every OS with a child-host listing.
_REPORTING_SYSTEMS = ("windows", "linux", "openbsd", "freebsd", "darwin", "netbsd")


def _listing_shell() -> str:
    """The listing shell with each hypervisor query as this host must run it:
    through the privileged runner, so no ``sudo`` where the agent is root
    (OpenBSD has none -- vmm guests never listed) and ``sudo -n`` with a rule
    where it is not (FreeBSD's ``vm list``, ROADMAP 28.16 G-25)."""
    queries = {
        "virsh": "virsh list --all",
        "vm": "vm list",
        "vmctl": "vmctl status",
    }
    elevated = {name: elevate_shell(query) for name, query in queries.items()}
    # The MAC sections (28.5): what the server needs before it links a VM to
    # an approved host.  Same privilege as ``virsh list``.
    elevated["kvm_macs"] = child_host_macs.KVM_MACS_SHELL.format(
        virsh_names=elevate_shell("virsh list --all --name"),
        virsh_iflist=elevate_shell("virsh domiflist"),
    )
    elevated["bhyve_macs"] = child_host_macs.BHYVE_MACS_SHELL
    return _LISTING_SHELL.format(**elevated)


def _split_section_blocks(stdout: str) -> Dict[str, str]:
    """Split sectioned listing-shell stdout into ``{section_name: block_text}``."""
    blocks: Dict[str, str] = {}
    current: str = ""
    buf: List[str] = []
    for raw in stdout.splitlines():
        if raw.startswith("===") and raw.rstrip().endswith("==="):
            if current:
                blocks[current] = "\n".join(buf)
            current = raw.strip("=").strip().lower()
            buf = []
            continue
        if current:
            buf.append(raw)
    if current:
        blocks[current] = "\n".join(buf)
    return blocks


def _normalize_status(state: str) -> str:
    """Map raw hypervisor state strings to the canonical sysmanage status set."""
    canonical = (state or "").strip().lower()
    if canonical in ("running", "up"):
        return "running"
    if canonical in ("stopped", "shut", "off", "halted"):
        return "stopped"
    return canonical or "unknown"


def _parse_lxd(text: str) -> List[Dict[str, Any]]:
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return []
    out: List[Dict[str, Any]] = []
    for item in data:
        name = item.get("name") or ""
        if not name:
            continue
        row = {
            "child_name": name,
            "child_type": "lxd",
            "status": _normalize_status(item.get("status") or ""),
        }
        macs = child_host_macs.lxd_macs(item)
        if macs:
            row["mac_addresses"] = macs
        out.append(row)
    return out


def _parse_kvm(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_header = False
    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        if not seen_header:
            if stripped.lstrip().startswith("Id"):
                seen_header = True
            continue
        if stripped.lstrip().startswith("---"):
            continue
        parts = stripped.split()
        if len(parts) < 3:
            continue
        # virsh list --all: "Id   Name   State"
        # State may be one or two tokens (e.g. "shut off").
        name = parts[1]
        state = " ".join(parts[2:])
        out.append(
            {
                "child_name": name,
                "child_type": "kvm",
                "status": _normalize_status(state),
            }
        )
    return out


def _parse_bhyve(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_header = False
    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        if not seen_header:
            if stripped.lstrip().startswith("NAME"):
                seen_header = True
            continue
        parts = stripped.split()
        if not parts:
            continue
        state = parts[-1] if parts else ""
        if state.startswith("(") and len(parts) >= 2:
            state = parts[-2]
        out.append(
            {
                "child_name": parts[0],
                "child_type": "bhyve",
                "status": _normalize_status(state),
            }
        )
    return out


def _iter_top_level_json_objects(text: str):
    """Yield each top-level ``{...}`` document substring from concatenated JSON.

    Walks ``text`` character-by-character tracking brace depth; emits the
    buffered substring each time depth returns to zero.  Used by
    :func:`_parse_bhyve_meta` to split the ``===BHYVE_META===`` block
    (which is one JSON object per ``/vm/metadata/<name>.json`` file
    concatenated together with newlines) into individually-parseable
    documents.
    """
    buf = ""
    depth = 0
    for char in text:
        if char == "{":
            if depth == 0:
                buf = ""
            depth += 1
        if depth > 0:
            buf += char
        if char == "}":
            depth -= 1
            if depth == 0 and buf.strip():
                yield buf
                buf = ""


def _parse_bhyve_meta(text: str) -> Dict[str, Dict[str, Any]]:
    """Parse the ``===BHYVE_META===`` block: concatenated JSON objects."""
    if not text or not text.strip():
        return {}
    metas: Dict[str, Dict[str, Any]] = {}
    for doc in _iter_top_level_json_objects(text):
        try:
            obj = json.loads(doc)
        except (TypeError, ValueError):
            continue
        if not isinstance(obj, dict):
            continue
        name = obj.get("vm_name") or ""
        if name:
            metas[name] = obj
    return metas


def _parse_vmm(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_header = False
    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped.strip():
            continue
        if not seen_header:
            if stripped.lstrip().startswith("ID"):
                seen_header = True
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        out.append(
            {
                "child_name": parts[-1],
                "child_type": "vmm",
                "status": "running",
            }
        )
    return out


def _parse_wsl(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen_header = False
    for line in text.splitlines():
        stripped = line.strip("\ufeff").rstrip()
        if not stripped.strip():
            continue
        if not seen_header:
            if "NAME" in stripped and "STATE" in stripped:
                seen_header = True
            continue
        if stripped.lstrip().startswith("*"):
            stripped = stripped.lstrip().lstrip("*").lstrip()
        parts = stripped.split()
        if len(parts) < 2:
            continue
        out.append(
            {
                "child_name": parts[0],
                "child_type": "wsl",
                "status": _normalize_status(parts[1]),
            }
        )
    return out


def decode_wsl_output(raw: bytes) -> str:
    """``wsl.exe`` writes UTF-16LE (UTF-8 when ``WSL_UTF8=1``)."""
    if b"\x00" in raw:
        return raw.decode("utf-16-le", errors="ignore").replace("\x00", "")
    return raw.decode("utf-8", errors="ignore")


def _parse_listing_stdout(stdout: str) -> List[Dict[str, Any]]:
    """Parse the listing shell's section-delimited stdout into child host rows.

    Mirrors the OSS-side ``proplus_dispatch._parse_list_child_hosts_stdout``
    parser, including the bhyve metadata enrichment that lifts hostname
    / vm_ip / distribution out of ``/vm/metadata/<name>.json`` and
    attaches them to the bhyve listing rows.
    """
    blocks = _split_section_blocks(stdout)
    children: List[Dict[str, Any]] = []
    children.extend(_parse_lxd(blocks.get("lxd", "")))
    kvm_children = _parse_kvm(blocks.get("kvm", ""))
    child_host_macs.attach(
        kvm_children, child_host_macs.parse_name_macs(blocks.get("kvm_macs", ""))
    )
    children.extend(kvm_children)
    bhyve_children = _parse_bhyve(blocks.get("bhyve", ""))
    child_host_macs.attach(
        bhyve_children,
        child_host_macs.parse_name_macs(blocks.get("bhyve_macs", "")),
    )
    bhyve_metas = _parse_bhyve_meta(blocks.get("bhyve_meta", ""))
    for child in bhyve_children:
        meta = bhyve_metas.get(child["child_name"])
        if meta:
            if meta.get("hostname"):
                child["hostname"] = meta["hostname"]
            if meta.get("vm_ip"):
                child["vm_ip"] = meta["vm_ip"]
            if meta.get("distribution"):
                child["distribution"] = {"distribution_name": meta["distribution"]}
    children.extend(bhyve_children)
    children.extend(_parse_vmm(blocks.get("vmm", "")))
    children.extend(_parse_wsl(blocks.get("wsl", "")))
    return children


class ChildHostReporter:
    """Periodic agent-driven child host listing reporter.

    Same constructor signature as the legacy ``ChildHostCollector`` so
    a swap in ``data_collector.py`` is one-line.  The agent reference
    is held only so we can call ``self.agent.create_message`` /
    ``self.agent.send_message`` and read host_id from the registration
    manager.
    """

    def __init__(self, agent_instance: "SysManageAgent"):
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)
        self._wsl_keepalive = WslKeepalive(self.logger)

    # ------------------------------------------------------------------
    # Listing shell + send
    # ------------------------------------------------------------------

    def _run_listing_shell(self) -> str:
        """Run the listing shell and return its stdout (or empty string on failure)."""
        if is_windows():
            return self._run_windows_listing()
        try:
            result = subprocess.run(  # nosec B603 B607
                ["sh", "-c", _listing_shell()],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            return result.stdout or ""
        except Exception as exc:  # pylint: disable=broad-exception-caught
            self.logger.debug("Listing shell failed: %s", exc)
            return ""

    def _run_windows_listing(self) -> str:
        """Windows has no ``sh``: the listing shell's FileNotFoundError meant
        WSL instances were never reported (G-24).  ``wsl --list --verbose``
        is run directly and wrapped in the shell's WSL section, so the same
        parser reads it."""
        try:
            result = subprocess.run(  # nosec B603 B607
                ["wsl", "--list", "--verbose"],
                capture_output=True,
                timeout=30,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as exc:  # pylint: disable=broad-exception-caught
            self.logger.debug("WSL listing failed: %s", exc)
            return ""
        if result.returncode != 0:
            return ""
        return "===WSL===\n" + decode_wsl_output(result.stdout or b"")

    def _list_child_hosts(self, os_type: str) -> List[Dict[str, Any]]:
        """macOS and NetBSD have their own listing (G-26); every other OS
        runs the listing shell."""
        if os_type in child_host_desktop.SYSTEMS:
            return child_host_desktop.list_children(os_type)
        return _parse_listing_stdout(self._run_listing_shell())

    async def send_child_hosts_update(self) -> None:
        """Run the listing shell and ship a ``child_host_list_update`` to the server."""
        os_type = platform.system().lower()
        if os_type not in _REPORTING_SYSTEMS:
            return
        try:
            # Up to 30 s of subprocess: off the event loop, so heartbeats and
            # the receive loop keep running meanwhile.
            child_hosts = await asyncio.to_thread(self._list_child_hosts, os_type)

            child_hosts_info: Dict[str, Any] = {
                "success": True,
                "child_hosts": child_hosts,
                "count": len(child_hosts),
                "hostname": self.agent.registration.get_system_info()["hostname"],
            }
            host_approval = self.agent.registration_manager.get_host_approval_from_db()
            if host_approval:
                child_hosts_info["host_id"] = str(host_approval.host_id)

            message = self.agent.create_message(
                "child_host_list_update", child_hosts_info
            )
            self.logger.debug(
                "AGENT_DEBUG: Sending child hosts message: %s", message["message_id"]
            )
            success = await self.agent.send_message(message)
            if success:
                self.logger.debug(
                    "AGENT_DEBUG: Child hosts data sent successfully (%d hosts)",
                    len(child_hosts),
                )
            else:
                self.logger.warning(_("Failed to send child hosts data"))
        except Exception as exc:  # pylint: disable=broad-exception-caught
            self.logger.error(_("Error collecting/sending child hosts data: %s"), exc)

    # ------------------------------------------------------------------
    # Periodic loop + Windows-specific keep-alive integration
    # ------------------------------------------------------------------

    async def child_host_heartbeat(self) -> None:
        """60 s loop: keep WSL alive on Windows, then ship a listing update."""
        self.logger.debug("Child host heartbeat started")

        if is_windows():
            if self._wsl_keepalive.ensure_wslconfig():
                self._wsl_keepalive.restart_wsl()
            self.logger.info("Starting WSL keep-alive processes")
            self._wsl_keepalive.ensure_keepalive_processes()

        heartbeat_interval = 60
        try:
            while self.agent.running:
                try:
                    await asyncio.sleep(heartbeat_interval)
                    if is_windows():
                        self._wsl_keepalive.ensure_keepalive_processes()
                    await self.send_child_hosts_update()
                    self.logger.debug("AGENT_DEBUG: Child host heartbeat completed")
                except asyncio.CancelledError:
                    self.logger.debug("Child host heartbeat canceled")
                    raise
                except Exception as exc:  # pylint: disable=broad-exception-caught
                    self.logger.error(_("Child host heartbeat error: %s"), exc)
                    continue
        finally:
            if is_windows():
                self.logger.info("Stopping WSL keep-alive processes")
            self._wsl_keepalive.stop_all_keepalive_processes()
