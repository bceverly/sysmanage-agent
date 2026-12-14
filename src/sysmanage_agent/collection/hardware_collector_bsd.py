# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
BSD hardware collector for SysManage Agent.
Handles BSD-specific (OpenBSD, FreeBSD, NetBSD) hardware information gathering.
"""

import logging
import platform
import re
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.collection import bsd_disks
from .hardware_collector_base import HardwareCollectorBase

logger = logging.getLogger(__name__)

# A system mount skipped in storage inventory; nothing writes there.
_TMP_MOUNT = "/tmp"  # NOSONAR  # nosec B108  # a path skipped, never written


def parse_swapctl_total_kb(text: str):
    """Total swap in KB from ``swapctl -sk`` (OpenBSD: ``total: 1048576
    1K-blocks allocated, ...``; NetBSD: ``total: 1048576K allocated, ...``)."""
    for line in (text or "").splitlines():
        match = re.match(r"\s*total:\s*(\d+)", line)
        if match:
            return int(match.group(1))
    return None


def bsd_swap_total_mb():
    """The host's total swap in MB, or None when it cannot be read."""
    if platform.system() == "FreeBSD":
        argv = ["sysctl", "-n", "vm.swap_total"]  # bytes
    else:
        argv = ["swapctl", "-sk"]
    try:
        result = subprocess.run(  # nosec B603, B607
            argv, capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return 0 if "no swap" in (result.stderr + result.stdout).lower() else None
    if platform.system() == "FreeBSD":
        try:
            return int(result.stdout.strip()) // (1024 * 1024)
        except ValueError:
            return None
    total = parse_swapctl_total_kb(result.stdout)
    return total // 1024 if total is not None else None


class HardwareCollectorBSD(HardwareCollectorBase):
    """Collects hardware information on BSD systems."""

    def _collect_cpu_model_and_vendor(self, cpu_info: Dict[str, Any]) -> None:
        """Collect CPU model name and extract vendor from sysctl hw.model."""
        result = subprocess.run(
            ["sysctl", "-n", "hw.model"],  # nosec B603, B607
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode == 0:
            cpu_info["model"] = result.stdout.strip()
            model_lower = result.stdout.lower()
            if "intel" in model_lower:
                cpu_info["vendor"] = "Intel"
            elif "amd" in model_lower:
                cpu_info["vendor"] = "AMD"
            else:
                cpu_info["vendor"] = "Unknown"

    def _collect_cpu_core_counts(self, cpu_info: Dict[str, Any]) -> None:
        """Collect thread and core counts from sysctl hw.ncpu and hw.ncpuonline."""
        result = subprocess.run(
            ["sysctl", "-n", "hw.ncpu"],  # nosec B603, B607
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode == 0:
            cpu_info["threads"] = int(result.stdout.strip())

        result = subprocess.run(
            ["sysctl", "-n", "hw.ncpuonline"],  # nosec B603, B607
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode == 0:
            cpu_info["cores"] = int(result.stdout.strip())
        else:
            cpu_info["cores"] = cpu_info.get("threads", 0)

    def _collect_cpu_frequency_sysctl(self, cpu_info: Dict[str, Any]) -> None:
        """Collect CPU frequency from sysctl keys (hw.cpuspeed, hw.clockrate, machdep.tsc_freq)."""
        for freq_key in ["hw.cpuspeed", "hw.clockrate", "machdep.tsc_freq"]:
            result = subprocess.run(
                ["sysctl", "-n", freq_key],  # nosec B603, B607
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                freq_value = result.stdout.strip()
                if freq_key == "machdep.tsc_freq":
                    cpu_info["frequency_mhz"] = int(int(freq_value) // 1000000)
                else:
                    cpu_info["frequency_mhz"] = int(freq_value)
                break

    def _parse_cpu_frequency_from_model(self, cpu_info: Dict[str, Any]) -> None:
        """Parse CPU frequency from the model name string as a fallback."""
        if "frequency_mhz" in cpu_info or "model" not in cpu_info:
            return

        model = cpu_info["model"]
        ghz_match = re.search(r"@\s*(\d+\.?\d*)\s*GHz", model, re.IGNORECASE)  # NOSONAR
        if ghz_match:
            freq_ghz = float(ghz_match.group(1))
            cpu_info["frequency_mhz"] = int(freq_ghz * 1000)
        else:
            mhz_match = re.search(r"(\d+)\s*MHz", model, re.IGNORECASE)  # NOSONAR
            if mhz_match:
                cpu_info["frequency_mhz"] = int(mhz_match.group(1))

    def get_cpu_info(self) -> Dict[str, Any]:
        """Get CPU information on OpenBSD/FreeBSD using sysctl."""

        cpu_info = {}
        try:
            self._collect_cpu_model_and_vendor(cpu_info)
            self._collect_cpu_core_counts(cpu_info)
            self._collect_cpu_frequency_sysctl(cpu_info)
            self._parse_cpu_frequency_from_model(cpu_info)

        except Exception as error:
            cpu_info["error"] = _("Failed to get BSD CPU info: %s") % str(error)

        return cpu_info

    def get_memory_info(self) -> Dict[str, Any]:
        """Get memory information on OpenBSD/FreeBSD using sysctl."""

        memory_info = {}
        try:
            # Get physical memory
            result = subprocess.run(
                ["sysctl", "-n", "hw.physmem"],  # nosec B603, B607
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode == 0:
                # hw.physmem returns bytes
                memory_bytes = int(result.stdout.strip())
                memory_info["total_mb"] = memory_bytes // (1024 * 1024)
            swap = bsd_swap_total_mb()
            if swap is not None:
                # The antivirus memory floor counts swap too.
                memory_info["swap_total_mb"] = swap

        except Exception as error:
            memory_info["error"] = _("Failed to get BSD memory info: %s") % str(error)

        return memory_info

    def _parse_df_storage_devices(self) -> List[Dict[str, Any]]:
        """Parse mounted filesystem information from ``df -k`` output."""
        storage_devices = []
        if not hasattr(self, "_mounted_names"):
            self._mounted_names = set()
        # -k: exact sizes.  -h rounded to two digits ("1.0G" for 1.04 GB),
        # so the server's percent and the host metric's disagreed and the
        # host's fullest mount was cleared (ROADMAP 28.16).
        result = subprocess.run(
            ["df", "-k"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,  # nosec B603, B607
        )
        if result.returncode != 0:
            return storage_devices

        lines = result.stdout.strip().split("\n")[1:]  # Skip header
        for line in lines:
            parts = line.split()
            if parts:
                # Mounted, even where skipped below (/tmp): not "unmounted".
                self._mounted_names.add(parts[0])
            if len(parts) >= 6:
                device_info = self._process_df_line(parts)
                if device_info is not None:
                    storage_devices.append(device_info)

        return storage_devices

    def _process_df_line(self, parts: List[str]) -> Optional[Dict[str, Any]]:
        """Process a single line of df output into a device info dict."""
        device_name = parts[0]
        mount_point = parts[5] if len(parts) > 5 else ""

        if self._should_skip_bsd_filesystem(device_name, mount_point):
            return None

        is_physical = self._is_physical_volume_bsd(device_name, mount_point)
        capacity_bytes = self._df_bytes(parts[1])
        used_bytes = self._df_bytes(parts[2])
        available_bytes = self._df_bytes(parts[3])

        return {
            "name": device_name,
            "size": self._df_human(parts[1], capacity_bytes),
            "used": self._df_human(parts[2], used_bytes),
            "available": self._df_human(parts[3], available_bytes),
            "mount_point": mount_point,
            "type": "unknown",
            "is_physical": is_physical,
            "device_type": "physical" if is_physical else "logical",
            "capacity_bytes": capacity_bytes,
            "used_bytes": used_bytes,
            "available_bytes": available_bytes,
            "file_system": "unknown",
        }

    def _df_bytes(self, value: str) -> int:
        """Bytes from a ``df -k`` field (KB; negative when root's reserve is
        in use) or, from an older caller, a human size."""
        if re.fullmatch(r"-?\d+", value or ""):
            return max(0, int(value)) * 1024
        return self._parse_size_to_bytes(value)

    def _df_human(self, value: str, size_bytes: int) -> str:
        if re.fullmatch(r"-?\d+", value or ""):
            return self._bytes_to_human_readable(size_bytes)
        return value

    def _collect_mount_filesystem_types(
        self, storage_devices: List[Dict[str, Any]]
    ) -> None:
        """Collect filesystem types from mount command and update storage devices."""
        result = subprocess.run(
            ["mount"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,  # nosec B603, B607
        )
        if result.returncode != 0:
            return

        mount_lines = result.stdout.strip().split("\n")
        device_types = {}
        for line in mount_lines:
            if " on " in line and " type " in line:
                parts = line.split()
                device = parts[0]
                type_idx = parts.index("type") + 1
                if type_idx < len(parts):
                    device_types[device] = parts[type_idx]
                continue
            # FreeBSD: "/dev/ada0p2 on / (ufs, local, soft-updates)"
            match = re.match(r"^(\S+) on .+? \((\w+)[,)]", line)
            if match:
                device_types[match.group(1)] = match.group(2)

        for device in storage_devices:
            if device["name"] in device_types:
                device["type"] = device_types[device["name"]]
                device["file_system"] = device_types[device["name"]]

    def get_storage_info(self) -> List[Dict[str, Any]]:
        """Get storage information on OpenBSD/FreeBSD using df and mount."""

        storage_devices = []
        self._mounted_names = set()
        try:
            storage_devices = self._parse_df_storage_devices()
            self._collect_mount_filesystem_types(storage_devices)
            self._add_physical_bsd_devices(storage_devices)

        except Exception as error:
            storage_devices.append(
                {"error": _("Failed to get BSD storage info: %s") % str(error)}
            )

        return storage_devices

    def _should_skip_bsd_filesystem(self, device_name: str, mount_point: str) -> bool:
        """Determine if a BSD filesystem should be skipped from storage inventory."""
        # Skip special/virtual filesystems
        # ptyfs (NetBSD's /dev/pts) is 1 KiB of 1 KiB, so it read "100% full"
        # and paged as a full disk (production, 2026-12-02).
        skip_devices = ["tmpfs", "kernfs", "procfs", "mfs", "fdesc", "ptyfs",
                        "devfs", "linprocfs", "linsysfs"]  # fmt: skip
        # Known system mount points to skip during storage inventory
        skip_mounts = ["/dev", "/proc", "/sys", _TMP_MOUNT]

        device_lower = device_name.lower()
        mount_lower = mount_point.lower()

        # Skip by device type
        for skip_dev in skip_devices:
            if skip_dev in device_lower:
                return True

        # Skip by mount point, and anything mounted under /dev (/dev/pts, /dev/fd)
        for skip_mount in skip_mounts:
            if mount_lower == skip_mount:
                return True
        if mount_lower.startswith("/dev/"):
            return True

        return False

    def _is_physical_volume_bsd(self, device_name: str, _mount_point: str) -> bool:
        """Determine if a BSD storage device is physical or logical."""
        device_lower = device_name.lower()

        # Physical device patterns for BSD systems
        # OpenBSD: wd (IDE/SATA), sd (SCSI/SATA/USB), cd (CD-ROM)
        # FreeBSD: ada (SATA), da (SCSI/USB), cd (CD-ROM)
        physical_patterns = [
            "/dev/wd",  # OpenBSD IDE/SATA drives
            "/dev/sd",  # OpenBSD/FreeBSD SCSI/SATA/USB drives
            "/dev/ada",  # FreeBSD SATA drives
            "/dev/da",  # FreeBSD SCSI/USB drives
            "/dev/cd",  # CD/DVD drives
            "/dev/nvd",  # NVMe drives
        ]

        # Logical volume patterns
        logical_patterns = [
            "tmpfs",
            "mfs",
            "procfs",
            "kernfs",
            "devfs",
        ]

        # Check for logical volumes first
        for pattern in logical_patterns:
            if pattern in device_lower:
                return False

        # Check for physical devices
        for pattern in physical_patterns:
            if device_lower.startswith(pattern):
                return True

        # Network mounts are logical
        if ":/" in device_name:  # NFS-style mounts
            return False

        # Default to physical for /dev/ devices, logical for everything else
        return device_name.startswith("/dev/")

    def _add_physical_bsd_devices(self, storage_devices: List[Dict[str, Any]]) -> None:
        """The host's real disks and their partitions (``bsd_disks``), the
        ones ``df`` did not already list.  Was a glob of /dev that took every
        OpenBSD/NetBSD partition node for a zero-size disk and missed
        FreeBSD's ``nda`` NVMe disks (ROADMAP 28.16 C2/C3)."""
        existing = {device.get("name") for device in storage_devices}
        existing |= getattr(self, "_mounted_names", set())
        disks, partitions = bsd_disks.disks_and_partitions(platform.system())
        for name, size in disks.items():
            path = f"/dev/{name}"
            if path not in existing:
                storage_devices.append(self._unmounted_device(path, size, "raw"))
                existing.add(path)
        for part in partitions:
            path = f"/dev/{part['name']}"
            if path not in existing:
                device = self._unmounted_device(path, part["bytes"], part["type"])
                device.update(is_physical=False, device_type="logical",
                              parent=f"/dev/{part['parent']}")  # fmt: skip
                storage_devices.append(device)
                existing.add(path)

    def _unmounted_device(
        self, path: str, size_bytes: int, file_system: str
    ) -> Dict[str, Any]:
        """A disk or partition no filesystem of the host has mounted."""
        return {
            "name": path,
            "size": (
                self._bytes_to_human_readable(size_bytes) if size_bytes else "Unknown"
            ),
            "used": "N/A",
            "available": "N/A",
            "mount_point": "",
            "type": "block",
            "is_physical": True,
            "device_type": "physical",
            "capacity_bytes": size_bytes,
            "used_bytes": 0,
            "available_bytes": size_bytes,
            "file_system": file_system,
        }

    def _detect_interface_header(
        self, line: str, original_line: str
    ) -> Optional[Dict[str, Any]]:
        """Detect and parse a new interface header line from ifconfig output.

        Returns a new interface dict if the line is a header, or None otherwise.
        Returns an empty dict (falsy check won't work, use 'is None') to signal
        that the interface should be skipped (e.g., loopback).
        """
        if (
            original_line.startswith("\t")
            or original_line.startswith(" ")
            or ":" not in line
            or " flags=" not in line
        ):
            return None

        interface_name = line.split(":")[0]
        if interface_name == "lo0":  # Skip loopback
            return {}

        flags_str = ""
        is_up = False
        if "flags=" in line:
            flags_start = line.find("flags=") + 6
            flags_end = line.find(">", flags_start)
            if flags_end > flags_start:
                flags_str = line[flags_start:flags_end]
                is_up = "UP" in flags_str

        return {
            "name": interface_name,
            "flags": flags_str,
            "interface_type": "ethernet",
            "hardware_type": "ethernet",
            "mac_address": "",
            "ipv4_address": None,
            "ipv6_address": None,
            "subnet_mask": None,
            "is_active": is_up,
            "speed_mbps": None,
        }

    def _parse_interface_ether(
        self, line: str, current_interface: Dict[str, Any]
    ) -> None:
        """Parse MAC address from an ifconfig ether line."""
        parts = line.split()
        if len(parts) >= 2:
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["mac_address"] = parts[1]

    def _parse_interface_inet(
        self, line: str, current_interface: Dict[str, Any]
    ) -> None:
        """Parse IPv4 address and subnet mask from an ifconfig inet line."""
        parts = line.split()
        if len(parts) >= 2:
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["ipv4_address"] = parts[1]
        if "netmask" in parts:
            netmask_idx = parts.index("netmask")
            if netmask_idx + 1 < len(parts):
                netmask_hex = parts[netmask_idx + 1]
                if netmask_hex.startswith("0x"):
                    try:
                        netmask_int = int(netmask_hex, 16)
                        subnet_mask = ".".join(
                            [
                                str((netmask_int >> (8 * (3 - i))) & 0xFF)
                                for i in range(4)
                            ]
                        )
                        # pylint: disable-next=unsupported-assignment-operation
                        current_interface["subnet_mask"] = subnet_mask
                    except ValueError:
                        pass

    def _parse_interface_inet6(
        self, line: str, current_interface: Dict[str, Any]
    ) -> None:
        """Parse IPv6 address from an ifconfig inet6 line, skipping link-local."""
        parts = line.split()
        if len(parts) >= 2:
            ipv6_addr = parts[1]
            if "%" in ipv6_addr:
                ipv6_addr = ipv6_addr.split("%")[0]
            if (
                not ipv6_addr.startswith("fe80:")
                and current_interface.get("ipv6_address") is None
            ):
                # pylint: disable-next=unsupported-assignment-operation
                current_interface["ipv6_address"] = ipv6_addr

    def _parse_interface_media(
        self, line: str, current_interface: Dict[str, Any]
    ) -> None:
        """Parse media type from an ifconfig media line."""
        if "Ethernet" in line:
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["interface_type"] = "ethernet"
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["hardware_type"] = "ethernet"
        elif "IEEE802.11" in line or "wireless" in line.lower():
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["interface_type"] = "wireless"
            # pylint: disable-next=unsupported-assignment-operation
            current_interface["hardware_type"] = "wireless"

    def _parse_interface_detail_line(
        self, line: str, current_interface: Dict[str, Any]
    ) -> None:
        """Parse an indented detail line for the current interface."""
        if "ether " in line:
            self._parse_interface_ether(line, current_interface)
        elif "inet " in line:
            self._parse_interface_inet(line, current_interface)
        elif "inet6 " in line:
            self._parse_interface_inet6(line, current_interface)
        elif "media:" in line:
            self._parse_interface_media(line, current_interface)

    def _process_ifconfig_line(
        self,
        original_line: str,
        current_interface: Optional[Dict[str, Any]],
        network_interfaces: List[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        """Process a single ifconfig output line.

        Returns the updated current_interface (may be changed, None, or same).
        """
        line = original_line.strip()
        if not line:
            return current_interface

        header = self._detect_interface_header(line, original_line)
        if header is not None:
            if current_interface:
                network_interfaces.append(current_interface)
            # Empty dict means skip (e.g., loopback)
            return header if header else None

        is_detail_line = original_line.startswith(("\t", " "))
        if current_interface and is_detail_line:
            self._parse_interface_detail_line(line, current_interface)

        return current_interface

    def _parse_ifconfig_output(self, stdout: str) -> List[Dict[str, Any]]:
        """Parse ifconfig -a output into a list of network interfaces."""
        network_interfaces: List[Dict[str, Any]] = []
        current_interface: Optional[Dict[str, Any]] = None

        for line in stdout.split("\n"):
            current_interface = self._process_ifconfig_line(
                line, current_interface, network_interfaces
            )

        # Add the last interface
        if current_interface:
            network_interfaces.append(current_interface)

        return network_interfaces

    def get_network_info(self) -> List[Dict[str, Any]]:
        """Get network information on OpenBSD/FreeBSD using ifconfig."""
        try:
            result = subprocess.run(
                ["ifconfig", "-a"],  # nosec B603, B607
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if result.returncode != 0:
                return []

            return self._parse_ifconfig_output(result.stdout)

        except Exception as error:
            return [{"error": _("Failed to get BSD network info: %s") % str(error)}]
