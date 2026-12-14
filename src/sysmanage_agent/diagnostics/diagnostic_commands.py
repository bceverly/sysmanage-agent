# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The commands ``collect_diagnostics`` runs, per operating system.

ROADMAP 28.16 (G-23 / C27): every section ran Linux's commands --
``journalctl``, GNU ``ps --sort``, ``free -h``, ``ip``, ``ss`` and the
Debian / RHEL network files -- so on Alpine (busybox, OpenRC), the BSDs and
macOS the command "succeeded" with empty sections.  Each section now has the
commands that OS has: the syslog files and ``dmesg`` where there is no
journal, BSD ``ps -r`` / ``-m``, ``vmstat`` / ``vm_stat``, ``ifconfig`` and
``netstat``, ``sockstat`` on FreeBSD, macOS's ``log show``, and the network
configuration where each OS keeps it.  Windows keeps its own collector.
"""

import os
import platform
import shutil
from typing import Callable, List, Optional, Tuple

Commands = List[Tuple[str, str]]
Lookup = Callable[[str], Optional[str]]

_AUTH_LINUX = (
    "tail -n 50 /var/log/auth.log 2>/dev/null || tail -n 50 /var/log/secure "
    "2>/dev/null || echo 'Auth logs not accessible'"
)
_MACOS_LOG = "log show --last 1h --style compact"


def _flavor(system: str, lookup: Lookup) -> str:
    """``systemd`` / ``linux`` (no journal: Alpine, Void) / ``busybox``
    process tools / a BSD / ``darwin``."""
    if system != "Linux":
        return system.lower()
    return "systemd" if lookup("journalctl") else "linux"


def _busybox_ps(lookup: Lookup) -> bool:
    found = lookup("ps")
    return bool(found) and os.path.realpath(found).endswith("busybox")


def system_logs(
    system: Optional[str] = None, lookup: Lookup = shutil.which
) -> Commands:
    """(command, key) pairs for the recent system log section."""
    flavor = _flavor(system or platform.system(), lookup)
    if flavor == "systemd":
        return [
            ("journalctl --since '1 hour ago' --no-pager -n 100", "journalctl_recent"),
            ("dmesg | tail -n 50", "dmesg_recent"),
            (_AUTH_LINUX, "auth_log"),
        ]
    if flavor == "darwin":
        return [
            (f"{_MACOS_LOG} | tail -n 100", "log_recent"),
            (f"{_MACOS_LOG} --predicate 'process == \"sshd\" OR process == "
             f"\"authd\"' | tail -n 50", "auth_log"),  # fmt: skip
        ]
    auth = {"openbsd": "/var/log/authlog", "netbsd": "/var/log/authlog"}.get(
        flavor, "/var/log/auth.log"
    )
    return [
        ("tail -n 100 /var/log/messages", "messages_recent"),
        ("dmesg | tail -n 50", "dmesg_recent"),
        (f"tail -n 50 {auth} 2>/dev/null || echo 'Auth logs not accessible'",
         "auth_log"),  # fmt: skip
    ]


def network_info(
    system: Optional[str] = None, lookup: Lookup = shutil.which
) -> Commands:
    """(command, key) pairs for interfaces, routes, sockets and DNS."""
    system = system or platform.system()
    dns = ("cat /etc/resolv.conf 2>/dev/null || echo 'DNS config not accessible'",
           "dns_config")  # fmt: skip
    if system == "Linux":
        sockets = "ss -tulpn" if lookup("ss") else "netstat -tuln"
        return [("ip addr show", "interfaces"), ("ip route show", "routes"),
                (sockets, "connections"), dns]  # fmt: skip
    sockets = "sockstat -46l" if system == "FreeBSD" else "netstat -an"
    return [("ifconfig -a", "interfaces"), ("netstat -rn", "routes"),
            (sockets, "connections"), dns]  # fmt: skip


def network_config(system: Optional[str] = None) -> str:
    """The command that prints this OS's network configuration."""
    system = system or platform.system()
    if system == "Linux":
        return (
            "cat /etc/network/interfaces /etc/netplan/*.yaml "
            "/etc/sysconfig/network-scripts/ifcfg-* /etc/sysconfig/network/ifcfg-* "
            "2>/dev/null || echo 'Network config not found'"
        )
    if system in ("FreeBSD", "NetBSD"):
        return (
            "grep -E '^(ifconfig_|defaultrouter|ipv6_|auto_ifconfig|dhcpcd)' "
            "/etc/rc.conf 2>/dev/null || echo 'Network config not found'"
        )
    if system == "OpenBSD":
        return "head -n 20 /etc/hostname.* /etc/mygate 2>/dev/null"
    if system == "Darwin":
        return "networksetup -listallhardwareports"
    return "echo 'Network config not found'"


def process_info(
    system: Optional[str] = None, lookup: Lookup = shutil.which
) -> Commands:
    """(command, key) pairs: the busiest processes, load and memory."""
    system = system or platform.system()
    if system == "Linux" and _busybox_ps(lookup):
        return [("top -b -n 1 | head -n 25", "top_processes_cpu"),
                ("uptime", "system_load"), ("free -m", "memory_info")]  # fmt: skip
    if system == "Linux":
        return [
            ("ps aux --sort=-%cpu | head -n 20", "top_processes_cpu"),
            ("ps aux --sort=-%mem | head -n 20", "top_processes_memory"),
            ("uptime", "system_load"),
            ("free -h", "memory_info"),
        ]
    memory = "vm_stat" if system == "Darwin" else "vmstat"
    return [
        ("ps aux -r | head -n 20", "top_processes_cpu"),
        ("ps aux -m | head -n 20", "top_processes_memory"),
        ("uptime", "system_load"),
        (memory, "memory_info"),
    ]


def error_logs(system: Optional[str] = None, lookup: Lookup = shutil.which) -> Commands:
    """(command, key) pairs for system and kernel errors."""
    flavor = _flavor(system or platform.system(), lookup)
    if flavor == "systemd":
        system_errors = "journalctl -p err --since '1 hour ago' --no-pager -n 50"
    elif flavor == "darwin":
        system_errors = f"{_MACOS_LOG} --predicate 'messageType == error' | tail -n 50"
    else:
        system_errors = "grep -i error /var/log/messages | tail -n 50"
    return [
        (system_errors, "system_errors"),
        ("dmesg | grep -i error | tail -n 20", "kernel_errors"),
    ]
