# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The one list of programs the agent may run through ``sudo -n``.

WHY ONE LIST
------------
Eight packaged builds run the agent as the unprivileged ``sysmanage-agent``
user (deb, rpm, SUSE, Arch, FreeBSD, NetBSD) and reach root only through the
sudoers file each package installs.  Those six files used to drift from the
code and from each other: handlers called ``useradd``, ``hostnamectl``,
``kill``, ``chronyc`` or ``vm list`` with no rule anywhere, read iptables and
pf without sudo although rules existed, and called ``sudo`` unconditionally on
the root builds (Alpine, OpenBSD) where it is not installed (ROADMAP 28.16).

This module is the single source of truth for both sides:

* ``core.agent_privileges.elevate`` prefixes ``sudo -n`` only for a program
  whose name is in :data:`SUDO_TOOLS`, and never when the agent is root;
* ``tests/test_sudoers_allowlist.py`` parses every package's sudoers file and
  fails when a file grants a path this list does not name, or lacks one it
  does.  A new privileged call therefore needs a line here AND a rule in each
  file -- the test says which.

Paths, not names, per package family, because the same tool lives in
different places (``/usr/sbin/pw`` on FreeBSD, ``/usr/pkg/bin/pkgin`` on
NetBSD).  A rule for a path that does not exist on a given host is harmless.
"""

from functools import lru_cache
from typing import Dict, FrozenSet

# Shared by every packaged Linux build (deb, rpm, SUSE, Arch).  No ``rm`` on
# any family, nor ``zfs destroy`` / ``btrfs subvolume delete`` rules (server
# ROADMAP 28.24): removals go through the root helper (core.root_files).
_LINUX_COMMON = frozenset(
    {
        "/bin/bunzip2",
        "/bin/cat",
        "/bin/chattr",
        "/bin/dd",
        "/bin/gunzip",
        "/bin/ln",
        "/bin/mkdir",
        "/bin/mount",
        "/bin/systemctl",
        "/bin/test",
        "/bin/umount",
        "/bin/xz",
        "/sbin/auditctl",
        "/sbin/btrfs",
        "/sbin/mkswap",
        "/sbin/modprobe",
        "/sbin/shutdown",
        "/sbin/sshd",
        "/sbin/swapoff",
        "/sbin/swapon",
        "/usr/bin/btrfs",
        "/usr/bin/bunzip2",
        "/usr/bin/cat",
        "/usr/bin/chattr",
        "/usr/bin/chkrootkit",
        "/usr/bin/createrepo_c",
        "/usr/bin/dd",
        "/usr/bin/eject",
        "/usr/bin/firewall-cmd",
        "/usr/bin/flatpak",
        "/usr/bin/fwupdmgr",
        "/usr/bin/genisoimage",
        "/usr/bin/growisofs",
        "/usr/bin/gunzip",
        "/usr/bin/ipmitool",
        "/usr/bin/ln",
        "/usr/bin/lvs",
        "/usr/bin/mkdir",
        "/usr/bin/mkisofs",
        "/usr/bin/mount",
        "/usr/bin/nginx",
        "/usr/bin/nsenter",
        "/usr/bin/qemu-img",
        "/usr/bin/rkhunter",
        "/usr/bin/sha256sum",
        "/usr/bin/smartctl",
        "/usr/bin/snap",
        "/usr/bin/systemctl",
        "/usr/bin/test",
        "/usr/bin/umount",
        "/usr/bin/update-ca-trust",
        "/usr/bin/virsh",
        "/usr/bin/virt-install",
        "/usr/bin/xorriso",
        "/usr/bin/xorrisofs",
        "/usr/bin/xz",
        "/usr/local/sbin/restate",
        "/usr/sbin/auditctl",
        "/usr/sbin/btrfs",
        "/usr/sbin/chkrootkit",
        "/usr/sbin/createrepo",
        "/usr/sbin/lvs",
        "/usr/sbin/mkswap",
        "/usr/sbin/modprobe",
        "/usr/sbin/nginx",
        "/usr/sbin/restate",
        "/usr/sbin/rkhunter",
        "/usr/sbin/shutdown",
        "/usr/sbin/smartctl",
        "/usr/sbin/sshd",
        "/usr/sbin/swapoff",
        "/usr/sbin/swapon",
        "/usr/sbin/sysmanage-agent-helper",
        "/usr/sbin/sysmanage-drill-firewall",
        "/usr/sbin/sysmanage-malware-scan",
        "/usr/sbin/usermod",
        "/usr/sbin/zfs",
    }
)

# ROADMAP 28.16: the handlers that had no rule anywhere.  hostname
# (change_hostname), user and group accounts, kill_process, resync_clock, the
# firewall status reads, ufw on every distribution that packages it, and the
# LXD bridge's IP forwarding.  The argument forms each rule allows are in the
# sudoers files themselves.
_LINUX_PRIVILEGED_OPS = frozenset(
    {
        "/usr/bin/hostnamectl",
        "/usr/bin/hostname",
        "/bin/hostname",
        "/usr/bin/tee",
        "/usr/sbin/userdel",
        "/usr/sbin/groupadd",
        "/usr/sbin/groupdel",
        "/usr/bin/kill",
        "/bin/kill",
        "/usr/bin/chronyc",
        "/usr/sbin/chronyd",
        "/usr/sbin/ntpdate",
        "/usr/bin/sntp",
        "/usr/sbin/iptables",
        "/usr/sbin/ip6tables",
        "/usr/sbin/nft",
        "/usr/sbin/sysctl",
        "/usr/sbin/ufw",
    }
)
_DEBIAN_ONLY = frozenset(
    {
        "/opt/CrowdStrike/falconctl",
        "/opt/McAfee/ens/tp/bin/mfetpcli",
        "/opt/Symantec/symantec_antivirus/sav",
        "/opt/sentinelone/bin/sentinelctl",
        "/opt/sophos-spl/bin/sophosctl",
        "/snap/bin/canonical-livepatch",
        "/snap/bin/lxc",
        "/snap/bin/lxd",
        "/snap/bin/snap",
        "/usr/bin/apt",
        "/usr/bin/apt-get",
        "/usr/bin/apt-mirror",
        "/usr/bin/do-release-upgrade",
        "/usr/bin/dpkg",
        "/usr/bin/pro",
        "/usr/bin/reposync",
        "/usr/sbin/update-ca-certificates",
    }
)
_RHEL_ONLY = frozenset(
    {
        "/bin/firewall-cmd",
        "/opt/CrowdStrike/falconctl",
        "/opt/McAfee/ens/tp/bin/mfetpcli",
        "/opt/Symantec/symantec_antivirus/sav",
        "/opt/sentinelone/bin/sentinelctl",
        "/opt/sophos-spl/bin/sophosctl",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/snap/bin/lxc",
        "/snap/bin/lxd",
        "/usr/bin/dnf",
        "/usr/bin/freshclam",
        "/usr/bin/reposync",
        "/usr/bin/rpm",
        "/usr/bin/yum",
        "/usr/bin/yum-config-manager",
        "/usr/sbin/getenforce",
        "/usr/sbin/getsebool",
        "/usr/sbin/poweroff",
        "/usr/sbin/reboot",
        "/usr/sbin/semanage",
        "/usr/sbin/setenforce",
        "/usr/sbin/setsebool",
    }
)
_SUSE_ONLY = frozenset(
    {
        "/bin/firewall-cmd",
        "/opt/CrowdStrike/falconctl",
        "/opt/McAfee/ens/tp/bin/mfetpcli",
        "/opt/Symantec/symantec_antivirus/sav",
        "/opt/sentinelone/bin/sentinelctl",
        "/opt/sophos-spl/bin/sophosctl",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/usr/bin/dnf",
        "/usr/bin/freshclam",
        "/usr/bin/rpm",
        "/usr/bin/yum",
        "/usr/bin/yum-config-manager",
        "/usr/bin/zypper",
        "/usr/sbin/update-ca-certificates",
        "/usr/sbin/getenforce",
        "/usr/sbin/getsebool",
        "/usr/sbin/poweroff",
        "/usr/sbin/reboot",
        "/usr/sbin/semanage",
        "/usr/sbin/setenforce",
        "/usr/sbin/setsebool",
    }
)
_ARCH_ONLY = frozenset(
    {
        "/bin/firewall-cmd",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/usr/bin/freshclam",
        "/usr/bin/pacman",
        "/usr/sbin/getenforce",
        "/usr/sbin/getsebool",
        "/usr/sbin/poweroff",
        "/usr/sbin/reboot",
        "/usr/sbin/semanage",
        "/usr/sbin/setenforce",
        "/usr/sbin/setsebool",
    }
)
_FREEBSD = frozenset(
    {
        "/bin/dd",
        "/bin/ln",
        "/bin/mkdir",
        "/bin/pkill",
        "/bin/setfacl",
        "/bin/test",
        "/sbin/ipfw",
        "/sbin/mdconfig",
        "/sbin/mount",
        "/sbin/pfctl",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/sbin/shutdown",
        "/sbin/swapoff",
        "/sbin/swapon",
        "/sbin/umount",
        "/sbin/zfs",
        "/usr/bin/tee",
        "/usr/local/bin/chkrootkit",
        "/usr/local/bin/createrepo_c",
        "/usr/local/bin/eject",
        "/usr/local/bin/freshclam",
        "/usr/local/bin/growisofs",
        "/usr/local/bin/rkhunter",
        "/usr/local/bin/sha256sum",
        "/usr/local/bin/xorriso",
        "/usr/local/sbin/chkrootkit",
        "/usr/local/sbin/nginx",
        "/usr/local/sbin/pkg",
        "/usr/local/sbin/restate",
        "/usr/local/sbin/rkhunter",
        "/usr/local/sbin/sysmanage-agent-helper",
        "/usr/local/sbin/sysmanage-drill-firewall",
        "/usr/local/sbin/sysmanage-malware-scan",
        "/usr/sbin/certctl",
        "/usr/sbin/freebsd-update",
        "/usr/sbin/nginx",
        "/usr/sbin/pkg",
        "/usr/sbin/service",
        "/usr/sbin/sshd",
        "/usr/sbin/sysrc",
    }
)
_NETBSD = frozenset(
    {
        "/bin/dd",
        "/bin/ln",
        "/bin/mkdir",
        "/bin/test",
        "/etc/rc.d/*",
        "/sbin/mount",
        "/sbin/mount_tmpfs",
        "/sbin/pfctl",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/sbin/shutdown",
        "/sbin/swapctl",
        "/sbin/umount",
        "/usr/local/sbin/nginx",
        "/usr/local/sbin/restate",
        "/usr/pkg/bin/chkrootkit",
        "/usr/pkg/bin/createrepo_c",
        "/usr/pkg/bin/eject",
        "/usr/pkg/bin/freshclam",
        "/usr/pkg/bin/growisofs",
        "/usr/pkg/bin/pkgin",
        "/usr/pkg/bin/rkhunter",
        "/usr/pkg/bin/sha256sum",
        "/usr/pkg/bin/sysupgrade",
        "/usr/pkg/bin/xorriso",
        "/usr/pkg/sbin/chkrootkit",
        "/usr/pkg/sbin/restate",
        "/usr/pkg/sbin/rkhunter",
        "/usr/pkg/sbin/sysmanage-agent-helper",
        "/usr/pkg/sbin/sysmanage-malware-scan",
        "/usr/sbin/nginx",
        "/usr/sbin/npfctl",
        # Package manager health (C20): ``pkg_admin check`` (base or pkgsrc).
        "/usr/pkg/sbin/pkg_admin",
        "/usr/sbin/pkg_admin",
        "/usr/sbin/pkg_add",
        "/usr/sbin/pkg_delete",
        "/usr/sbin/sshd",
    }
)

# FreeBSD and NetBSD: the same 28.16 handlers, at their BSD paths.
_FREEBSD_PRIVILEGED_OPS = frozenset(
    {
        "/bin/hostname",
        "/usr/sbin/pw",
        "/bin/kill",
        "/usr/sbin/ntpdate",
        "/usr/bin/sntp",
        "/usr/local/sbin/vm",
        # Hardware health (C15): NVMe health log pages and SMART reads.
        "/sbin/nvmecontrol",
        "/usr/local/sbin/smartctl",
        # listening_ports facts (C21): every listener, with its process.
        "/usr/bin/sockstat",
    }
)
_NETBSD_PRIVILEGED_OPS = frozenset(
    {
        # Hardware health (C16): RAID volumes and RAIDframe sets.
        "/sbin/bioctl",
        "/sbin/raidctl",
        # Machine identity (C4): the three root-only DMI keys.
        "/sbin/sysctl",
        # listening_ports facts (C21).
        "/usr/bin/sockstat",
        "/bin/hostname",
        "/usr/bin/tee",
        "/usr/sbin/userdel",
        "/usr/sbin/groupadd",
        "/usr/sbin/groupdel",
        "/bin/kill",
        "/usr/sbin/ntpdate",
        "/usr/sbin/sntp",
        # Storage inventory: a disk's partitions (``disklabel <disk>``, a
        # read; collection/bsd_disks.py).
        "/sbin/disklabel",
        # Child hosts (G-26): ``xl list`` on a Xen dom0.
        "/usr/pkg/sbin/xl",
    }
)

# OpenBSD has no sudo: an agent run as ``_sysmanage`` (the ports copy) elevates
# with ``doas -n`` through installer/openbsd/files/sysmanage_agent.doas.  The
# release package runs the agent as root, so nothing consults this there.
_OPENBSD_DOAS = frozenset(
    {
        "/usr/sbin/pkg_add",
        "/usr/sbin/pkg_delete",
        "/usr/sbin/pkg_info",
        # Package manager health (C20): ``pkg_check -I -n -x``.
        "/usr/sbin/pkg_check",
        "/usr/sbin/syspatch",
        "/usr/sbin/sysupgrade",
        "/bin/mkdir",
        "/usr/sbin/rcctl",
        "/sbin/pfctl",
        "/sbin/shutdown",
        "/sbin/reboot",
        "/usr/local/sbin/sysmanage-drill-firewall",
        # The narrow root helper: configuration profiles, a named user's
        # OpenPGP keyring, quarantine (installer/common/agent-helper).
        "/usr/local/sbin/sysmanage-agent-helper",
        "/sbin/halt",
        "/usr/sbin/sshd",
        "/bin/hostname",
        "/usr/bin/tee",
        "/usr/sbin/userdel",
        "/usr/sbin/groupadd",
        "/usr/sbin/groupdel",
        "/bin/kill",
        "/usr/sbin/rdate",
        "/usr/sbin/vmctl",
    }
)

# RHEL family: ``fips-mode-setup --enable|--disable`` (EL9, AL2023), and
# Fedora 42+'s replacement for it (G-19): ``update-crypto-policies --set
# FIPS|DEFAULT`` and ``grubby --update-kernel=ALL --args=fips=1 ...``.
_RHEL_FIPS = frozenset(
    {
        "/usr/bin/fips-mode-setup",
        "/usr/bin/update-crypto-policies",
        "/usr/sbin/grubby",
        "/usr/bin/grubby",
    }
)
# SUSE Linux Enterprise FIPS (G-20): fips-mode-setup on SLES 16, and on 15
# the documented ``fips=1`` in /etc/default/grub (``install``, granted
# above) followed by ``grub2-mkconfig -o /boot/grub2/grub.cfg``.
_SUSE_FIPS = frozenset({"/usr/bin/fips-mode-setup", "/usr/sbin/grub2-mkconfig"})
# RHEL / Rocky / Alma / Oracle release upgrade (operations/release_upgrade).
_RHEL_LEAPP = frozenset({"/usr/bin/leapp"})

_LINUX = _LINUX_COMMON | _LINUX_PRIVILEGED_OPS

# package family -> every absolute path its sudoers file grants.
SUDOERS_GRANTS: Dict[str, FrozenSet[str]] = {
    "debian": _LINUX | _DEBIAN_ONLY,
    "rhel": _LINUX | _RHEL_ONLY | _RHEL_FIPS | _RHEL_LEAPP,
    "suse": _LINUX | _SUSE_ONLY | _SUSE_FIPS,
    "arch": _LINUX | _ARCH_ONLY,
    "freebsd": _FREEBSD | _FREEBSD_PRIVILEGED_OPS,
    "netbsd": _NETBSD | _NETBSD_PRIVILEGED_OPS,
}

# OpenBSD's doas grants (a doas.conf fragment, not a sudoers file).
DOAS_GRANTS: FrozenSet[str] = _OPENBSD_DOAS
DOAS_FILE = "installer/openbsd/files/sysmanage_agent.doas"

# package family -> its sudoers file, relative to the repository root.
SUDOERS_FILES: Dict[str, str] = {
    "debian": "installer/ubuntu/sysmanage-agent.sudoers",
    "rhel": "installer/centos/sysmanage-agent.sudoers",
    "suse": "installer/opensuse/sysmanage-agent.sudoers",
    "arch": "installer/arch/sysmanage-agent.sudoers",
    "freebsd": "installer/freebsd/sysmanage-agent.sudoers",
    "netbsd": "installer/netbsd/sysmanage_agent.sudoers",
}

# The name NetBSD's rc.d grants go by: ``/etc/rc.d/*`` is a directory of
# scripts, so a call such as ``/etc/rc.d/sshd restart`` is matched on it.
RC_D = "rc.d"


def tool_name(path: str) -> str:
    """The name a granted path (or an argv[0]) is matched on."""
    if path.startswith("/etc/rc.d/"):
        return RC_D
    return path.replace("\\", "/").rsplit("/", 1)[-1]


# Every program name some package lets the agent run through sudo.  The
# runner asks only "is this name here?" -- which package granted it is the
# sudoers file's business, and a host whose file lacks the rule refuses the
# call exactly as it would have without the prefix.
SUDO_TOOLS: FrozenSet[str] = frozenset(
    tool_name(path)
    for paths in (*SUDOERS_GRANTS.values(), DOAS_GRANTS)
    for path in paths
)

# platform.system() -> the package families whose files a host of that OS
# installs.  OpenBSD has its doas list; any other OS (macOS, Windows) runs
# the agent as root, so the runner never consults this there and the union
# is the safe answer.
_FAMILIES_BY_SYSTEM = {
    "Linux": ("debian", "rhel", "suse", "arch"),
    "FreeBSD": ("freebsd",),
    "NetBSD": ("netbsd",),
}


@lru_cache(maxsize=None)
def tools_for(system: str) -> FrozenSet[str]:
    """The program names a host of this OS may run through sudo.

    Per OS, not the union: ``sysctl -w`` is granted on Linux, and a FreeBSD
    ``sysctl -n`` read must not be sent to a sudo that would refuse it."""
    if system == "OpenBSD":
        return frozenset(tool_name(path) for path in DOAS_GRANTS)
    families = _FAMILIES_BY_SYSTEM.get(system)
    if families is None:
        return SUDO_TOOLS
    return frozenset(
        tool_name(path) for family in families for path in SUDOERS_GRANTS[family]
    )


# Granted for work the SERVER sends rather than code in this repository: the
# Pro+ engines' plans (apply_deployment_plan steps with ``sudo: true``, KVM
# and mirror plans, antivirus and SELinux plans, a restore drill's firewall
# helper) name these programs, so no call site here does.  The sudoers test
# accepts a grant when a call site in src/ names its program or it is listed
# here -- anything else is a rule nothing uses.
ENGINE_TOOLS: FrozenSet[str] = frozenset(
    {
        "apt-mirror",
        "bunzip2",
        "certctl",
        "createrepo",
        "createrepo_c",
        "eject",
        "freshclam",
        "halt",
        "genisoimage",
        "getenforce",
        "getsebool",
        "growisofs",
        "gunzip",
        "ln",
        "lxc",
        "lxd",
        "mkisofs",
        "pkill",
        "poweroff",
        "qemu-img",
        "reposync",
        "semanage",
        "setenforce",
        "setsebool",
        "sysmanage-drill-firewall",
        "umount",
        "update-ca-certificates",
        "update-ca-trust",
        "usermod",
        "virt-install",
        "xorriso",
        "xorrisofs",
        "xz",
        "yum-config-manager",
    }
)
