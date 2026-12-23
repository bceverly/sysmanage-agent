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

# Paths more than one family grants, kept once each (and so in step).
_NTPDATE = "/usr/sbin/ntpdate"
_HOSTNAME = "/bin/hostname"
_TEE = "/usr/bin/tee"
_KILL = "/bin/kill"
# ROADMAP 28.16's account, hostname and kill handlers: every Linux family and
# NetBSD grant these same paths (OpenBSD: tee only; the rest go through the
# root helper's ``run``, HELPER_RUN_GRANTS).  userdel and groupdel went to the
# helper too (28.3, 2026-12-20: ``userdel *`` deleted root), and on Linux kill.
_ACCOUNT_OPS = frozenset(
    {
        _HOSTNAME,
        _KILL,
        _TEE,
        "/usr/sbin/groupadd",
    }
)
# The EDR vendors' control CLIs (Debian, RHEL and SUSE families).
_EDR_CLIS = frozenset(
    {
        "/opt/CrowdStrike/falconctl",
        "/opt/McAfee/ens/tp/bin/mfetpcli",
        "/opt/Symantec/symantec_antivirus/sav",
        "/opt/sentinelone/bin/sentinelctl",
        "/opt/sophos-spl/bin/sophosctl",
    }
)
# firewalld, ClamAV, SELinux reads and power control on RHEL, SUSE and Arch.
# No semanage / setenforce / setsebool (28.3, 2026-12-20): nothing runs them,
# and ``setenforce 0`` turned SELinux off for the agent's account.
_NON_DEBIAN_LINUX = frozenset(
    {
        "/bin/firewall-cmd",
        "/sbin/poweroff",
        "/sbin/reboot",
        "/usr/bin/freshclam",
        "/usr/sbin/getenforce",
        "/usr/sbin/getsebool",
        "/usr/sbin/poweroff",
        "/usr/sbin/reboot",
    }
)
# Base-system paths FreeBSD, NetBSD and OpenBSD (doas) all grant.
_BSD_BASE = frozenset(
    {
        "/sbin/pfctl",
        "/sbin/reboot",
        "/sbin/shutdown",
        "/usr/sbin/sshd",
    }
)
# What FreeBSD and NetBSD grant beyond that, at the same paths.
_FREEBSD_NETBSD = frozenset(
    {
        "/bin/dd",
        # Only ``mkdir -p -m 0755 /var/run/sysmanage-agent/backup-keys``.
        "/bin/mkdir",
        "/bin/test",
        "/sbin/poweroff",
        "/usr/local/sbin/restate",
    }
)

# Shared by every packaged Linux build (deb, rpm, SUSE, Arch).  No ``rm`` on
# any family, nor ``zfs destroy`` / ``btrfs subvolume delete`` rules (server
# ROADMAP 28.24): removals go through the root helper (core.root_files).  No
# zfs, restate or nsenter at all since 28.3 (2026-12-20): their subcommands
# go through the helper's ``run`` (HELPER_RUN_SUBCOMMANDS); nor the
# virtualization tools, which only a virtualization host has (GRANT_TOOLS).
_LINUX_COMMON = frozenset(
    {
        "/bin/cat",
        "/bin/dd",
        "/bin/ln",
        "/bin/systemctl",
        "/bin/test",
        "/sbin/auditctl",
        "/sbin/btrfs",
        "/sbin/mkswap",
        "/sbin/modprobe",
        "/sbin/shutdown",
        "/sbin/sshd",
        "/sbin/swapoff",
        "/sbin/swapon",
        "/usr/bin/btrfs",
        "/usr/bin/cat",
        "/usr/bin/chkrootkit",
        "/usr/bin/dd",
        "/usr/bin/firewall-cmd",
        "/usr/bin/flatpak",
        "/usr/bin/ipmitool",
        "/usr/bin/ln",
        "/usr/bin/lvs",
        "/usr/bin/rkhunter",
        "/usr/bin/sha256sum",
        "/usr/bin/smartctl",
        "/usr/bin/snap",
        "/usr/bin/systemctl",
        "/usr/bin/test",
        "/usr/bin/update-ca-trust",
        "/usr/sbin/auditctl",
        "/usr/sbin/btrfs",
        "/usr/sbin/chkrootkit",
        "/usr/sbin/lvs",
        "/usr/sbin/mkswap",
        "/usr/sbin/modprobe",
        "/usr/sbin/rkhunter",
        "/usr/sbin/shutdown",
        "/usr/sbin/smartctl",
        "/usr/sbin/sshd",
        "/usr/sbin/swapoff",
        "/usr/sbin/swapon",
        "/usr/sbin/sysmanage-agent-helper",
        "/usr/sbin/sysmanage-drill-firewall",
        "/usr/sbin/sysmanage-malware-scan",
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
        "/usr/bin/chronyc",
        # sntp and ntpdate: through the helper's ``run`` (HELPER_RUN_GRANTS).
        "/usr/sbin/iptables",
        "/usr/sbin/ip6tables",
        "/usr/sbin/nft",
        "/usr/sbin/sysctl",
        "/usr/sbin/ufw",
    }
)
_DEBIAN_ONLY = frozenset(
    {
        # The signature refresh before each scan (2026-12-19); RHEL, SUSE
        # and Arch have it in _NON_DEBIAN_LINUX for the antivirus deploy.
        "/usr/bin/freshclam",
        "/snap/bin/canonical-livepatch",
        "/snap/bin/lxc",
        "/snap/bin/lxd",
        "/snap/bin/snap",
        "/usr/bin/apt-get",
        "/usr/bin/do-release-upgrade",
        "/usr/bin/dpkg",
        "/usr/bin/pro",
        "/usr/sbin/update-ca-certificates",
    }
)
_RHEL_ONLY = frozenset(
    {
        "/snap/bin/lxc",
        "/snap/bin/lxd",
        "/usr/bin/dnf",
    }
)
_SUSE_ONLY = frozenset(
    {
        # Exactly ``rpm --import`` of the sysmanage-tools signing key.
        "/usr/bin/rpm",
        "/usr/bin/zypper",
        "/usr/sbin/update-ca-certificates",
    }
)
# Arch: pacman runs through the root helper's ``run`` only (HELPER_RUN_GRANTS).
_ARCH_ONLY: FrozenSet[str] = frozenset()
_FREEBSD = frozenset(
    {
        # Exactly the backup-key tmpfs (key_files.ramfs_mount_argvs).
        "/sbin/mount",
        "/bin/pkill",
        "/bin/setfacl",
        "/sbin/ipfw",
        "/sbin/mdconfig",
        "/sbin/swapoff",
        "/sbin/sha256sum",  # base since FreeBSD 14 (coreutils: gsha256sum)
        "/sbin/swapon",
        "/sbin/zfs",
        _TEE,
        "/usr/local/bin/chkrootkit",
        "/usr/local/bin/freshclam",
        "/usr/local/bin/rkhunter",
        "/usr/local/bin/sha256sum",
        "/usr/local/sbin/chkrootkit",
        "/usr/local/sbin/rkhunter",
        "/usr/local/sbin/sysmanage-agent-helper",
        "/usr/local/sbin/sysmanage-drill-firewall",
        "/usr/local/sbin/sysmanage-malware-scan",
        "/usr/sbin/certctl",
        "/usr/sbin/service",
        "/usr/sbin/sysrc",
    }
)
_NETBSD = frozenset(
    {
        "/etc/rc.d/*",
        "/sbin/mount_tmpfs",
        "/sbin/swapctl",
        "/usr/pkg/bin/chkrootkit",
        "/usr/pkg/bin/freshclam",
        "/usr/pkg/bin/pkgin",
        "/usr/pkg/bin/rkhunter",
        # The restore drill's digest: base sha256 (no sha256sum on NetBSD).
        "/usr/bin/sha256",
        "/usr/pkg/bin/sysupgrade",
        "/usr/pkg/sbin/chkrootkit",
        "/usr/pkg/sbin/restate",
        "/usr/pkg/sbin/rkhunter",
        "/usr/pkg/sbin/sysmanage-agent-helper",
        "/usr/pkg/sbin/sysmanage-malware-scan",
        "/usr/sbin/npfctl",
        # Package manager health (C20): ``pkg_admin check`` (base or pkgsrc).
        "/usr/pkg/sbin/pkg_admin",
        "/usr/sbin/pkg_admin",
    }
)

# FreeBSD and NetBSD: the same 28.16 handlers, at their BSD paths.
_FREEBSD_PRIVILEGED_OPS = frozenset(
    {
        _HOSTNAME,
        _KILL,
        _NTPDATE,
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
        _NTPDATE,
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
# doas holds a command to exact words or to none: the programs the agent runs
# with words of its own (packages, services, accounts) go through the root
# helper's ``run`` on standard input (HELPER_RUN_GRANTS, ROADMAP 28.3).
_OPENBSD_DOAS = frozenset(
    {
        # Package manager health (C20): ``pkg_check -I -n -x``.
        "/usr/sbin/pkg_check",
        "/usr/local/sbin/sysmanage-drill-firewall",
        # Only ``mkdir -p -m 0755 /var/run/sysmanage-agent/backup-keys``.
        "/bin/mkdir",
        # The narrow root helper: configuration profiles, a named user's
        # OpenPGP keyring, quarantine, ``run`` (installer/common/agent-helper).
        "/usr/local/sbin/sysmanage-agent-helper",
        "/usr/sbin/vmctl",
    }
)

# RHEL family: ``fips-mode-setup --enable|--disable`` (EL9, AL2023), and
# Fedora 42+'s replacement for it (G-19): ``update-crypto-policies --set
# FIPS|DEFAULT``; its ``grubby`` runs through the helper (HELPER_RUN_GRANTS).
_RHEL_FIPS = frozenset(
    {
        "/usr/bin/fips-mode-setup",
        "/usr/bin/update-crypto-policies",
    }
)
# SUSE Linux Enterprise FIPS (G-20): fips-mode-setup on SLES 16, and on 15
# the documented ``fips=1`` in /etc/default/grub (``install``, granted
# above) followed by ``grub2-mkconfig -o /boot/grub2/grub.cfg``.
_SUSE_FIPS = frozenset({"/usr/bin/fips-mode-setup", "/usr/sbin/grub2-mkconfig"})
# RHEL / Rocky / Alma / Oracle release upgrade (operations/release_upgrade).
# leapp itself runs through the root helper's ``run`` (HELPER_RUN_GRANTS).

# On Linux, hostname, groupadd and kill run through the root helper's ``run`` too.
_LINUX = (
    _LINUX_COMMON
    | _LINUX_PRIVILEGED_OPS
    | (_ACCOUNT_OPS - {_HOSTNAME, "/usr/sbin/groupadd", _KILL})
)

# The package families, as the keys below.
_FAMILY_DEBIAN = "debian"
_FAMILY_RHEL = "rhel"
_FAMILY_SUSE = "suse"
_FAMILY_ARCH = "arch"
_FAMILY_FREEBSD = "freebsd"
_FAMILY_NETBSD = "netbsd"

# package family -> every absolute path its sudoers file grants.
SUDOERS_GRANTS: Dict[str, FrozenSet[str]] = {
    _FAMILY_DEBIAN: _LINUX | _EDR_CLIS | _DEBIAN_ONLY,
    _FAMILY_RHEL: _LINUX | _NON_DEBIAN_LINUX | _EDR_CLIS | _RHEL_ONLY | _RHEL_FIPS,
    _FAMILY_SUSE: _LINUX | _NON_DEBIAN_LINUX | _EDR_CLIS | _SUSE_ONLY | _SUSE_FIPS,
    _FAMILY_ARCH: _LINUX | _NON_DEBIAN_LINUX | _ARCH_ONLY,
    _FAMILY_FREEBSD: _FREEBSD | _BSD_BASE | _FREEBSD_NETBSD | _FREEBSD_PRIVILEGED_OPS,
    _FAMILY_NETBSD: _NETBSD
    | _BSD_BASE
    | _FREEBSD_NETBSD
    | _NETBSD_PRIVILEGED_OPS
    | _ACCOUNT_OPS,
}

# OpenBSD's doas grants (a doas.conf fragment, not a sudoers file); its
# accounts, hostname and kill go through the helper (HELPER_RUN_GRANTS).
DOAS_GRANTS: FrozenSet[str] = _OPENBSD_DOAS | _BSD_BASE | {_TEE}
DOAS_FILE = "installer/openbsd/files/sysmanage_agent.doas"

# package family -> its sudoers file, relative to the repository root.
SUDOERS_FILES: Dict[str, str] = {
    _FAMILY_DEBIAN: "installer/ubuntu/sysmanage-agent.sudoers",
    _FAMILY_RHEL: "installer/centos/sysmanage-agent.sudoers",
    _FAMILY_SUSE: "installer/opensuse/sysmanage-agent.sudoers",
    _FAMILY_ARCH: "installer/arch/sysmanage-agent.sudoers",
    _FAMILY_FREEBSD: "installer/freebsd/sysmanage-agent.sudoers",
    _FAMILY_NETBSD: "installer/netbsd/sysmanage_agent.sudoers",
}

# Programs a packaged agent runs as root through the root helper's ``run``
# verb (``sudo -n sysmanage-agent-helper run -- <argv>``, ROADMAP 28.3) rather
# than a sudoers rule of their own: sudo cannot hold them to the agent's own
# forms (sudo-rs allows a wildcard only as a whole trailing word, and "any
# arguments" to each was a way to become root), the helper does
# (installer/common/agent-helper-run RUN_SHAPES).  platform.system() -> names.
HELPER_RUN_GRANTS: Dict[str, FrozenSet[str]] = {
    "Linux": frozenset(
        {
            "apt-get",
            "apt",
            "dnf",
            "yum",
            "zypper",
            "pacman",
            "apk",
            "systemctl",
            "groupadd",
            "hostname",
            "leapp",
            # FIPS on Fedora 42+: exact kernel options (sudoers took any).
            "grubby",
            # 28.3 (2026-12-20): sudoers took any arguments (mkdir -m 777
            # anywhere, userdel root, kill -s KILL -1, chronyd -q 'driftfile
            # /etc/...', mount --bind over /etc).
            "mkdir",
            "userdel",
            "groupdel",
            "kill",
            "chronyd",
            # 28.3 (2026-12-23): ``sntp -sS *`` took ``-l <file>`` (a root
            # log file holding the caller's host word); ``ntpdate -b -u *``.
            "sntp",
            "ntpdate",
            "mount",
            "umount",
            # 28.3 (2026-12-20): ``zfs snapshot *`` / ``zfs create *`` and
            # ``restate init *`` (HELPER_RUN_SUBCOMMANDS), in the host's
            # namespace through nsenter for Prepare's and iCloud's create.
            "zfs",
            "restate",
            "nsenter",
            # 28.3 (2026-12-22): ``btrfs subvolume snapshot -r *`` (a snapshot
            # of / keeps old setuid binaries) and ``subvolume create *``
            # (HELPER_RUN_SUBCOMMANDS); ``fwupdmgr update *`` (--allow-older).
            "btrfs",
            "fwupdmgr",
        }
    ),
    # freebsd-update reads the configuration ``-f`` names: the helper writes
    # its own merge-free copy and gives it PAGER=cat.  pkg: package names
    # only (``pkg install FILE`` installed a package of this account's own).
    # pw: never ``pw userdel root`` (28.3).
    # zfs snapshot / create, restate init (HELPER_RUN_SUBCOMMANDS; 28.3).
    "FreeBSD": frozenset({"freebsd-update", "pkg", "pw", "zfs", "restate"}),
    # pkg_add takes a file, and sudo kept the caller's directory: names only,
    # from / (the helper's NETBSD_RUN_SHAPES); userdel / groupdel never a
    # system account.
    # zfs snapshot / diff: the malware scan's change detection, its own
    # ``sysmanage-scan-<time>`` snapshots only (HELPER_RUN_SUBCOMMANDS).
    "NetBSD": frozenset({"pkg_add", "pkg_delete", "userdel", "groupdel", "zfs"}),
    # doas cannot hold these to the agent's forms: the helper's ``run`` on
    # standard input (core.helper_relay), its OPENBSD_RUN_SHAPES.
    "OpenBSD": frozenset(
        {
            "pkg_add",
            "pkg_delete",
            "rcctl",
            "syspatch",
            "sysupgrade",
            "hostname",
            "groupadd",
            "groupdel",
            "userdel",
            "kill",
            "rdate",
            # The restore drill's ``sha256 -q -- <path>`` (no sha256sum; doas
            # could grant /bin/sha256 only with any arguments, and ``-h
            # <file>`` writes a file as root).
            "sha256",
        }
    ),
}


# Programs whose OTHER subcommands stay sudoers rules: only these go to the
# helper's ``run``.  zfs send / receive (28.3, 2026-12-20): sudo-rs has no
# regular expressions, and ``zfs send *`` sent any dataset (``-R`` the root
# pool); the helper holds them to FreeBSD's sudoers forms.
# zfs snapshot / create and restate init too (28.3, 2026-12-20): ``snapshot
# *`` took the root pool (-r keeps every block deleted after it), ``create *``
# took ``-o mountpoint=/etc``, ``init *`` made a repository in a systemd
# drop-in directory.  FreeBSD keeps its zfs send / receive and restate run
# regular expressions.
HELPER_RUN_SUBCOMMANDS: Dict[str, Dict[str, FrozenSet[str]]] = {
    "Linux": {
        # diff: the malware scan's change detection, between its own
        # ``sysmanage-scan-<time>`` snapshots only (2026-12-22).
        "zfs": frozenset({"send", "receive", "snapshot", "create", "diff"}),
        "restate": frozenset({"init"}),
        # The seal's snapshots and Prepare's / swap's new subvolumes, and
        # ``device stats <mount>`` (sudoers' ``device stats *`` took ``-z``,
        # which zeroes the error counters); ``filesystem show`` stays a
        # sudoers rule.
        "btrfs": frozenset({"subvolume", "device"}),
    },
    "FreeBSD": {
        "zfs": frozenset({"snapshot", "create", "diff"}),
        "restate": frozenset({"init"}),
    },
    # ``list`` too: NetBSD's /dev/zfs is root's alone (lab, 2026-12-22).
    "NetBSD": {"zfs": frozenset({"list", "snapshot", "diff"})},
}

# Roles whose tools a host's sudo grants only while it has the role (28.3,
# Bryan's decision 2026-12-20).  virsh, virt-install, qemu-img, the ISO
# builders and ``usermod -aG libvirt|kvm|lxd`` take whatever arguments the
# KVM and LXD plans hand them, so the agent's account could become root
# through any of them: no base sudoers file grants them.  A signed plan with
# ``"grants": {"virtualization": true}`` has the root helper put its own copy
# of the rules (installer/common/agent-helper-plan, VIRTUALIZATION_SUDOERS)
# in the drop-in below; ``false`` takes it away (operations/host_grants.py).
# Linux only: no BSD file ever granted them.
GRANT_DROPINS: Dict[str, str] = {
    "virtualization": "/etc/sudoers.d/sysmanage-agent-virtualization",
}
# ... and where the agent sees it is in place: RHEL's and Arch's
# /etc/sudoers.d is root's alone (0750), so the helper keeps a public marker.
GRANT_MARKERS: Dict[str, str] = {
    "virtualization": "/var/lib/sysmanage-agent-grants/virtualization",
}
GRANT_PATHS: Dict[str, FrozenSet[str]] = {
    "virtualization": frozenset(
        {
            "/usr/bin/virt-install",
            "/usr/bin/virsh",
            "/usr/bin/qemu-img",
            "/usr/bin/xorriso",
            "/usr/bin/xorrisofs",
            "/usr/bin/genisoimage",
            "/usr/bin/mkisofs",
            "/usr/sbin/usermod",
        }
    ),
}


def doas_command(word: str) -> str:
    """argv[0] as a doas rule names it.  doas compares a rule's ``cmd`` with
    the command word exactly as written (no PATH lookup), so ``doas -n
    pkg_check`` never matched ``cmd /usr/sbin/pkg_check`` and every bare-name
    call an agent run as _sysmanage made was refused (28.3 lab, OpenBSD 8.0,
    2026-12-18).  A word that is already a path, or a name granted at no
    single path, is left as it is."""
    if "/" in word:
        return word
    paths = [path for path in DOAS_GRANTS if tool_name(path) == word]
    return paths[0] if len(paths) == 1 else word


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

# grant -> the program names its drop-in lets the agent run through sudo.
GRANT_TOOLS: Dict[str, FrozenSet[str]] = {
    grant: frozenset(tool_name(path) for path in paths)
    for grant, paths in GRANT_PATHS.items()
}

# platform.system() -> the package families whose files a host of that OS
# installs.  OpenBSD has its doas list; any other OS (macOS, Windows) runs
# the agent as root, so the runner never consults this there and the union
# is the safe answer.
_FAMILIES_BY_SYSTEM = {
    "Linux": (_FAMILY_DEBIAN, _FAMILY_RHEL, _FAMILY_SUSE, _FAMILY_ARCH),
    "FreeBSD": (_FAMILY_FREEBSD,),
    "NetBSD": (_FAMILY_NETBSD,),
}


@lru_cache(maxsize=None)
def tools_for(system: str) -> FrozenSet[str]:
    """The program names a host of this OS may run through sudo.

    Per OS, not the union: ``sysctl -w`` is granted on Linux, and a FreeBSD
    ``sysctl -n`` read must not be sent to a sudo that would refuse it."""
    if system == "OpenBSD":
        return HELPER_RUN_GRANTS["OpenBSD"] | frozenset(
            tool_name(path) for path in DOAS_GRANTS
        )
    families = _FAMILIES_BY_SYSTEM.get(system)
    if families is None:
        return SUDO_TOOLS | frozenset().union(*HELPER_RUN_GRANTS.values())
    return HELPER_RUN_GRANTS.get(system, frozenset()) | frozenset(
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
        "certctl",
        "freshclam",
        "getenforce",
        "getsebool",
        "ln",
        "lxc",
        "lxd",
        "pkill",
        "poweroff",
        "sysmanage-drill-firewall",
        "update-ca-certificates",
        "update-ca-trust",
    }
)
