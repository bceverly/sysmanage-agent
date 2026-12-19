# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Package cleanup beyond apt (ROADMAP 27.8, 2026-12-01).

The cleanup was Debian and Ubuntu only; every other host said "unsupported".
Each backend here answers four questions in its package manager's own words:
which packages are unneeded (its dry run), which installed packages belong to
a kernel (only where several kernels sit side by side: dnf and zypper), what
removing an exact list would take with it (a simulation, so the plan can be
refused when anything else would go), and the command that removes that list.
``package_cleanup.PackageCleanup`` keeps the rules -- protected kernels never
removed, the plan re-simulated before it is applied, the boot files of every
kept kernel checked afterwards.

Outputs are as measured (S0 spike): dnf5 5.4 (Fedora 44), zypper 1.14
(Tumbleweed), pacman (Arch), pkg (FreeBSD 14), pkgin (NetBSD 10), pkg_delete
(OpenBSD 8.0), Homebrew (macOS 15), DISM (Windows 11 ARM64).

A package the agent itself relies on (sudo, doas, Python, OpenSSL, the CA
roots, restate, ClamAV, the agent) is never offered for removal on these
platforms: FreeBSD's dry run on the lab box offered 52 "automatic" packages,
and a sudo installed as a dependency would have gone with them.
"""

import os
import re
import shutil
from typing import Awaitable, Callable, List, Optional, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate

Runner = Callable[[List[str]], Awaitable[Tuple[int, str]]]

# Never offered for removal (base names, before any version).
_AGENT_NEEDS = ("sudo", "doas", "python", "py3", "py311", "py312", "py313", "py314",
                "openssl", "ca_root_nss", "ca-certificates", "ca-certs", "restate",
                "clamav", "sysmanage", "osquery", "curl", "rsync")  # fmt: skip
# Per-kernel rpm packages (one set per installed kernel); kernel-headers,
# kernel-firmware and kernel-tools are not per kernel and are never touched.
_RPM_KERNEL = ("kernel", "kernel-core", "kernel-modules", "kernel-modules-core",
               "kernel-modules-extra", "kernel-modules-internal", "kernel-devel",
               "kernel-devel-matched", "kernel-default", "kernel-default-devel",
               "kernel-default-extra", "kernel-default-optional", "kernel-longterm",
               "kernel-longterm-devel")  # fmt: skip
PKG_DELETE = "/usr/sbin/pkg_delete"
_BSD_VERSION = re.compile(r"-\d[^-]*$", re.ASCII)


def base_name(name: str) -> str:
    """``py311-yaml`` from ``py311-yaml-6.0.2`` (a BSD package's full name)."""
    return _BSD_VERSION.sub("", name or "")


def agent_needs(name: str) -> bool:
    """Is this a package the agent relies on?  ``python312``, ``py311-yaml``
    and ``py3-cryptography`` all count: Python and its modules are families."""
    base = base_name(name).lower()
    for prefix in _AGENT_NEEDS:
        if base == prefix or base.startswith(prefix + "-"):
            return True
        if prefix in ("python", "py3") and base.startswith(prefix):
            return True
    return False


def elevated(argv: List[str], system: str) -> List[str]:
    """sudo -n, doas -n on OpenBSD, nothing as root: the privileged runner."""
    return elevate(argv, system)


class Backend:
    """What one package manager says; the defaults suit one without kernels."""

    name = "?"
    kernels_side_by_side = False
    boot_files: Tuple[str, ...] = ()

    def __init__(self, run: Runner, system: str):
        self.run = run
        self.system = system

    async def unneeded(  # NOSONAR - async required by caller interface
        self,
    ) -> List[str]:
        raise NotImplementedError

    async def kernel_packages(  # NOSONAR - async required by caller interface
        self,
    ) -> List[str]:
        return []

    async def simulate(  # NOSONAR - async required by caller interface
        self, names: List[str]
    ) -> Tuple[Optional[List[str]], str]:
        """``(what removing names would remove, "")``, or ``(None, error)``."""
        raise NotImplementedError

    def remove_argv(self, names: List[str]) -> List[str]:
        raise NotImplementedError


def _table_rows(output: str) -> List[str]:
    """Package names from dnf's "Removing..." tables (dnf4 and dnf5)."""
    names, inside = [], False
    for line in (output or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("Removing"):
            inside = True
        elif not line.startswith(" ") and stripped:
            inside = False  # "Transaction Summary:", "Package Arch ...", etc.
        elif inside and len(line.split()) >= 3 and line.split()[0] not in names:
            names.append(line.split()[0])
    return names


class Dnf(Backend):
    name = "dnf"
    kernels_side_by_side = True
    boot_files = ("vmlinuz-{release}", "initramfs-{release}.img")

    async def unneeded(self) -> List[str]:
        code, out = await self.run(elevated(["dnf", "autoremove", "--assumeno"],
                                            self.system))  # fmt: skip
        if code not in (0, 1):  # --assumeno ends "aborted by the user": 1
            raise RuntimeError(out.strip()[-500:])
        return _table_rows(out)

    async def kernel_packages(self) -> List[str]:
        code, out = await self.run(["rpm", "-qa", "--qf",
                                    "%{NAME}\t%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n"])  # fmt: skip
        if code != 0:
            raise RuntimeError(out.strip()[-500:])
        return [line.split("\t")[1] for line in out.splitlines()
                if "\t" in line and line.split("\t")[0] in _RPM_KERNEL]  # fmt: skip

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        code, out = await self.run(elevated(["dnf", "remove", "--assumeno"] + names,
                                            self.system))  # fmt: skip
        if code not in (0, 1):
            return None, out.strip()[-2000:]
        return _table_rows(out), ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated(["dnf", "remove", "-y"] + names, self.system)


class Zypper(Backend):
    name = "zypper"
    kernels_side_by_side = True
    boot_files = ("vmlinuz-{release}", "initrd-{release}")

    async def unneeded(self) -> List[str]:
        code, out = await self.run(elevated(["zypper", "-n", "packages", "--unneeded"],
                                            self.system))  # fmt: skip
        if code != 0:
            raise RuntimeError(out.strip()[-500:])
        names = []
        for line in out.splitlines():
            cells = [c.strip() for c in line.split("|")]
            if len(cells) >= 4 and cells[0].startswith("i") and cells[2] not in names:
                names.append(cells[2])
        return names

    kernel_packages = Dnf.kernel_packages

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        code, out = await self.run(elevated(
            ["zypper", "-n", "remove", "--dry-run"] + names, self.system))  # fmt: skip
        if code != 0:
            return None, out.strip()[-2000:]
        removed, take = [], False
        for line in out.splitlines():
            if "going to be REMOVED" in line:
                take = True
                continue
            if take and line.startswith(" "):
                removed += line.split()
            elif take and line.strip():
                take = False
        return removed, ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated(["zypper", "-n", "remove"] + names, self.system)


class Pacman(Backend):
    """One kernel per package on Arch: orphans only."""

    name = "pacman"

    async def unneeded(self) -> List[str]:
        code, out = await self.run(["pacman", "-Qdtq"])
        if code not in (0, 1):  # 1: no orphans
            raise RuntimeError(out.strip()[-500:])
        return [n for n in out.split() if n]

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        code, out = await self.run(["pacman", "-Rs", "--print", "--print-format",
                                    "%n"] + names)  # fmt: skip
        if code != 0:
            return None, out.strip()[-2000:]
        return [n for n in out.split() if n], ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated(["pacman", "-Rns", "--noconfirm"] + names, self.system)


def _pkg_list(output: str) -> List[str]:
    """``name`` from FreeBSD pkg's "\\tname: version" lines."""
    return [line.strip().split(":")[0] for line in (output or "").splitlines()
            if line.startswith("\t") and ":" in line]  # fmt: skip


class FreeBsdPkg(Backend):
    name = "pkg"

    async def unneeded(self) -> List[str]:
        code, out = await self.run(["pkg", "autoremove", "-n"])
        if code not in (0, 1):
            raise RuntimeError(out.strip()[-500:])
        return _pkg_list(out)

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        code, out = await self.run(["pkg", "delete", "-n"] + names)
        if code not in (0, 1):
            return None, out.strip()[-2000:]
        return _pkg_list(out), ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated(["pkg", "delete", "-y"] + names, self.system)


class NetBsd(Backend):
    name = "pkgin"

    async def unneeded(self) -> List[str]:
        code, out = await self.run(elevated(["/usr/pkg/bin/pkgin", "-n", "autoremove"],
                                            self.system))  # fmt: skip
        if code != 0:
            raise RuntimeError(out.strip()[-500:])
        lines = out.splitlines()
        start = next((i for i, l in enumerate(lines) if "to be autoremoved" in l), None)
        if start is None:
            return []
        names = []
        for line in lines[start + 1 :]:
            if not line.strip() or " " in line.strip():
                break
            names.append(line.strip())
        return names

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        # pkg_delete refuses a package something still needs: that refusal is
        # the check (it removes exactly what it is given, never more).
        code, out = await self.run(elevated([PKG_DELETE, "-n"] + names,
                                            self.system))  # fmt: skip
        if code != 0:
            return None, out.strip()[-2000:]
        return list(names), ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated([PKG_DELETE] + names, self.system)


class OpenBsd(Backend):
    """What ``pkg_delete -a`` would remove: packages nothing needs (leaves)
    that were not installed by hand."""

    name = "pkg_delete"

    async def unneeded(self) -> List[str]:
        code, leaves = await self.run(["/usr/sbin/pkg_info", "-q", "-t"])
        code2, manual = await self.run(["/usr/sbin/pkg_info", "-q", "-m"])
        if code != 0 or code2 != 0:
            raise RuntimeError((leaves + manual).strip()[-500:])
        kept = set(manual.split())
        return [n for n in leaves.split() if n not in kept]

    async def simulate(self, names: List[str]) -> Tuple[Optional[List[str]], str]:
        code, out = await self.run(elevated([PKG_DELETE, "-n"] + names,
                                            self.system))  # fmt: skip
        if code != 0:
            return None, out.strip()[-2000:]
        return list(names), ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return elevated([PKG_DELETE] + names, self.system)


def _brew_owner() -> Optional[str]:
    for prefix in ("/opt/homebrew", "/usr/local/Homebrew"):
        try:
            import pwd  # pylint: disable=import-outside-toplevel

            return pwd.getpwuid(os.stat(prefix).st_uid).pw_name
        except (OSError, KeyError, ImportError):
            continue
    return None


class Brew(Backend):
    """Homebrew will not run as root: run it as the user who owns it."""

    name = "brew"

    def _as_owner(self, argv: List[str]) -> List[str]:
        owner = _brew_owner()
        brew = shutil.which("brew") or "/opt/homebrew/bin/brew"
        command = [brew] + argv
        geteuid = getattr(os, "geteuid", None)
        if owner and geteuid is not None and geteuid() == 0 and owner != "root":
            return ["sudo", "-n", "-u", owner, "-H"] + command
        return command

    async def unneeded(self) -> List[str]:
        code, out = await self.run(self._as_owner(["autoremove", "--dry-run"]))
        if code != 0:
            raise RuntimeError(out.strip()[-500:])
        lines = out.splitlines()
        start = next((i for i, l in enumerate(lines) if "Would autoremove" in l), None)
        return (
            []
            if start is None
            else [l.strip() for l in lines[start + 1 :] if l.strip()]
        )

    async def simulate(  # NOSONAR - async required by caller interface
        self, names: List[str]
    ) -> Tuple[Optional[List[str]], str]:
        # brew uninstall refuses a formula another one needs, and removes only
        # what it is given.
        return list(names), ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return self._as_owner(["uninstall"] + names)


COMPONENT_STORE = "windows-component-store"


class WindowsComponentStore(Backend):
    """Windows keeps superseded components in its store; DISM reports whether
    a cleanup is worth it (x13s: 10 reclaimable packages, 2026-12-01) and
    ``/StartComponentCleanup`` does it -- never ``/ResetBase``, which makes
    installed updates impossible to uninstall."""

    name = "dism"

    async def unneeded(self) -> List[str]:
        code, out = await self.run(["dism", "/Online", "/Cleanup-Image",
                                    "/AnalyzeComponentStore"])  # fmt: skip
        if code != 0:
            raise RuntimeError(out.strip()[-500:])
        found = re.search(r"Component Store Cleanup Recommended\s*:\s*(\w+)", out)
        return [COMPONENT_STORE] if found and found.group(1).lower() == "yes" else []

    async def simulate(  # NOSONAR - async required by caller interface
        self, names: List[str]
    ) -> Tuple[Optional[List[str]], str]:
        return [n for n in names if n == COMPONENT_STORE], ""

    def remove_argv(self, names: List[str]) -> List[str]:
        return ["dism", "/Online", "/Cleanup-Image", "/StartComponentCleanup"]


def detect(
    run: Runner, system: str, which: Callable = shutil.which
) -> Optional[Backend]:
    """The backend for this host, or None (apt is package_cleanup's own)."""
    if system == "Linux":
        for tool, cls in (("dnf", Dnf), ("zypper", Zypper), ("pacman", Pacman)):
            if which(tool):
                return cls(run, system)
        return None
    if system == "FreeBSD" and which("pkg"):
        return FreeBsdPkg(run, system)
    if system == "NetBSD" and os.path.exists("/usr/pkg/bin/pkgin"):
        return NetBsd(run, system)
    if system == "OpenBSD":
        return OpenBsd(run, system)
    if system == "Darwin" and (which("brew") or _brew_owner()):
        return Brew(run, system)
    if system == "Windows":
        return WindowsComponentStore(run, system)
    return None
