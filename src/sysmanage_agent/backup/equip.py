# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip this host for backups: install restate (Phase 24).

Where restate is packaged, by how this agent installs it:

* **Ubuntu 22.04, 24.04 and 26.04** -- restate's PPA, then ``apt-get install``
  of restate.
* **Fedora** -- restate's COPR (``dnf copr enable bceverly/restate``, after
  the copr command itself), then ``dnf install`` of restate.
* **Amazon Linux 2023** -- restate's RHEL 9 package from its release, after
  ``dnf swap gnupg2-minimal gnupg2-full`` where the minimal GnuPG is installed
  (AL2023's default; restate's package needs the full one).
* **RHEL 9 and 10 and their rebuilds** (AlmaLinux, Rocky, CentOS Stream,
  Oracle Linux), **openSUSE Leap 16 / SLE 16 and Tumbleweed**, **Alpine 3.21
  to 3.24**, **Debian 12 and 13**, **FreeBSD, OpenBSD and NetBSD (amd64)** --
  the package attached to restate's newest GitHub release for this system,
  release and processor, checked against the release's ``SHA256SUMS`` before
  it is installed (``backup/equip_release.py``).
* **macOS** -- restate's Homebrew formula (``bceverly/tap/restate``), run as
  the user who owns Homebrew (it refuses root); where Homebrew is not
  installed, Equip is not offered.

* **Windows 10 and 11 (x64 and Arm64)** -- the MSI attached to restate's
  release for this processor, checked against ``SHA256SUMS`` and installed
  with ``msiexec`` (``backup/equip_release.py``).  Where Microsoft Defender runs,
  restate's process is excluded from its real-time scanning
  (``backup/av_exclusion.py``).

Not offered: every other Linux (restate is built from source there, by
hand) -- reason ``wrong_platform``.

No NFS client is installed anywhere: a host reaches its repository through
restate-proxy alone (28.10).

On Linux under systemd every install step runs in the host's mount
namespace (``host_mount.in_host_namespace``): the agent's unit gives it a
private one with ``/root`` read-only, and add-apt-repository failed there
writing ``/root/.launchpadlib`` (production, milsurpmonitor, 2026-10-30).

restate-proxy (25.5): on a storage host whose target is on the proxy the
server adds one flag, ``proxy``, and Equip installs restate-proxy beside
restate -- from the same PPA or COPR, or FreeBSD's or Debian's release
package from the same release.  The service itself (running as ``restate``, its certificate,
enabled and started) is the storage configure's (backup/proxy_service.py).

Everything that decides what runs is HERE: the server sends no URL, package
name or command, only "equip" (and whether this storage host serves a proxy).  Downloads come only from restate's own
release page, file names are built from this host's release, and nothing is
installed unless its checksum matches the release's list.

Failures come back as reason codes the server translates: ``unsupported``,
``no_release`` (no package for this OS release), ``download_failed``,
``checksum_mismatch``, ``install_failed``.
"""

import asyncio
import contextlib
import os
import platform
import shutil
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

# Unix-only: the agent also runs on Windows, where pwd does not exist.
try:
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = None  # type: ignore[assignment]

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.backup import av_exclusion
from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.backup import windows_backup
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.operations import apt_repository_root

# Kept here for callers and tests that name them on this module.
RELEASES_URL = release.RELEASES_URL
EQUIP_DIR = release.EQUIP_DIR
parse_sums = release.parse_sums
version_from_url = release.version_from_url
freebsd_release = release.release_of
_fetch = release.fetch

PPA = "ppa:bceverly/restate"
COPR = "bceverly/restate"
FORMULA = "bceverly/tap/restate"
UBUNTU_RELEASES = ("22.04", "24.04", "26.04")
EL_IDS = ("rhel", "almalinux", "rocky", "centos", "ol")
EL_RELEASES = ("9", "10")
SUSE_LEAP_IDS = ("opensuse-leap", "sles", "sled", "sle")
ALPINE_RELEASES = ("3.21", "3.22", "3.23", "3.24")
DEBIAN_RELEASES = ("12", "13")
LINUX_ARCHES = {"x86_64": "x86_64", "amd64": "x86_64",
                "aarch64": "aarch64", "arm64": "aarch64"}  # fmt: skip
BSD_MACHINES = ("amd64", "x86_64")
# platform.machine() on Windows: AMD64 or ARM64; restate names them so.
WINDOWS_ARCHES = {"AMD64": "x86_64", "x86_64": "x86_64",
                  "ARM64": "aarch64", "aarch64": "aarch64"}  # fmt: skip
HOMEBREW = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")
INSTALL_SECONDS = 600

UBUNTU, FEDORA, MACOS = "ubuntu", "fedora", "macos"
# Amazon Linux 2023 takes restate's RHEL 9 package (the release's el9 rpm,
# proven on AL2023), once its minimal GnuPG is swapped for the full one.
AMAZON = "amazon"
GNUPG_SWAP = ["dnf", "swap", "-y", "gnupg2-minimal", "gnupg2-full"]


class Target(NamedTuple):
    """How this host is equipped: the kind, its release, its processor."""

    kind: str
    release: str
    arch: str


def _os_release(path: str = "/etc/os-release") -> Dict[str, str]:
    found: Dict[str, str] = {}
    # An unreadable file means no settings: an empty answer.
    with contextlib.suppress(OSError), open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            key, _, value = line.partition("=")
            found[key.strip()] = value.strip().strip("\"'")
    return found


def _redhat_target(ident: str, version: str, major: str, arch: str) -> Optional[Target]:
    """Fedora, the Enterprise Linux rebuilds and Amazon Linux 2023."""
    if ident == "fedora":
        return Target(FEDORA, version, arch)
    if ident in EL_IDS and major in EL_RELEASES:
        return Target(release.EL, major, arch)
    if ident == "amzn" and version == "2023":
        return Target(AMAZON, "9", arch)
    return None


def _other_linux_target(
    ident: str, version: str, major: str, arch: str
) -> Optional[Target]:
    """openSUSE, Debian and Alpine."""
    if ident == "opensuse-tumbleweed":
        return Target(release.TUMBLEWEED, "", arch)
    if ident in SUSE_LEAP_IDS and major == "16":
        return Target(release.LEAP, "16.0", arch)
    if ident == "debian" and major in DEBIAN_RELEASES:
        return Target(release.DEBIAN, major, arch)
    if ident == "alpine" and release.release_of(version) in ALPINE_RELEASES:
        return Target(release.ALPINE, release.release_of(version) or "", arch)
    return None


def _linux_target(info: Dict[str, str], machine: str) -> Optional[Target]:
    ident, version = info.get("ID", ""), info.get("VERSION_ID", "")
    arch = LINUX_ARCHES.get(machine, "")
    major = version.split(".")[0]
    if ident == "ubuntu" and version in UBUNTU_RELEASES:
        return Target(UBUNTU, version, arch)
    if not arch:
        return None
    return _redhat_target(ident, version, major, arch) or _other_linux_target(
        ident, version, major, arch
    )


def target(
    system: str,
    os_release: Optional[Dict[str, str]] = None,
    machine: Optional[str] = None,
    release_text: Optional[str] = None,
    exists: Callable = os.path.exists,
) -> Optional[Target]:
    """How this host is equipped, or None where it cannot be."""
    machine = machine or platform.machine()
    if system == "Linux":
        info = os_release if os_release is not None else _os_release()
        return _linux_target(info, machine)
    if system in ("FreeBSD", "OpenBSD", "NetBSD") and machine in BSD_MACHINES:
        found = release.release_of(release_text or platform.release()) or ""
        return Target(system.lower(), found, "amd64")
    if system == "Darwin":
        return _macos_target(machine, exists)
    if system == "Windows" and machine in WINDOWS_ARCHES:
        return Target(release.WINDOWS, "", WINDOWS_ARCHES[machine])
    return None


def _macos_target(machine: str, exists: Callable) -> Target:
    """A Mac's target: restate's own release package, unless only Homebrew
    can upgrade it."""
    if exists(release.PKG_RECEIPT):
        # Installed from the release package: upgraded the same way, even
        # where Homebrew is present (it has no restate to upgrade).
        return Target(release.MACOS_PKG, "", machine)
    if any(exists(path) for path in HOMEBREW):
        return Target(MACOS, "", machine)
    # No Homebrew: restate's own release package (D10), which the root
    # LaunchDaemon agent installs with installer(8).
    return Target(release.MACOS_PKG, "", machine)


def unavailable_reason(
    _lookup: Optional[Callable] = None,
    system: Optional[str] = None,
    os_release: Optional[Dict[str, str]] = None,
    machine: Optional[str] = None,
    exists: Callable = os.path.exists,
) -> Optional[str]:
    """None where this agent can equip the host, else ``wrong_platform``
    (a capability reason: not applicable here, so not a "limited" agent)."""
    found = target(system or platform.system(), os_release, machine, exists=exists)
    return None if found else restate_probe.REASON_WRONG_PLATFORM


PROXY_PACKAGE = "restate-proxy"


def ubuntu_steps(proxy: bool = False) -> List[List[str]]:
    """The PPA (add-apt-repository refreshes the package lists), then restate
    -- and restate-proxy for a proxy target's storage."""
    extra = [PROXY_PACKAGE] if proxy else []
    return [
        ["add-apt-repository", "-y", PPA],
        ["apt-get", "install", "-y", "restate", *extra],
    ]


def fedora_steps(proxy: bool = False) -> List[List[str]]:
    """The copr command (dnf-plugins-core, or dnf5's plugins), restate's
    COPR, then restate (and restate-proxy)."""
    extra = [PROXY_PACKAGE] if proxy else []
    return [
        ["dnf", "install", "-y", "dnf-command(copr)"],
        ["dnf", "-y", "copr", "enable", COPR],
        ["dnf", "install", "-y", "restate", *extra],
    ]


# An air-gapped site (server ROADMAP 25.9): restate comes from the site's own
# repository, which the host already uses -- no PPA, COPR, GitHub release or
# Homebrew, none of which it can reach.  The package manager installs by name,
# through the rules each platform's sudoers already grants it.
def local_steps(
    kind: str, proxy: bool = False, upgrade: bool = False
) -> Optional[List[List[str]]]:
    """Install restate (and restate-proxy for a proxy target's storage host)
    from the host's configured repositories; None where there is no such
    repository (macOS: Homebrew's formula comes from the internet).
    ``upgrade`` ("Repair or
    upgrade restate"): where the package manager leaves an installed package
    alone, ask it to upgrade (apk ``-u``, OpenBSD ``pkg_add -u``); apt, dnf,
    zypper, pkg and pkgin install the newest by themselves."""
    extra = [PROXY_PACKAGE] if proxy else []
    apk_add = ["apk", "add", "-u"] if upgrade else ["apk", "add"]
    # doas matches the command as typed: the absolute path its rule names.
    pkg_add = ["/usr/sbin/pkg_add", "-u"] if upgrade else ["/usr/sbin/pkg_add"]
    steps = {
        # apt and apk install from their cached indexes only: refresh first,
        # or a package the site's repository gained since the host's last
        # refresh is "Unable to locate" (isolated-network lab, 2026-11-23).
        # dnf, zypper and pkg refresh stale metadata themselves.
        UBUNTU: [["apt-get", "update"], ["apt-get", "install", "-y", "restate", *extra]],
        release.DEBIAN: [
            ["apt-get", "update"],
            ["apt-get", "install", "-y", "restate", *extra],
        ],
        FEDORA: [["dnf", "install", "-y", "restate", *extra]],
        release.EL: [["dnf", "install", "-y", "restate", *extra]],
        release.LEAP: [["zypper", "--non-interactive", "install", "restate", *extra]],
        release.TUMBLEWEED: [
            ["zypper", "--non-interactive", "install", "restate", *extra]
        ],
        release.ALPINE: [["apk", "update"], [*apk_add, "restate", *extra]],
        release.FREEBSD: [["pkg", "install", "-y", "restate", *extra]],
        release.NETBSD: [["pkgin", "-y", "install", "restate"]],
        release.OPENBSD: [[*pkg_add, "restate"]],
    }  # fmt: skip
    return steps.get(kind)


def asset_name(version: str, release_name: str) -> str:
    """FreeBSD's package for this release (amd64)."""
    return f"restate-{version}-freebsd-{release_name}-amd64.pkg"


def _privileged(argv: List[str], system: Optional[str] = None) -> List[str]:
    # Windows: the agent is SYSTEM there, with no sudo.
    if (system or platform.system()) == "Windows":
        return list(argv)
    return elevate(argv, system)


def _linux_privileged(argv: List[str], systemd: Optional[bool] = None) -> List[str]:
    """A Linux install step: sudo, in the host's mount namespace under
    systemd (the agent's own has /root read-only)."""
    if systemd is None:
        systemd = host_mount.systemd_running()
    return _privileged(host_mount.in_host_namespace(argv, "Linux", systemd), "Linux")


def tool_text(out: bytes) -> str:
    """A tool's output as text.  Windows' own tools (msiexec, sc) write
    UTF-16: read as UTF-8, "Another program is being installed" came out
    with a NUL between every letter (x13s, 2026-12-13)."""
    if out.startswith((b"\xff\xfe", b"\xfe\xff")):
        return out.decode("utf-16", "replace")
    # No byte-order mark: mostly ASCII, so every other byte is a NUL.
    if len(out) >= 4 and out[1::2].count(0) * 2 > len(out) // 2:
        return out.decode("utf-16-le", "replace")
    return out.decode("utf-8", "replace")


async def _run(argv: List[str]) -> Tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, cwd="/"
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), INSTALL_SECONDS)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, f"{argv[0]} did not finish in {INSTALL_SECONDS} seconds"
    return proc.returncode or 0, tool_text(out)


_failed = release.failed


async def _steps(run: Callable, steps: List[List[str]], installed: str):
    """A Linux distribution's package-manager steps."""
    for argv in steps:
        code, out = await run(_linux_privileged(argv))
        if code:
            return _failed("install_failed", out)
    return {"success": True, "installed": installed}


async def _equip_ubuntu(run: Callable, proxy: bool):
    """restate's PPA, then the packages.  An agent that elevates through
    sudo adds the PPA through its root helper (op apt_repository, in the
    host's mount namespace): sudoers grants no add-apt-repository (28.2)."""
    steps = ubuntu_steps(proxy)
    if root_helper.available():
        added = await apt_repository_root.through_helper(PPA)
        if not added["success"]:
            return _failed("install_failed", added["result"]["stderr"])
        steps = steps[1:]
    return await _steps(run, steps, "ppa")


def homebrew_argv(
    exists: Callable = os.path.exists, stat: Callable = os.stat
) -> Optional[List[str]]:
    """``brew install`` of restate's formula as Homebrew's owner (brew
    refuses root), or None when that cannot be done."""
    brew = next((path for path in HOMEBREW if exists(path)), None)
    if brew is None:
        return None
    argv = [brew, "install", FORMULA]
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return argv  # the agent's own user, which must own Homebrew
    owner = pwd.getpwuid(stat(brew).st_uid).pw_name if pwd else ""
    if not owner or owner == "root":
        return None
    return ["sudo", "-u", owner, "-H"] + argv


async def _equip_macos(run: Callable, exists: Callable, stat: Callable):
    argv = homebrew_argv(exists, stat)
    if argv is None:
        return _failed("unsupported", "Homebrew is not installed, or is root's")
    code, out = await run(argv)
    if code:
        return _failed("install_failed", out)
    return {"success": True, "installed": "homebrew"}


async def _equip_local(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    run: Callable, kind: str, proxy: bool, system: str, upgrade: bool = False
):
    steps = local_steps(kind, proxy, upgrade)
    if steps is None:
        return _failed(
            "no_local_package", "restate has no package in a local repository here"
        )
    privileged = (
        _linux_privileged
        if system == "Linux"
        else lambda argv: _privileged(argv, system)
    )
    for argv in steps:
        code, out = await run(privileged(argv))
        if code:
            return _failed("install_failed", out)
    return {"success": True, "installed": "local"}


async def equip(  # pylint: disable=too-many-arguments
    state_dir: str,
    run: Callable = _run,
    fetch: Callable = release.fetch,
    system: Optional[str] = None,
    release_text: Optional[str] = None,
    exists: Callable = os.path.exists,
    stat: Callable = os.stat,
    proxy: bool = False,
    local: bool = False,
    exclude: Callable = av_exclusion.exclude_restate,
    detect: Optional[Callable] = None,
    upgrade: bool = False,
) -> Dict[str, object]:
    """``_install`` (below); then, on Linux and macOS, the console-managed
    antivirus products to exclude restate in (``detect``: the agent's
    commercial antivirus detection; None in a test that does not ask).
    ``upgrade``: "Repair or upgrade restate" on a host that has it already
    -- the newest published restate over the installed one."""
    system = system or platform.system()
    result = await _install(
        state_dir, run, fetch, system, release_text, exists, stat, proxy, local,
        exclude, upgrade=upgrade,
    )  # fmt: skip
    if system == "Windows" or detect is None:
        return result
    return await _console_exclusions(result, detect)


async def _install(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    state_dir: str,
    run: Callable,
    fetch: Callable,
    system: str,
    release_text: Optional[str],
    exists: Callable,
    stat: Callable,
    proxy: bool,
    local: bool,
    exclude: Callable,
    *,
    upgrade: bool = False,
) -> Dict[str, object]:
    """Install restate on this host; ``{"success": True,
    "installed"}`` or a failure with its reason code and the tool's last
    output.  ``proxy``: this storage host serves a restate-proxy target, so
    restate-proxy is installed too (Ubuntu, Fedora, Debian, FreeBSD -- where
    a storage host can be).  ``local``: an air-gapped site, so from the host's own
    repositories only (see local_steps).  On Windows a successful install
    also excludes restate's process from Microsoft Defender's real-time
    scanning (``exclude``, backup/av_exclusion.py): the result then carries
    ``defender_exclusion`` and ``antivirus_exclusions``."""
    found = target(system, release_text=release_text, exists=exists)
    if found is None:
        return _failed("unsupported")
    if found.kind == AMAZON:
        swapped = await full_gnupg(run)
        if swapped is not None:
            return swapped
        found = Target(release.EL, found.release, found.arch)
    if local:
        result = await _equip_local(run, found.kind, proxy, system, upgrade)
        return await _restart_proxy(result, proxy, system)
    if found.kind == UBUNTU:
        return await _equip_ubuntu(run, proxy)
    if found.kind == FEDORA:
        return await _steps(run, fedora_steps(proxy), "copr")
    if found.kind == MACOS:
        return await _equip_macos(run, exists, stat)
    result = await release.install(
        found.kind, found.release, found.arch, state_dir, run, fetch,
        _linux_privileged if system == "Linux" else lambda argv: _privileged(argv, system),
        proxy=proxy, upgrade=upgrade,
    )  # fmt: skip
    if found.kind == release.WINDOWS and result.get("success"):
        result.update(await exclude(windows_backup.locate_restate(shutil.which)))
    return await _restart_proxy(result, proxy, system)


async def full_gnupg(run: Callable) -> Optional[Dict[str, object]]:
    """Amazon Linux 2023: swap gnupg2-minimal for gnupg2-full when the
    minimal one is installed (restate's el9 package needs the full GnuPG);
    None when done or not needed, else the failure."""
    code, _out = await run(["rpm", "-q", "gnupg2-minimal"])
    if code:
        return None  # not installed: nothing to swap
    code, out = await run(_linux_privileged(GNUPG_SWAP))
    return _failed("install_failed", out) if code else None


async def _restart_proxy(result: Dict[str, object], proxy: bool, system: str):
    """FreeBSD's pkg never restarts a service: after a good install that
    included restate-proxy, a running proxy is restarted onto the new binary
    (from a release package or the site's own repository alike)."""
    if proxy and system == "FreeBSD" and result.get("success"):
        result["proxy_restart"] = await restart_running_proxy(system)
    return result


FREEBSD_PROXY_SERVICE = "restate_proxy"


async def _quiet(argv: List[str]) -> int:
    """Run with its output going nowhere: a service restart leaves a daemon(8)
    holding the stdout it was started with, so a captured one never ends
    (see BackupOperations._run_daemon_start)."""
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        cwd="/",
    )
    return await proc.wait()


async def restart_running_proxy(system: str) -> Optional[str]:
    """After Equip upgraded restate-proxy on FreeBSD: restart the service if
    it is running, so the new binary serves.  pkg(8) replaces the file but
    leaves the running daemon on the old one (lab, 2026-12-03: Equip put
    4.1.0.2 on the FreeBSD storage host and the 4.0.0.8 proxy started on
    2026-12-01 kept serving), where a Debian package restarts an enabled
    unit itself.  Not running: nothing to do -- the storage configure
    starts it.  ``restarted``, ``restart_failed`` or None."""
    status = await _quiet(
        _privileged(["service", FREEBSD_PROXY_SERVICE, "status"], system)
    )
    if status != 0:
        return None
    code = await _quiet(
        _privileged(["service", FREEBSD_PROXY_SERVICE, "restart"], system)
    )
    return "restarted" if code == 0 else "restart_failed"


async def _console_exclusions(result: Dict[str, object], detect: Callable):
    """Linux and macOS: after a good Equip, the console-managed products
    (CrowdStrike, SentinelOne, Sophos, Trellix, Symantec) the operator must
    exclude restate in -- never changed here.  Never fails Equip."""
    if not result.get("success"):
        return result
    try:
        detected = await asyncio.to_thread(detect)
    except Exception:  # pylint: disable=broad-exception-caught
        return result
    found = av_exclusion.console_products(detected or [], restate_probe.locate())
    if found:
        result["antivirus_exclusions"] = found
    return result


def detect_commercial() -> List[Dict[str, object]]:
    """The commercial products the agent detects on this host."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.collection import commercial_av_vendors

    return commercial_av_vendors.detect(platform.system())
