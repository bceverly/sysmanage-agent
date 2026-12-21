# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What release upgrade this host can run, for the capability report.

ROADMAP 28.16 (GAP-A8 / A9): the server guessed the method from the OS name
and offered release upgrades only where an update scan happened to report a
row, so Debian and the RHEL family never got one, and NetBSD was offered one
nothing could run.  The agent knows: :func:`report` names the method this
host would use (the ``release_upgrade.METHODS`` vocabulary the server
shares), whether it can run it here and, when not, a reason CODE the server
translates:

* ``rolling_release`` -- Arch: there is no release to upgrade to
* ``no_in_place_upgrade`` -- Amazon Linux 2 (to 2023 is a reinstall), an EL
  release leapp has no path from yet
* ``needs_volume_owner`` -- an Apple Silicon Mac (``startosinstall`` needs a
  volume owner's password)
* ``windows_server`` -- Windows Server has no feature updates
* ``missing_tool`` -- the tool is not installed (``tool`` names it): leapp
  without the ELevate repository on Alma / Rocky / Oracle, NetBSD without
  pkgsrc's sysupgrade, SLES without SUSEConnect
* ``unsupported_os`` -- a Linux distribution the agent does not know

plus the running version and the target versions it can tell from the host
alone (the next Debian release, leapp's next EL major, the next OpenBSD
release, the release Ubuntu's upgrader last announced) -- and, for Fedora,
Alpine, FreeBSD and NetBSD, the releases the last update scan read from the
vendor's index (``collection/release_targets``, a saved file).  Like every probe in
``capability_probes`` it reads files and PATH only: no subprocess, no
network.  ``last_result`` carries the outcome of a FreeBSD upgrade finished
after its reboot (``release_upgrade_resume``).
"""

import os
import platform
import re
import shutil
from typing import Any, Callable, Dict, List, Optional

from src.sysmanage_agent.collection import (
    distro_family,
    release_targets,
    ubuntu_release_policy,
)
from src.sysmanage_agent.operations import release_upgrade as ru
from src.sysmanage_agent.operations import release_upgrade_platforms as platforms
from src.sysmanage_agent.operations import release_upgrade_resume as resume

REASON_ROLLING = "rolling_release"
REASON_NO_IN_PLACE = "no_in_place_upgrade"
REASON_VOLUME_OWNER = "needs_volume_owner"
REASON_WINDOWS_SERVER = "windows_server"
REASON_MISSING_TOOL = "missing_tool"
REASON_UNSUPPORTED_OS = "unsupported_os"
# Not gaps in the agent: the OS has no unattended release upgrade.
INAPPLICABLE = frozenset(
    {REASON_ROLLING, REASON_NO_IN_PLACE, REASON_VOLUME_OWNER, REASON_WINDOWS_SERVER}
)

# Methods that need the target named; the rest find it themselves.
NEEDS_TARGET = frozenset(
    {ru.DEBIAN, ru.FEDORA, ru.LEAP, ru.ALPINE, ru.FREEBSD, ru.NETBSD}
)

UBUNTU_ANNOUNCEMENT = "/var/lib/ubuntu-release-upgrader/release-upgrade-available"
NETBSD_SYSUPGRADE = "/usr/pkg/bin/sysupgrade"
FREEBSD_UPDATE = "/usr/sbin/freebsd-update"
# openSUSE Leap's next release (zypper --releasever needs it named).
LEAP_NEXT = {"15.4": "15.5", "15.5": "15.6", "15.6": "16.0"}

Lookup = Callable[[str], Optional[str]]


def _block(method, reason=None, tool=None, current="", targets=None):
    return {
        "method": method,
        "supported": reason is None and method is not None,
        "reason": reason,
        "tool": tool,
        "current": str(current or ""),
        "targets": list(targets or []),
        "needs_target": method in NEEDS_TARGET,
    }


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _major(version: str) -> Optional[int]:
    match = re.match(r"^(\d+)", str(version or ""))
    return int(match.group(1)) if match else None


def _ubuntu_targets(
    read: Callable[[str], str], current: str = "", state_dir: Optional[str] = None
) -> List[str]:
    """The release Ubuntu announced, else the one its meta-release file names
    (saved by the update scan: the announcement file is often there but
    empty -- production 2026-12-20), when the host's own policy allows it
    (``Prompt=lts`` never offers an interim release) and it is newer."""
    match = re.search(r"'(\d+\.\d+)", read(UBUNTU_ANNOUNCEMENT))
    if match:
        found = [match.group(1)]
    else:
        found = release_targets.cached(ru.UBUNTU, current, state_dir)[:1]
    if not found:
        return []
    policy = ubuntu_release_policy.prompt(read)
    if current and not ubuntu_release_policy.allowed(current, found[0], policy):
        return []
    return found


def _ubuntu_unknown(
    read: Callable[[str], str], current: str, state_dir: Optional[str]
) -> bool:
    """Nobody has told this host what is newer yet: no announcement, and
    the meta-release file was never read for this release.  The server
    then lets do-release-upgrade find its own target instead of calling
    the host up to date."""
    if ubuntu_release_policy.prompt(read) == ubuntu_release_policy.NEVER:
        return False
    return not release_targets.known(ru.UBUNTU, current, state_dir)


def _debian_targets(version: str) -> List[str]:
    major = _major(version)
    if major is None or str(major + 1) not in ru.DEBIAN_CODENAMES:
        return []
    return [str(major + 1)]


def _rhel(
    method: str, ident: Dict[str, str], lookup: Lookup, state_dir: Optional[str]
) -> Dict[str, Any]:
    version = ident.get("version", "")
    if method == ru.AMAZON:
        if _major(version) == 2:
            return _block(method, REASON_NO_IN_PLACE, current=version)
        return _block(method, current=version, targets=["latest"])
    if method == ru.FEDORA:
        # The releases the last update scan found (collection/release_targets).
        targets = release_targets.cached(method, version, state_dir)
        return _block(method, current=version, targets=targets)
    target = platforms.leapp_target(ident)
    if target is None and _major(version) is not None:
        return _block(method, REASON_NO_IN_PLACE, current=version)
    targets = [target] if target else []
    if not platforms.leapp_available(ident, lookup):
        return _block(method, REASON_MISSING_TOOL, "leapp (ELevate)", version, targets)
    return _block(method, current=version, targets=targets)


def _linux(
    ident, lookup: Lookup, read: Callable[[str], str], state_dir: Optional[str]
) -> Dict[str, Any]:
    if ident.get("family") == distro_family.ARCH:
        return _block(None, REASON_ROLLING)
    method = ru.host_method(None, ident)
    version = ident.get("version", "")
    if method is None:
        return _block(None, REASON_UNSUPPORTED_OS, current=version)
    if method in (ru.AMAZON, ru.FEDORA, ru.LEAPP):
        return _rhel(method, ident, lookup, state_dir)
    if method == ru.UBUNTU:
        targets = _ubuntu_targets(read, version, state_dir)
        if not lookup("do-release-upgrade"):
            return _block(method, REASON_MISSING_TOOL,
                          "ubuntu-release-upgrader-core", version, targets)  # fmt: skip
        block = _block(method, current=version, targets=targets)
        block["targets_unknown"] = not targets and _ubuntu_unknown(
            read, version, state_dir
        )
        return block
    if method == ru.DEBIAN:
        return _block(method, current=version, targets=_debian_targets(version))
    if method == ru.SLES and not lookup("SUSEConnect"):
        return _block(method, REASON_MISSING_TOOL, "SUSEConnect", version)
    if method == ru.LEAP:
        nxt = LEAP_NEXT.get(version)
        return _block(method, current=version, targets=[nxt] if nxt else [])
    if method == ru.ALPINE:
        targets = release_targets.cached(method, version, state_dir)
        return _block(method, current=version, targets=targets)
    return _block(method, current=version)


def _bsd(
    system: str, release: str, lookup: Lookup, state_dir: Optional[str]
) -> Dict[str, Any]:
    current = release.split("-p")[0] if system == "FreeBSD" else release
    if system == "OpenBSD":
        # The release openbsd.org names, saved by the update scan -- never
        # guessed: 8.0 + 1 named an 8.1 that did not exist (t480, 2026-12-20).
        targets = release_targets.cached(ru.OPENBSD, current, state_dir)
        return _block(ru.OPENBSD, current=current, targets=targets)
    # The targets come from the vendor's index (the update scan), not from
    # the tool, so a host without the tool still names them: the server can
    # then offer installing the tool next to the releases it would reach
    # (netbsd, production 2026-12-20: 10.2 and 11.1 never reached the page).
    if system == "FreeBSD":
        targets = release_targets.cached(ru.FREEBSD, current, state_dir)
        if not (lookup("freebsd-update") or os.path.exists(FREEBSD_UPDATE)):
            return _block(ru.FREEBSD, REASON_MISSING_TOOL, "freebsd-update",
                          current, targets)  # fmt: skip
        return _block(ru.FREEBSD, current=current, targets=targets)
    targets = release_targets.cached(ru.NETBSD, current, state_dir)
    if not (lookup("sysupgrade") or os.path.exists(NETBSD_SYSUPGRADE)):
        return _block(ru.NETBSD, REASON_MISSING_TOOL,
                      "sysupgrade (pkgsrc sysutils/sysupgrade)", current, targets)  # fmt: skip
    return _block(ru.NETBSD, current=current, targets=targets)


def report(  # pylint: disable=too-many-arguments
    system: Optional[str] = None,
    lookup: Optional[Lookup] = None,
    ident: Optional[Dict[str, str]] = None,
    machine: Optional[str] = None,
    edition: Optional[str] = None,
    read: Callable[[str], str] = _read,
    state_dir: Optional[str] = None,
    release: Optional[str] = None,
) -> Dict[str, Any]:
    """The ``release_upgrade`` section of the capability report."""
    system = system or platform.system()
    lookup = lookup or shutil.which
    if system == "Linux":
        block = _linux(ident or ru.host_identity(), lookup, read, state_dir)
    elif system in ("FreeBSD", "OpenBSD", "NetBSD"):
        block = _bsd(system, release or platform.release(), lookup, state_dir)
    elif system == "Darwin":
        version = platform.mac_ver()[0]
        reason = REASON_VOLUME_OWNER if platforms.macos_refusal(machine) else None
        block = _block(ru.MACOS, reason, current=version)
        # This agent installs as the volume owner when the server sends that
        # password (operations/macos_volume_owner, 2026-12-20).
        block["accepts_volume_owner"] = reason is not None
    elif system == "Windows":
        reason = REASON_WINDOWS_SERVER if platforms.windows_refusal(edition) else None
        block = _block(ru.WINDOWS, reason, current=platform.version())
    else:
        block = _block(None, REASON_UNSUPPORTED_OS)
    if system == "FreeBSD":
        block["last_result"] = resume.last_result(state_dir)
    return block


def unavailable_reason(lookup: Lookup, system: Optional[str]) -> Optional[str]:
    """The reason ``os_release_upgrade`` is not advertised, or None (a
    ``capability_probes`` locator)."""
    block = report(system=system, lookup=lookup)
    if block.get("accepts_volume_owner"):
        # Routed: it runs once the server sends a volume owner password.
        return None
    return None if block["supported"] else block["reason"]
