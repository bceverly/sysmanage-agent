# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The command a distro release upgrade runs, per OS (ROADMAP 28.16, GAP-A9/A10).

``os_release_upgrade`` knew four methods (``do-release-upgrade``,
``dnf-system-upgrade``, ``zypper-dup``, ``freebsd-update``), and the server
picks one from the OS name alone: Debian was sent Ubuntu's
``do-release-upgrade`` (which Debian does not have), RHEL / Rocky / Alma /
Oracle were sent Fedora's ``dnf system-upgrade`` (which EL does not have),
openSUSE Leap and SLES got a ``zypper dup`` that stays on the same release,
and the FreeBSD command could not run at all (``sudo VAR=value`` refused, no
sudoers rule, and an interactive question on a closed stdin).

The agent knows what it runs on, so it picks the method itself
(:func:`host_method`) and uses the server's only when it cannot tell:

==================  ====================================================
Ubuntu              ``do-release-upgrade`` (non-interactive view)
Debian              sources rewritten to the target codename, then
                    ``apt-get full-upgrade``
Fedora              ``dnf system-upgrade`` download + reboot
RHEL / Rocky /      ``leapp upgrade`` (RHEL's tool; Alma / Rocky / Oracle
Alma / Oracle       ship it through ELevate / their leapp packages), then
                    a reboot into the upgrade
Amazon Linux 2023   ``dnf upgrade --releasever=<v|latest>``
openSUSE Tumbleweed ``zypper dup``
openSUSE Leap       ``zypper --releasever=<v> dup``
SLES / SLED         ``zypper migration`` (SUSEConnect-registered hosts)
Alpine              ``/etc/apk/repositories`` moved to the new branch,
                    then ``apk upgrade --available``
FreeBSD             ``freebsd-update`` fetch/install, ``upgrade -r``,
                    install, reboot
OpenBSD             ``sysupgrade`` (reboots into the installer)
NetBSD              pkgsrc ``sysupgrade auto`` from the release's sets,
                    then a reboot
macOS (Intel)       ``softwareupdate --fetch-full-installer``, then the
                    installer's ``startosinstall --nointeraction``
Windows (client)    the feature update Windows Update offers, through the
                    ``Microsoft.Update.Session`` COM API
==================  ====================================================

Arch is a rolling release: there is nothing to upgrade to.  An Apple
Silicon Mac needs a volume owner's password for ``startosinstall``, and
Windows Server has no feature updates (an in-place upgrade needs the
installation media): both are refused with that reason, and the capability
report (``release_upgrade_probe``) says so before anything is sent.

Nothing here may wait on a person: apt keeps the local configuration files
(``--force-confold``), FreeBSD's ``freebsd-update`` gets a configuration
that merges nothing (its merge step opens an editor on the terminal), and
``PAGER`` / ``EDITOR`` are ``cat`` / ``true`` wherever a tool might call one.
"""

import glob
import os
import platform
import re
import shlex
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import elevate_shell
from src.sysmanage_agent.operations import release_upgrade_platforms as platforms

UBUNTU = "do-release-upgrade"
DEBIAN = "debian-full-upgrade"
FEDORA = "dnf-system-upgrade"
LEAPP = "leapp"
AMAZON = "dnf-releasever"
TUMBLEWEED = "zypper-dup"
LEAP = "zypper-dup-releasever"
SLES = "zypper-migration"
ALPINE = "apk-branch"
FREEBSD = "freebsd-update"
OPENBSD = "openbsd-sysupgrade"
NETBSD = "netbsd-sysupgrade"
MACOS = platforms.MACOS
WINDOWS = platforms.WINDOWS

# The release-upgrade method vocabulary, shared with the server
# (backend/services/release_upgrade_methods.py METHODS).  Both repositories
# pin this exact tuple in a test, and each compares it with the other when
# the two checkouts sit side by side: a name added on one side only fails.
METHODS = (UBUNTU, DEBIAN, FEDORA, LEAPP, AMAZON, TUMBLEWEED, LEAP, SLES,
           ALPINE, FREEBSD, OPENBSD, NETBSD, MACOS, WINDOWS)  # fmt: skip

# Debian release number -> codename (the sources name the codename).
DEBIAN_CODENAMES = {"11": "bullseye", "12": "bookworm", "13": "trixie",
                    "14": "forky", "15": "duke"}  # fmt: skip

# Kept through sudo by the deb package's env_keep (installer/ubuntu).
_APT_ENV = (
    "DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none "
    "NEEDRESTART_MODE=a "
)
# A tool that wants a pager or an editor gets one that never waits.
_NO_PROMPT_ENV = "PAGER=cat EDITOR=true VISUAL=true "
_APT_CONF = "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
# A target version: ``24.04``, ``14.3-RELEASE``, ``v3.21``, ``9.6``.  Never
# an option (a leading ``-``), never a second line (``$`` let a trailing
# newline through), never long: it is quoted into the upgrade's commands,
# the Alpine branch expression and the NetBSD sets URL (28.2).
_VERSION = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")


def version_ok(to_version: Any) -> bool:
    """A target version this module would pass to a tool."""
    return bool(_VERSION.match(str(to_version)))


def host_identity() -> Dict[str, str]:
    """``system``, ``family``, ``id``, ``id_like``, ``codename`` and
    ``version`` (VERSION_ID) of this host (os-release on Linux)."""
    system = platform.system()
    if system != "Linux":
        return {"system": system, "family": "", "id": "", "id_like": "",
                "codename": "", "version": ""}  # fmt: skip
    info = distro_family.read_os_release()
    distro_id, id_like = distro_family.ids(info)
    return {
        "system": system,
        "family": distro_family.family_of(distro_id, id_like) or "",
        "id": distro_id,
        "id_like": id_like,
        "codename": info.get("VERSION_CODENAME", "").lower(),
        "version": info.get("VERSION_ID", ""),
    }


def _linux_method(ident: Dict[str, str]) -> Optional[str]:
    words = {ident["id"], *ident["id_like"].split()}
    family = ident["family"]
    if family == distro_family.DEBIAN:
        return UBUNTU if "ubuntu" in words else DEBIAN
    if family == distro_family.RHEL:
        if ident["id"] == "fedora":
            return FEDORA
        return AMAZON if ident["id"] == "amzn" else LEAPP
    if family == distro_family.SUSE:
        if ident["id"] in ("sles", "sled", "sles_sap"):
            return SLES
        return TUMBLEWEED if "tumbleweed" in ident["id"] else LEAP
    if family == distro_family.ALPINE:
        return ALPINE
    return None


def host_method(requested: Optional[str], ident: Dict[str, str]) -> Optional[str]:
    """The method this host upgrades with; the requested one when the host
    gives no answer (an unknown distribution)."""
    by_system = {"FreeBSD": FREEBSD, "OpenBSD": OPENBSD, "NetBSD": NETBSD,
                 "Darwin": MACOS, "Windows": WINDOWS}  # fmt: skip
    if ident["system"] in by_system:
        return by_system[ident["system"]]
    if ident["system"] == "Linux":
        if ident["family"] == distro_family.ARCH:
            return None  # rolling release
        return _linux_method(ident) or requested
    return requested


def _join(parts: List[str]) -> str:
    return " && ".join(parts)


def _invalid_version(to_version: Any) -> str:
    return _("Invalid target version: %s") % to_version


def _unknown_method(method: Any) -> str:
    return _("Unknown release-upgrade method: %s") % method


def _need_version(method: str, to_version: Optional[str]) -> Optional[str]:
    """An error when ``method`` needs a target version it was not given."""
    if not to_version:
        return _("%s requires a target version") % method
    if not _VERSION.match(str(to_version)):
        return _invalid_version(to_version)
    return None


def _codename_rewrite(codename: str, target: str, files: List[str]) -> str:
    """The step that moves the APT sources to ``target``: the root helper's
    ``sources_codename`` where the agent elevates through sudo (sudoers
    grants no sed since 28.24), else ``sed -i`` (a root agent)."""
    if root_helper.available():
        step = root_helper.shell_request(
            {"op": "sources_codename", "from": codename, "to": target}
        )
        if step:
            return step
    return elevate_shell(
        shlex.join(["sed", "-i", f"s/\\b{codename}\\b/{target}/g", *files])
    )


def _debian(
    to_version: str, codename: str, apt_dir: str = "/etc/apt"
) -> Tuple[Optional[str], Optional[str]]:
    target = DEBIAN_CODENAMES.get(
        str(to_version).split(".")[0], str(to_version).lower()
    )
    if not codename or not target.isalpha() or target == codename:
        return (
            None,
            _("Cannot tell which Debian release to upgrade to: %s") % to_version,
        )
    files = [os.path.join(apt_dir, "sources.list")]
    files += sorted(glob.glob(os.path.join(apt_dir, "sources.list.d", "*.list")))
    files += sorted(glob.glob(os.path.join(apt_dir, "sources.list.d", "*.sources")))
    files = [path for path in files if os.path.isfile(path)]
    if not files:
        return None, _("No APT sources found to move to %s") % target
    return _join([
        _codename_rewrite(codename, target, files),
        _APT_ENV + elevate_shell("apt-get update"),
        _APT_ENV + elevate_shell(f"apt-get -y {_APT_CONF} full-upgrade"),
    ]), None  # fmt: skip


def freebsd_release(to_version: str) -> str:
    """``14.3`` -> ``14.3-RELEASE`` (a name with a dash is kept)."""
    release = str(to_version)
    return release if "-" in release else release + "-RELEASE"


def _freebsd(to_version: str, conf: Optional[str] = None) -> str:
    """Patch the running release, upgrade (``yes`` answers its "Does this
    look reasonable?"), install the new kernel and reboot into it.  After
    the reboot ``release_upgrade_resume`` runs ``freebsd-update install``
    again for the userland (the marker the caller wrote says so).

    ``-f conf`` is a copy of /etc/freebsd-update.conf that merges nothing:
    a merge conflict in /etc otherwise opens an editor on /dev/tty and waits
    forever.  Locally changed files are kept as they are."""
    conf = conf or platforms.freebsd_conf_path()
    release = freebsd_release(to_version)
    tool = f"freebsd-update -f {shlex.quote(conf)} --not-running-from-cron"
    env = _NO_PROMPT_ENV
    return _join([
        platforms.freebsd_conf_command(conf),
        "(" + env + elevate_shell(f"{tool} fetch") + " ; true)",
        "(" + env + elevate_shell(f"{tool} install") + " ; true)",
        "yes | " + env + elevate_shell(f"{tool} -r {shlex.quote(release)} upgrade"),
        env + elevate_shell(f"{tool} install"),
        elevate_shell("/sbin/shutdown -r +1"),
    ])  # fmt: skip


def _netbsd(version: str) -> str:
    """pkgsrc sysupgrade from the release's sets, then a reboot.  etcupdate
    asks about every changed file in /etc, so it is skipped (``-o
    ETCUPDATE=no``); postinstall still fixes what the new release needs."""
    sets = f"https://cdn.netbsd.org/pub/NetBSD/NetBSD-{version}/{platform.machine()}"
    return _join([
        _NO_PROMPT_ENV + elevate_shell(
            f"sysupgrade -o ETCUPDATE=no -o POSTINSTALL_AUTOFIX=yes auto "
            f"{shlex.quote(sets)}"),
        elevate_shell("/sbin/shutdown -r +1"),
    ])  # fmt: skip


def _static_command(method: str) -> Optional[str]:
    """Methods that need no target version."""
    return {
        UBUNTU: _APT_ENV + elevate_shell(
            "do-release-upgrade -f DistUpgradeViewNonInteractive"),
        TUMBLEWEED: elevate_shell(
            "zypper --non-interactive --gpg-auto-import-keys dup "
            "--auto-agree-with-licenses"),
        SLES: elevate_shell(
            "zypper --non-interactive migration --auto-agree-with-licenses"),
        OPENBSD: elevate_shell("sysupgrade"),
    }.get(method)  # fmt: skip


def _versioned_command(method: str, version: str, ident: Dict[str, str]):
    """(command, error) for the methods that take a target version."""
    rel = shlex.quote(version)
    if method == FEDORA:
        return _join([elevate_shell(part) for part in (
            "dnf -y install dnf-plugin-system-upgrade",
            f"dnf -y system-upgrade download --releasever={rel} --allowerasing",
            "dnf -y system-upgrade reboot")]), None  # fmt: skip
    if method == LEAP:
        return _join([elevate_shell(part) for part in (
            f"zypper --non-interactive --releasever={rel} refresh",
            f"zypper --non-interactive --gpg-auto-import-keys --releasever={rel} "
            "dup --allow-vendor-change --auto-agree-with-licenses")]), None  # fmt: skip
    if method == ALPINE:
        branch = shlex.quote(f"s#/v[0-9]+\\.[0-9]+/#/v{version.lstrip('v')}/#g")
        return _join([elevate_shell(f"sed -i -E {branch} /etc/apk/repositories"),
                      elevate_shell("apk update"),
                      elevate_shell("apk upgrade --available")]), None  # fmt: skip
    if method == NETBSD:
        return _netbsd(version), None
    if method == FREEBSD:
        return _freebsd(version), None
    if method == DEBIAN:
        return _debian(version, ident.get("codename", ""))
    return None, _unknown_method(method)


def _rhel_command(method: str, to_version: Optional[str], ident: Dict[str, str]):
    """(command, error) for Amazon Linux and the EL distributions, whose
    target version is optional (leapp's comes from the host when absent)."""
    if to_version and not _VERSION.match(str(to_version)):
        return None, _invalid_version(to_version)
    if method == AMAZON:
        version = shlex.quote(str(to_version or "latest"))
        return elevate_shell(f"dnf upgrade -y --releasever={version}"), None
    target, problem = platforms.leapp_problem(ident, to_version)
    if problem:
        return None, problem
    return platforms.leapp_command(ident, target), None


def command_for(
    requested: Optional[str], to_version: Optional[str], ident: Dict[str, str]
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """``(method, command, error)`` for a release upgrade on this host."""
    method = host_method(requested, ident)
    if method is None:
        if ident.get("family") == distro_family.ARCH:
            return (
                None,
                None,
                _("Arch Linux is a rolling release; there is no release to upgrade to"),
            )
        return None, None, _unknown_method(requested)
    command = _static_command(method)
    if command:
        return method, command, None
    if method in (AMAZON, LEAPP):
        command, error = _rhel_command(method, to_version, ident)
        return method, command, error
    if method in (MACOS, WINDOWS):
        if to_version and not _VERSION.match(str(to_version)):
            return method, None, _invalid_version(to_version)
        command, error = platforms.desktop_command(method, to_version)
        return method, command, error
    if method not in METHODS:
        return None, None, _unknown_method(method)
    problem = _need_version(method, to_version)
    if problem:
        return method, None, problem
    command, error = _versioned_command(method, str(to_version), ident)
    return method, command, error
