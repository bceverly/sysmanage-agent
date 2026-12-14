# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which Linux distribution family a host belongs to, from os-release.

WHY ONE PLACE
-------------
The package, update and repository code each read ``ID=`` from
``/etc/os-release`` and matched it against their own short lists, so Amazon
Linux 2023 (``amzn``), Oracle Linux (``ol``) and SLES (``sles``) matched no
family at all: third-party repositories listed nothing and refused every
change, and system-update classification never ran there (ROADMAP 28.16,
GAP-A11 / A32).  This module reads ``ID`` and ``ID_LIKE`` once and names the
family by the package tooling the host actually has:

* ``debian`` -- apt / dpkg (Debian, Ubuntu and derivatives)
* ``rhel``   -- dnf / yum / rpm (RHEL, Rocky, Alma, CentOS, Oracle, Fedora,
  Amazon Linux)
* ``suse``   -- zypper (openSUSE Leap / Tumbleweed, SLES, SLED)
* ``alpine`` -- apk
* ``arch``   -- pacman (Arch, Manjaro, EndeavourOS)
"""

import os
from typing import Dict, Optional, Tuple

DEBIAN = "debian"
RHEL = "rhel"
SUSE = "suse"
ALPINE = "alpine"
ARCH = "arch"

# os-release ID (or ID_LIKE word) -> family.
_BY_ID = {
    "debian": DEBIAN,
    "ubuntu": DEBIAN,
    "linuxmint": DEBIAN,
    "pop": DEBIAN,
    "raspbian": DEBIAN,
    "kali": DEBIAN,
    "elementary": DEBIAN,
    "rhel": RHEL,
    "centos": RHEL,
    "fedora": RHEL,
    "rocky": RHEL,
    "almalinux": RHEL,
    "alma": RHEL,
    "ol": RHEL,
    "amzn": RHEL,
    "suse": SUSE,
    "opensuse": SUSE,
    "opensuse-leap": SUSE,
    "opensuse-tumbleweed": SUSE,
    "sles": SUSE,
    "sled": SUSE,
    "sles_sap": SUSE,
    "alpine": ALPINE,
    "arch": ARCH,
    "archarm": ARCH,
    "manjaro": ARCH,
    "endeavouros": ARCH,
}

_OS_RELEASE_PATHS = ("/etc/os-release", "/usr/lib/os-release")
# Inside the Flatpak, /etc is the runtime's ("Freedesktop SDK"); the host's
# own os-release is mounted here (ROADMAP 28.16 C29).
FLATPAK_HOST_OS_RELEASE = "/run/host/os-release"


def _default_paths() -> Tuple[str, ...]:
    if os.environ.get("FLATPAK_ID"):
        return (FLATPAK_HOST_OS_RELEASE,) + _OS_RELEASE_PATHS
    return _OS_RELEASE_PATHS


def flatpak_host_os_release() -> Dict[str, str]:
    """The host's os-release when the agent runs in the Flatpak, else {}."""
    if not os.environ.get("FLATPAK_ID"):
        return {}
    return read_os_release((FLATPAK_HOST_OS_RELEASE,))


def read_os_release(paths: Optional[Tuple[str, ...]] = None) -> Dict[str, str]:
    """``KEY: value`` pairs of the first readable os-release file ({} if none);
    the host's, not the runtime's, inside the Flatpak."""
    for path in paths or _default_paths():
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            continue
        parsed: Dict[str, str] = {}
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            parsed[key.strip()] = value.strip().strip("\"'")
        return parsed
    return {}


def ids(info: Optional[Dict[str, str]] = None) -> Tuple[str, str]:
    """(ID, ID_LIKE), lowercased; ("", "") where there is no os-release."""
    if info is None:
        info = read_os_release()
    return (
        info.get("ID", "").strip().lower(),
        info.get("ID_LIKE", "").strip().lower(),
    )


def family_of(distro_id: str, id_like: str = "") -> Optional[str]:
    """The family of an ID / ID_LIKE pair, or None when neither is known.

    ID wins over ID_LIKE (Fedora says nothing in ID_LIKE; Rocky says ``rhel
    centos fedora``), and any ``opensuse*`` ID is SUSE."""
    distro_id = (distro_id or "").strip().lower()
    if distro_id in _BY_ID:
        return _BY_ID[distro_id]
    if distro_id.startswith("opensuse"):
        return SUSE
    for word in (id_like or "").lower().split():
        if word in _BY_ID:
            return _BY_ID[word]
    return None


def family(info: Optional[Dict[str, str]] = None) -> Optional[str]:
    """This host's family (see the module docstring), or None."""
    return family_of(*ids(info))
