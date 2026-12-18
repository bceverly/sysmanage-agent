# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Packages ``uninstall_packages`` never removes (28.2).

The server could remove anything by name: ``sudo`` (the agent's own way to
root), ``openssh-server`` (the administrator's way in), the kernel meta
package (the next reboot has no kernel) or ``sysmanage-agent`` itself (the
host leaves management with no way back).  ``package_cleanup`` already keeps
what the agent relies on (``package_cleanup_backends.agent_needs``), but that
list is for packages a cleanup would remove *unasked*: it also holds ClamAV,
curl, rsync, osquery and restate, which an administrator removes on purpose
(the antivirus plan removes ClamAV through this very path).  So this list is
narrower: only what cuts the host off.

A name is compared in the forms a package manager accepts: any case, with
an apt ``=version`` / ``:arch``, an rpm or BSD ``-version`` tail, an rpm
``.arch`` (``sudo.x86_64``: dnf, yum and zypper remove ``sudo`` for it; the
28.2 fuzz found it slipped past), and every ``/`` part (``pkg/stable``,
``user/tap/formula``).  Removing a package that
merely *depends* on one of these is not caught here; the package managers
refuse their own essential packages (apt's Essential, dnf's protected list).
"""

import re
from typing import Any, Optional

# Exact base names.
_PROTECTED = frozenset(
    {
        # privilege: how the agent (and the administrator) become root
        "sudo", "sudo-rs", "doas", "opendoas",
        # remote access
        "openssh-server", "openssh", "ssh", "openssh-server-pam",
        # the interpreter the agent runs on
        "python", "python3",
    }
)  # fmt: skip
# Kernel meta packages (each pulls the current kernel).  Matched only as
# named: ``kernel-core-5.14.0-503.el9`` is one installed kernel, which an
# administrator may remove (only ``kernel`` alone takes every one).
_KERNEL_META = frozenset(
    {
        "linux", "linux-lts", "linux-zen", "linux-hardened", "linux-rt",
        "linux-virt", "linux-generic", "linux-image-generic", "linux-virtual",
        "linux-image-virtual", "linux-image-amd64", "linux-image-arm64",
        "linux-image-cloud-amd64", "linux-image-cloud-arm64", "linux-kvm",
        "linux-aws", "linux-azure", "linux-gcp", "linux-oracle", "linux-raspi",
        "kernel", "kernel-core", "kernel-default", "kernel-uek",
        "kernel-longterm",
    }
)  # fmt: skip
# Families: the agent itself (and the server on its own host) and
# versioned interpreters (python3.12, python312).
_PROTECTED_FORMS = re.compile(r"\A(?:sysmanage(?:[-_.].*)?|python3\.?\d{1,2})\Z")
_HWE_META = re.compile(r"\Alinux-(?:image-)?generic-hwe-[0-9.]+(?:-edge)?\Z")
# An rpm or BSD version tail (``-1.9.15p5``, ``-1.9.5-1.el9.x86_64``).
_VERSION_TAIL = re.compile(r"-\d[^-]*\Z")
# An rpm architecture suffix (``name.x86_64``, ``name-1.2-3.el9.noarch``).
_ARCH_TAIL = re.compile(
    r"\.(?:x86_64|amd64|i[3-6]86|aarch64|arm64|armv7hl|armhfp|armv7l|ppc64le"
    r"|ppc64|s390x|riscv64|loongarch64|noarch)\Z"
)


def _parts(name: str):
    """Each ``/`` part of ``name``, without an apt ``=version`` / ``:arch``,
    and the same part without an rpm ``.arch`` when it has one."""
    text = name.lower().split("=", 1)[0]
    for part in text.split("/"):
        part = part.split(":", 1)[0]
        yield part
        bare = _ARCH_TAIL.sub("", part)
        if bare != part:
            yield bare


def _without_versions(part: str):
    """``part`` and each shorter form with a version tail taken off."""
    yield part
    while _VERSION_TAIL.search(part):
        part = _VERSION_TAIL.sub("", part)
        yield part


def protected_package(name: Any) -> Optional[str]:
    """The protected name ``name`` stands for, or None."""
    if not isinstance(name, str):
        return None
    for part in _parts(name):
        if part in _KERNEL_META or _HWE_META.match(part):
            return part
        for form in _without_versions(part):
            if form in _PROTECTED or _PROTECTED_FORMS.match(form):
                return form
    return None
