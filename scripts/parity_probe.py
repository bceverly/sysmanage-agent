# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own capability probes, run as if on every platform it ships for.

``core/capability_probes.detect_suppressed`` decides, on a real host, which
commands the agent does NOT advertise and why (``wrong_platform``,
``sandboxed``, ``not_privileged``, ...).  The parity matrix needs that answer
for all fifteen platforms at once, on one build machine, so this module runs
the same function under each platform's simulated facts: ``platform.system()``
and friends, the os-release fields, the tools a stock install has on its
PATH, the files a stock install has, systemd or not, the privilege mode and
the sandbox.  Nothing here decides a cell by itself -- it only feeds the real
probe code the facts it would read.

Every host read the probes make is replaced for the duration of a run, so the
answer is the same on any machine (the CI test compares it to the committed
matrix).  A probe that only says "the operator has not installed the tool yet"
(``missing_tool``, ``tool_outdated``) is a host's state, not the platform's,
and counts as works; ``no_zfs`` likewise (a storage host has ZFS).
"""

from __future__ import annotations

import inspect
import os
import platform
import shutil
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Mapping, Optional, Tuple
from unittest import mock

# Host-state reasons: the platform supports the command, this host lacks a
# tool (or a newer one) the operator can install.  Not a platform verdict.
HOST_STATE_REASONS = frozenset({"missing_tool", "tool_outdated", "no_zfs"})

_LINUX_BASE = frozenset({"sh", "ip", "modprobe", "systemctl", "hostnamectl"})
_APT = frozenset({"apt-get", "apt", "dpkg", "dpkg-query", "add-apt-repository"})
_DNF = frozenset({"dnf", "rpm", "yum"})
_ZYPPER = frozenset({"zypper", "rpm"})


@dataclass(frozen=True)
class Variant:
    """One install the platform's column stands for (Ubuntu and Debian share
    a column; so do the Intel and Apple Silicon Macs)."""

    name: str
    system: str
    machine: str = "x86_64"
    os_release: Mapping[str, str] = field(default_factory=dict)
    release: str = ""
    version: str = ""
    edition: str = ""
    tools: FrozenSet[str] = frozenset()
    paths: FrozenSet[str] = frozenset()
    systemd: bool = False


@dataclass(frozen=True)
class Platform:
    """A matrix column: its variants, how the agent reaches root there, and
    the sandbox it runs in (if any)."""

    key: str
    name: str
    variants: Tuple[Variant, ...]
    privilege: str = "sudo"
    sandbox: Optional[str] = None
    environ: Mapping[str, str] = field(default_factory=dict)


def _linux(name, os_release, tools, systemd=True, machine="x86_64"):
    return Variant(
        name, "Linux", machine, dict(os_release), "6.8.0", "", "",
        frozenset(_LINUX_BASE | tools if systemd else tools - {"systemctl"}),
        frozenset({"/etc/alpine-release"} if os_release.get("ID") == "alpine" else ()),
        systemd,
    )  # fmt: skip


_UBUNTU = {"ID": "ubuntu", "ID_LIKE": "debian", "VERSION_ID": "24.04"}
_DEBIAN = {"ID": "debian", "VERSION_ID": "12", "VERSION_CODENAME": "bookworm"}
_RHEL = {"ID": "rhel", "ID_LIKE": "fedora", "VERSION_ID": "9.4"}
_RHEL10 = {"ID": "rhel", "ID_LIKE": "fedora", "VERSION_ID": "10.0"}
_ROCKY = {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.4"}
_FEDORA = {"ID": "fedora", "VERSION_ID": "43"}
_AL2023 = {"ID": "amzn", "ID_LIKE": "fedora", "VERSION_ID": "2023"}
_LEAP = {"ID": "opensuse-leap", "ID_LIKE": "suse opensuse", "VERSION_ID": "15.6"}
_TUMBLEWEED = {"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse"}
_SLES = {"ID": "sles", "ID_LIKE": "suse", "VERSION_ID": "15.6"}
_ALPINE = {"ID": "alpine", "VERSION_ID": "3.22.2"}
_ARCH = {"ID": "arch"}

PLATFORMS: Tuple[Platform, ...] = (
    Platform("debian_ubuntu", "Ubuntu / Debian", (
        _linux("ubuntu", _UBUNTU, _APT | {"do-release-upgrade", "pro"}),
        _linux("debian", _DEBIAN, _APT),
    )),
    Platform("rhel", "RHEL family", (
        _linux("rhel", _RHEL, _DNF), _linux("rocky", _ROCKY, _DNF),
        _linux("rhel10", _RHEL10, _DNF),
    )),
    Platform("fedora", "Fedora", (_linux("fedora", _FEDORA, _DNF),)),
    Platform("amazon_linux", "Amazon Linux 2023", (_linux("al2023", _AL2023, _DNF),)),
    Platform("suse", "openSUSE / SLES", (
        _linux("leap", _LEAP, _ZYPPER), _linux("tumbleweed", _TUMBLEWEED, _ZYPPER),
        _linux("sles", _SLES, _ZYPPER | {"SUSEConnect"}),
    )),
    Platform("alpine", "Alpine", (
        _linux("alpine", _ALPINE, frozenset({"apk", "sh", "ip", "modprobe"}), systemd=False),
    ), privilege="root"),
    Platform("arch", "Arch", (_linux("arch", _ARCH, frozenset({"pacman"})),)),
    Platform("freebsd", "FreeBSD", (
        Variant("freebsd", "FreeBSD", "amd64", {}, "14.3-RELEASE-p4",
                tools=frozenset({"pkg", "sh", "freebsd-update", "service", "sysrc"})),
    )),
    Platform("openbsd", "OpenBSD", (
        Variant("openbsd", "OpenBSD", "amd64", {}, "7.9",
                tools=frozenset({"pkg_add", "pkg_delete", "sh", "rcctl", "syspatch"})),
    ), privilege="root"),
    Platform("netbsd", "NetBSD", (
        Variant("netbsd", "NetBSD", "amd64", {}, "10.1",
                tools=frozenset({"pkgin", "pkg_add", "sh", "sysupgrade"}),
                paths=frozenset({"/usr/pkg/bin/pkgin", "/usr/pkg/bin/sysupgrade"})),
    )),
    Platform("macos", "macOS", (
        Variant("macos_arm64", "Darwin", "arm64", {}, "24.6.0", "15.6",
                tools=frozenset({"brew", "sh", "launchctl", "softwareupdate"})),
        Variant("macos_intel", "Darwin", "x86_64", {}, "24.6.0", "15.6",
                tools=frozenset({"brew", "sh", "launchctl", "softwareupdate"})),
    ), privilege="root"),
    Platform("windows_x64", "Windows x64", (
        Variant("windows_x64", "Windows", "AMD64", {}, "11", "10.0.26100",
                "Professional", frozenset({"winget", "choco", "powershell"})),
        Variant("windows_server_x64", "Windows", "AMD64", {}, "2025", "10.0.26100",
                "ServerStandard", frozenset({"winget", "choco", "powershell"})),
    ), privilege="root"),
    Platform("windows_arm64", "Windows ARM64", (
        Variant("windows_arm64", "Windows", "ARM64", {}, "11", "10.0.26100",
                "Professional", frozenset({"winget", "powershell"})),
    ), privilege="root"),
    Platform("snap", "snap (strict)", (
        _linux("snap", _UBUNTU, _APT | {"do-release-upgrade", "pro", "snap"}),
    ), privilege="root", sandbox="snap_strict",
        environ={"SNAP_NAME": "sysmanage-agent-strict", "SNAP": "/snap/x/1"}),
    Platform("flatpak", "Flatpak", (
        _linux("flatpak", _UBUNTU, frozenset({"sh"}), systemd=False),
    ), privilege="none", sandbox="flatpak",
        environ={"FLATPAK_ID": "org.sysmanage.Agent"}),
)  # fmt: skip

PLATFORM_KEYS: Tuple[str, ...] = tuple(p.key for p in PLATFORMS)


def _handlers():
    """The real command-handler map, with the real child-host stubs (whose
    ``legacy_stub`` marks the probes read)."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.core.agent_utils import MessageProcessor
    from src.sysmanage_agent.operations.child_host_ops_stub import (
        ChildHostOperations,
    )

    agent = mock.Mock()
    agent.child_host_ops = ChildHostOperations(agent)
    return MessageProcessor(agent, mock.Mock())._get_command_handlers()


def handler_map() -> Dict[str, object]:
    """``{command type: handler}`` exactly as the dispatcher routes them."""
    return dict(_handlers())


def _which_for(var: Variant):
    def which(name, *_args, **_kwargs):
        return f"/usr/bin/{name}" if name in var.tools else None

    return which


def _exists_for(var: Variant):
    return lambda path: str(path) in var.paths


_ORIGINALS = {
    "which": shutil.which,
    "exists": os.path.exists,
    "isdir": os.path.isdir,
    "isfile": os.path.isfile,
}


def _patches(plat: Platform, var: Variant) -> List:
    """Every host read the probes make, answered from the simulated facts."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.backup import job_runner, restate_probe
    from src.sysmanage_agent.collection import distro_family
    from src.sysmanage_agent.backup import equip
    from src.sysmanage_agent.offsite_cloud import operations as offsite

    which = _which_for(var)

    environ = {k: v for k, v in os.environ.items()
               if k not in ("SNAP", "SNAP_NAME", "FLATPAK_ID")}  # fmt: skip
    environ.update(plat.environ)
    return [
        mock.patch.object(platform, "system", return_value=var.system),
        mock.patch.object(platform, "machine", return_value=var.machine),
        mock.patch.object(platform, "release", return_value=var.release),
        mock.patch.object(platform, "version", return_value=var.version),
        mock.patch.object(platform, "mac_ver", return_value=(var.version, ("", "", ""), "")),
        mock.patch.object(platform, "win32_edition", create=True, return_value=var.edition),
        mock.patch.object(shutil, "which", side_effect=which),
        mock.patch.object(os.path, "exists", side_effect=_exists_for(var)),
        mock.patch.object(os.path, "isdir", side_effect=_exists_for(var)),
        mock.patch.object(os.path, "isfile", side_effect=_exists_for(var)),
        mock.patch.dict(os.environ, environ, clear=True),
        mock.patch.object(distro_family, "read_os_release",
                          return_value=dict(var.os_release)),
        mock.patch.object(equip, "_os_release", return_value=dict(var.os_release)),
        mock.patch.object(job_runner, "systemd_running", return_value=var.systemd),
        mock.patch.object(restate_probe, "features", return_value=None),
        mock.patch.object(offsite, "zfs_path", return_value="/sbin/zfs"),
    ]  # fmt: skip


def _functions():
    """Every function and method of the agent's loaded modules."""
    for name, module in list(sys.modules.items()):
        if not name.startswith("src.sysmanage_agent") or module is None:
            continue
        for obj in list(vars(module).values()):
            if inspect.isfunction(obj) and obj.__module__ == name:
                yield obj
            elif inspect.isclass(obj) and obj.__module__ == name:
                yield from (f for f in vars(obj).values() if inspect.isfunction(f))


@contextmanager
def _simulated_defaults(replacements: Mapping[int, object]):
    """Defaults bound at definition time (``which=shutil.which``) escape a
    patch of the module attribute; swap them for the simulated ones too."""
    saved = []
    for func in _functions():
        defaults, kwdefaults = func.__defaults__, func.__kwdefaults__
        new = tuple(replacements.get(id(d), d) for d in defaults or ())
        newkw = {k: replacements.get(id(v), v) for k, v in (kwdefaults or {}).items()}
        if new != (defaults or ()) or newkw != (kwdefaults or {}):
            saved.append((func, defaults, kwdefaults))
            func.__defaults__ = new if defaults is not None else None
            func.__kwdefaults__ = newkw if kwdefaults is not None else None
    try:
        yield
    finally:
        for func, defaults, kwdefaults in saved:
            func.__defaults__, func.__kwdefaults__ = defaults, kwdefaults


def _distro_ids(var: Variant) -> List[str]:
    info = var.os_release
    return [info.get("ID", ""), *info.get("ID_LIKE", "").split()]


def probe_variant(plat: Platform, var: Variant, handlers=None) -> Dict[str, str]:
    """``{command: reason}`` the real ``detect_suppressed`` returns on this
    variant (host-state reasons included: the caller decides what they mean
    -- inside a sandbox the tool can never be installed)."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.core import capability_probes as probes

    handlers = handlers if handlers is not None else _handlers()
    exists = _exists_for(var)
    swaps = {
        id(_ORIGINALS["which"]): _which_for(var),
        id(_ORIGINALS["exists"]): exists,
        id(_ORIGINALS["isdir"]): exists,
        id(_ORIGINALS["isfile"]): exists,
    }
    with ExitStack() as stack:
        stack.enter_context(_simulated_defaults(swaps))
        for patch in _patches(plat, var):
            stack.enter_context(patch)
        found = probes.detect_suppressed(
            handlers,
            system=var.system,
            which=shutil.which,
            distro_ids=_distro_ids(var),
            privilege=plat.privilege,
            sandbox=plat.sandbox,
        )
    return dict(found)


def probe_all(handlers=None) -> Dict[str, Dict[str, Dict[str, str]]]:
    """``{platform: {variant: {command: reason}}}`` for every platform."""
    handlers = handlers if handlers is not None else _handlers()
    # Warm-up: the probes import some modules lazily, and a default bound in
    # a module imported mid-run would escape _simulated_defaults on the first
    # pass only.  After one pass every module they use is loaded.
    for plat in PLATFORMS:
        for var in plat.variants:
            probe_variant(plat, var, handlers)
    return {
        plat.key: {
            var.name: probe_variant(plat, var, handlers) for var in plat.variants
        }
        for plat in PLATFORMS
    }
