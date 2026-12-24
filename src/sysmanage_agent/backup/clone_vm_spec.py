# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A clone's virtual machine as restate's data (server ROADMAP 27.2, C5).

restate 6.0.0.1 says ``"vm_spec": true`` in ``restate features --json``: its
``machine --target vm`` then gives the machine description a ``vm`` object
(name, processor, QEMU machine, memory, CPUs, firmware, disks, network
interfaces and a ``virt_install`` argv list), and its ``name``, ``memory``,
``cpus``, ``network`` and ``mac`` job keys say what the VM is to be.  With
such a restate the storage host runs a ``machine`` job in place of the build
sheet and reads the VM from that object: no ``virt-install`` line is parsed.
An older restate keeps the build sheet's line (``clone.vm_shape``).

Everything restate says is checked here before it goes to the server: the
``virt_install`` list may hold only the options and values a clone's VM is
made with (``check_virt_install``), and the sizes are bounded numbers.
"""

import json
import re
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.backup import job_validation as v

FEATURE = "vm_spec"
# Where the VM came from, as the server is told (``spec`` in the shape).
FROM_SPEC = "vm_spec"
FROM_SHEET = "sheet"
# What the ``machine`` job must take for a clone's VM.
_MACHINE_KEYS = frozenset(
    {"snapshot", "target", "output", "name", "mac", "clones", "network"}
)
MIN_MEMORY_MIB = 512
MAX_MEMORY_MIB = 1048576
MAX_CPUS = 512
MAX_DISK_GIB = 65536
MAX_DISKS = 16
MAX_NETWORKS = 16
MAX_ARGV = 96

# A libvirt network's name, or SysManage's ``bridge:NAME`` for a host bridge.
_NETWORK = re.compile(r"^(?:bridge:)?[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
_NET_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}"
_MAC = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
_VM_NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}"
_ARCHES = ("x86_64", "aarch64", "riscv64", "ppc64le", "s390x", "armv7l", "i686")
_MACHINES = ("q35", "pc", "virt", "pseries", "s390-ccw-virtio")

# The one shape of virt-install a clone's VM is made with: each option and
# the values it may take.  Nothing else -- no --cdrom, --location,
# --noreboot or --wait (restate leaves those out: SysManage chooses how the
# VM installs), no --extra-args, --qemu-commandline or --xml.
_OPTION_VALUES = {
    "--name": re.compile(rf"^{_VM_NAME}\Z"),
    "--arch": re.compile(rf"^(?:{'|'.join(_ARCHES)})\Z"),
    "--machine": re.compile(rf"^(?:{'|'.join(re.escape(m) for m in _MACHINES)})\Z"),
    "--memory": re.compile(r"^[1-9]\d{2,6}\Z", re.ASCII),
    "--vcpus": re.compile(r"^[1-9]\d{0,2}\Z", re.ASCII),
    "--cpu": re.compile(r"^host-passthrough\Z"),
    "--disk": re.compile(r"^size=[1-9]\d{0,4},bus=virtio,format=qcow2\Z", re.ASCII),
    "--network": re.compile(
        rf"^(?:network|bridge)={_NET_NAME},model=virtio(?:,mac={_MAC})?\Z"
    ),
    "--boot": re.compile(r"^uefi\Z"),
    "--graphics": re.compile(r"^(?:none|spice)\Z"),
    "--video": re.compile(r"^(?:virtio|vga)\Z"),
    "--console": re.compile(r"^pty,target_type=serial\Z"),
    "--osinfo": re.compile(r"^(?:detect=on,require=off|[a-z][a-z0-9.]{1,40})\Z"),
}
_REPEATABLE = frozenset({"--disk", "--network"})
_REQUIRED = frozenset({"--name", "--memory", "--vcpus", "--disk"})


def supported(features: Optional[Dict[str, Any]]) -> bool:
    """Whether this restate gives the VM as data: ``vm_spec``, and a
    ``machine`` job that takes the keys a clone's VM needs."""
    features = features or {}
    if features.get(FEATURE) is not True:
        return False
    if "machine" not in set(features.get("job_commands") or []):
        return False
    per_command = features.get("job_command_keys")
    if isinstance(per_command, dict) and isinstance(per_command.get("machine"), list):
        return _MACHINE_KEYS <= set(per_command["machine"])
    return _MACHINE_KEYS <= set(features.get("job_keys") or [])


# --- what the server asks for --------------------------------------------


def _bounded(value: Any, low: int, high: int, what: str) -> Optional[int]:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise v.PolicyError(f"vm {what} must be between {low} and {high}")
    return value


def check_choices(value: Any) -> Dict[str, Any]:
    """The operator's choices for the VM (``vm`` in the request): its
    network, memory (MiB) and CPUs, each optional.  restate is given them as
    job keys, so its VM is the one SysManage makes."""
    if value is None:
        return {}
    if not isinstance(value, dict) or set(value) - {"network", "memory_mib", "cpus"}:
        raise v.PolicyError("vm may have network, memory_mib and cpus")
    out: Dict[str, Any] = {}
    network = value.get("network")
    if network is not None:
        if not isinstance(network, str) or not _NETWORK.match(network):
            raise v.PolicyError("vm network must be a libvirt network or bridge:NAME")
        out["network"] = network
    memory = _bounded(
        value.get("memory_mib"), MIN_MEMORY_MIB, MAX_MEMORY_MIB, "memory_mib"
    )
    cpus = _bounded(value.get("cpus"), 1, MAX_CPUS, "cpus")
    if memory is not None:
        out["memory_mib"] = memory
    if cpus is not None:
        out["cpus"] = cpus
    return out


def restate_network(network: str) -> str:
    """SysManage's ``bridge:NAME`` as restate's ``bridge=NAME``."""
    if network.startswith("bridge:"):
        return "bridge=" + network[len("bridge:") :]
    return network


def job_keys(choices: Dict[str, Any], name: str) -> Dict[str, Any]:
    """The VM's job keys, the same on the ``machine`` and ``autoinstall``
    jobs: its name, a NEW MAC (the copy's own, from the copies file) and
    what the operator chose."""
    keys: Dict[str, Any] = {"name": name, "mac": "new"}
    if choices.get("network"):
        keys["network"] = [restate_network(choices["network"])]
    if choices.get("memory_mib"):
        keys["memory"] = str(choices["memory_mib"])
    if choices.get("cpus"):
        keys["cpus"] = str(choices["cpus"])
    return keys


# --- what restate says -----------------------------------------------------


class SpecRefused(ValueError):
    """restate's VM is not one this agent passes on; the message says why."""


def check_virt_install(argv: Any) -> List[str]:
    """restate's ``virt_install`` list, held to the one shape a clone's VM is
    made with (``_OPTION_VALUES``).  SpecRefused on anything else."""
    if not isinstance(argv, list) or not 3 <= len(argv) <= MAX_ARGV:
        raise SpecRefused("virt_install is not a list of arguments")
    if not all(isinstance(arg, str) for arg in argv) or argv[0] != "virt-install":
        raise SpecRefused("virt_install does not start with virt-install")
    seen: Dict[str, int] = {}
    args = argv[1:]
    if len(args) % 2:
        raise SpecRefused("virt_install has an option without its value")
    for option, value in zip(args[0::2], args[1::2]):
        pattern = _OPTION_VALUES.get(option)
        if pattern is None:
            raise SpecRefused(
                f"virt_install has {option[:40]!r}, which a clone does not take"
            )
        if not pattern.match(value):
            raise SpecRefused(
                f"virt_install {option} has a value a clone does not take"
            )
        seen[option] = seen.get(option, 0) + 1
        if seen[option] > 1 and option not in _REPEATABLE:
            raise SpecRefused(f"virt_install gives {option} more than once")
    missing = sorted(_REQUIRED - set(seen))
    if missing:
        raise SpecRefused("virt_install has no " + ", ".join(missing))
    return list(argv)


def _number(vm: Dict[str, Any], key: str, low: int, high: int) -> int:
    value = vm.get(key)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise SpecRefused(f"vm {key} is not a number from {low} to {high}")
    return value


def _disks(vm: Dict[str, Any]) -> List[int]:
    disks = vm.get("disks")
    if not isinstance(disks, list) or not 1 <= len(disks) <= MAX_DISKS:
        raise SpecRefused("vm has no disks to make")
    sizes = []
    for disk in disks:
        size = disk.get("size_gib") if isinstance(disk, dict) else None
        if (
            isinstance(size, bool)
            or not isinstance(size, int)
            or not 1 <= size <= MAX_DISK_GIB
        ):
            raise SpecRefused("a vm disk has no size")
        sizes.append(size)
    return sizes


def _networks(vm: Dict[str, Any]) -> List[Dict[str, Any]]:
    nets = vm.get("networks")
    if not isinstance(nets, list) or not 1 <= len(nets) <= MAX_NETWORKS:
        raise SpecRefused("vm has no network interfaces")
    out = []
    for net in nets:
        if not isinstance(net, dict):
            raise SpecRefused("a vm network interface is not an object")
        where = {
            k: net[k] for k in ("network", "bridge") if isinstance(net.get(k), str)
        }
        mac = net.get("mac")
        if len(where) != 1 or not re.match(
            rf"^{_NET_NAME}\Z", next(iter(where.values()))
        ):
            raise SpecRefused("a vm network interface names no network or bridge")
        if mac is not None and not (
            isinstance(mac, str) and re.match(rf"^{_MAC}\Z", mac)
        ):
            raise SpecRefused("a vm network interface has a MAC that is not one")
        out.append(dict(where, model="virtio", mac=mac))
    return out


def _optional_str(vm: Dict[str, Any], key: str, pattern: str) -> Optional[str]:
    value = vm.get(key)
    if isinstance(value, str) and re.match(pattern, value):
        return value
    return None


def spec_shape(text: str) -> Dict[str, Any]:
    """The VM a ``machine --target vm`` description's ``vm`` object gives,
    checked: the build sheet's shape (``memory_mib``, ``vcpus``,
    ``disks_gib``, ``machine``, ``uefi``) and what only the data says (the
    ``virt_install`` list, processor, interfaces, the original's size and
    whether restate capped it).  SpecRefused when it is not usable."""
    try:
        doc = json.loads(text)
    except ValueError as error:
        raise SpecRefused("the machine description is not JSON") from error
    vm = doc.get("vm") if isinstance(doc, dict) else None
    if not isinstance(vm, dict):
        raise SpecRefused("the machine description has no vm")
    machine = vm.get("machine")
    if machine not in _MACHINES:
        raise SpecRefused("vm machine is not one a clone is made on")
    firmware = vm.get("firmware")
    if firmware not in ("uefi", "bios"):
        raise SpecRefused("vm firmware is not uefi or bios")
    raw_original = vm.get("original")
    original: Dict[str, Any] = raw_original if isinstance(raw_original, dict) else {}
    return {
        "memory_mib": _number(vm, "memory_mib", MIN_MEMORY_MIB, MAX_MEMORY_MIB),
        "vcpus": _number(vm, "cpus", 1, MAX_CPUS),
        "disks_gib": _disks(vm),
        "machine": machine,
        "uefi": firmware == "uefi",
        "spec": FROM_SPEC,
        "virt_install": check_virt_install(vm.get("virt_install")),
        "networks": _networks(vm),
        "name": _optional_str(vm, "name", rf"^{_VM_NAME}\Z"),
        "arch": _optional_str(vm, "arch", rf"^(?:{'|'.join(_ARCHES)})\Z"),
        "emulated": vm.get("emulated") is True,
        "secure_boot": vm.get("secure_boot") is True,
        "os_variant": _optional_str(vm, "os_variant", r"^[a-z][a-z0-9.]{1,40}\Z"),
        "capped": vm.get("capped") is True,
        "original": {
            key: original[key] for key in ("memory_mib", "cpus")
            if isinstance(original.get(key), int) and not isinstance(original.get(key), bool)
        },
    }  # fmt: skip


def is_spec(text: Optional[str]) -> bool:
    """Whether a clone's first output is a machine description (JSON) rather
    than a build sheet (text)."""
    return text is not None and text.lstrip().startswith("{")
