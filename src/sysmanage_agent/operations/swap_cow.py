# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Swap on btrfs and ZFS, the installers' defaults on Fedora, openSUSE and
FreeBSD (ROADMAP 28.16 G-21).

operations/swap_file adds a plain swap file on ext4, XFS, UFS and FFS.  A
copy-on-write filesystem cannot take one that way (a swap file must never
move or be compressed), so these follow each system's documented procedure:

* **btrfs** (Linux 5.0+): a subvolume of its own, ``<mount>/sysmanage-swap``,
  holding ``sysmanage.swap`` made by ``btrfs filesystem mkswapfile`` (btrfs-
  progs 6.1+: a NOCOW, uncompressed, fully allocated file, made swap).  The
  subvolume matters: a snapshot of a subvolume with an active swap file
  fails, and snapshots never descend into a nested subvolume, so snapper's
  snapshots of / keep working.  Listed in /etc/fstab like a swap file.
* **ZFS**: a swap volume ``<root pool>/sysmanage-swap``.
  FreeBSD (Handbook): ``-o org.freebsd:swap=on`` with checksums, compression,
  dedup, sync and caching off; the zvol rc script turns it on at every boot,
  so it needs no fstab line.  Linux (OpenZFS root-on-ZFS guide): block size
  the page size, ``compression=zle``, ``logbias=throughput``,
  ``sync=always``, metadata-only caching, no auto-snapshots; ``mkswap`` and
  an fstab line.  Linux's sudoers rules name the device path exactly, so the
  root pool must be ``rpool`` or ``zroot`` (the names the installers and
  guides use); any other is refused with the reason.

OpenZFS notes that swap on a zvol can stall under extreme memory pressure;
that is why the antivirus floor asks for swap only up to the gap, and why it
is offered only when the operator allows a swap file at all.

Every step is a fixed argv through the privileged runner, sized in whole GB
(swap_file.check_size), with sudoers rules for exactly these paths.
"""

from __future__ import annotations

import os
import posixpath
import re
import shutil
import subprocess  # nosec B404  # fixed argvs, no shell
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.core import root_files

SUBVOLUME = "sysmanage-swap"
FILE_NAME = "sysmanage.swap"
ZVOL = "sysmanage-swap"
LINUX_POOLS = ("rpool", "zroot")
_POOL = re.compile(r"^[A-Za-z0-9_.:-]+\Z")
_BSD_MOUNT = re.compile(r"^(\S+) on (\S+) \((\w+)")
DEVICE_WAIT_SECONDS = 15


def _swap_file():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import swap_file

    return swap_file


# --- what the host has ---------------------------------------------------------


def parse_mount_table(system: str, text: str) -> Dict[str, Tuple[str, str]]:
    """``{mount point: (source, fstype)}`` from /proc/self/mounts (Linux) or
    ``mount`` (FreeBSD: ``zroot/ROOT/default on / (zfs, local, ...)``)."""
    table: Dict[str, Tuple[str, str]] = {}
    for line in text.splitlines():
        if system == "Linux":
            fields = line.split()
            if len(fields) >= 3:
                table[fields[1].replace("\\040", " ")] = (fields[0], fields[2])
            continue
        match = _BSD_MOUNT.match(line.strip())
        if match:
            table[match.group(2)] = (match.group(1), match.group(3))
    return table


def _mount_table(system: str) -> Dict[str, Tuple[str, str]]:
    if system == "Linux":
        return parse_mount_table(
            system, _swap_file()._read("/proc/self/mounts")
        )  # pylint: disable=protected-access
    try:
        done = subprocess.run(  # nosec B603 B607  # fixed argv
            ["mount"], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_mount_table(system, done.stdout) if done.returncode == 0 else {}


def btrfs_paths(mount: str) -> Tuple[str, str]:
    """(subvolume, swap file) for a btrfs mount point."""
    subvolume = posixpath.join(mount, SUBVOLUME)
    return subvolume, posixpath.join(subvolume, FILE_NAME)


def zvol_name(pool: str) -> str:
    return f"{pool}/{ZVOL}"


def zvol_device(pool: str) -> str:
    return f"/dev/zvol/{pool}/{ZVOL}"


def root_pool(table: Dict[str, Tuple[str, str]]) -> Optional[str]:
    """The ZFS pool / lives on, or None when / is not ZFS."""
    source, fstype = table.get("/", ("", ""))
    if fstype != "zfs" or not source:
        return None
    pool = source.split("/", 1)[0]
    return pool if _POOL.match(pool) else None


def _query(argv: List[str]) -> Tuple[int, str]:
    """An unprivileged read (``zfs list``, ``btrfs ... --help``)."""
    try:
        done = subprocess.run(  # nosec B603  # fixed argv
            argv, capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return 127, ""
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _tool(name: str) -> str:
    """The tool's path for an unprivileged read (/usr/sbin may be off PATH)."""
    found = shutil.which(name)
    if found:
        return found
    return next(
        (f"{d}/{name}" for d in ("/usr/sbin", "/sbin", "/usr/bin")
         if os.path.exists(f"{d}/{name}")),
        name,
    )  # fmt: skip


def zvol_exists(pool: str, query: Callable = _query) -> bool:
    code, _out = query([_tool("zfs"), "list", "-H", "-o", "name", zvol_name(pool)])
    return code == 0


def pool_space(pool: str, query: Callable = _query) -> Tuple[int, int]:
    """(total MB, free MB) of a pool's root dataset."""
    code, out = query([_tool("zfs"), "list", "-Hp", "-o", "used,avail", pool])
    try:
        used, avail = (int(n) for n in out.split()[:2]) if code == 0 else (0, 0)
    except ValueError:
        used, avail = 0, 0
    return (used + avail) // 1048576, avail // 1048576


def mkswapfile_available(query: Callable = _query) -> bool:
    """btrfs-progs 6.1+ has ``btrfs filesystem mkswapfile``."""
    code, _out = query([_tool("btrfs"), "filesystem", "mkswapfile", "--help"])
    return code == 0


# --- plans ----------------------------------------------------------------------


def btrfs_plan(mount: str, size_mb: int, exists: Optional[Callable] = None):
    """Commands that make (or only turn on) the btrfs swap file."""
    exists = exists or os.path.exists
    subvolume, path = btrfs_paths(mount)
    steps: List[List[str]] = []
    if not exists(subvolume):
        steps.append(["btrfs", "subvolume", "create", subvolume])
    if not exists(path):
        steps.append(["btrfs", "filesystem", "mkswapfile", "--size",
                      f"{size_mb // 1024}g", path])  # fmt: skip
    steps.append(["swapon", path])
    return steps


def zvol_create(system: str, pool: str, size_mb: int) -> List[str]:
    size = f"{size_mb // 1024}G"
    if system == "FreeBSD":
        options = ["org.freebsd:swap=on", "checksum=off", "compression=off",
                   "dedup=off", "sync=disabled", "primarycache=none"]  # fmt: skip
        argv = ["zfs", "create", "-V", size]
    else:
        page = str(os.sysconf("SC_PAGE_SIZE")) if hasattr(os, "sysconf") else "4096"
        options = ["compression=zle", "logbias=throughput", "sync=always",
                   "primarycache=metadata", "secondarycache=none",
                   "com.sun:auto-snapshot=false"]  # fmt: skip
        argv = ["zfs", "create", "-V", size, "-b", page]
    for option in options:
        argv += ["-o", option]
    return argv + [zvol_name(pool)]


# --- running it ----------------------------------------------------------------


class _Steps:
    """Runs a plan through swap_file's privileged runner."""

    def __init__(self, run: Optional[Callable] = None):
        self.run = run or _swap_file()._run  # pylint: disable=protected-access

    def __call__(self, steps: List[List[str]], busy_ok: bool = False) -> None:
        refused = _swap_file().SwapRefused
        for argv in steps:
            code, err = self.run(argv)
            if code != 0 and not (busy_ok and "busy" in str(err).lower()):
                raise refused("command_failed", f"{' '.join(argv)}: {err or code}")


def _wait_for(path: str, exists: Optional[Callable] = None) -> None:
    exists = exists or os.path.exists
    deadline = time.monotonic() + DEVICE_WAIT_SECONDS
    while not exists(path) and time.monotonic() < deadline:
        time.sleep(0.5)


def _btrfs_mount(table, size_mb: int) -> Optional[str]:
    mounts = {mount: fstype for mount, (_src, fstype) in table.items()}
    if "btrfs" not in {mounts.get(m) for m in _swap_file().CANDIDATES}:
        return None
    sf = _swap_file()
    return sf.choose_mount(
        "Linux", size_mb, mounts, sf._space, {"btrfs"}
    )  # pylint: disable=protected-access


def _ensure_btrfs(table, size_mb: int, steps: _Steps) -> Optional[Dict[str, Any]]:
    sf = _swap_file()
    present = next((m for m in sf.CANDIDATES
                    if os.path.exists(btrfs_paths(m)[1])), None)  # fmt: skip
    mount = present or _btrfs_mount(table, size_mb)
    if mount is None:
        return None
    path = btrfs_paths(mount)[1]
    if present is None and not mkswapfile_available():
        raise sf.SwapRefused(
            "unsupported_filesystem",
            _("A swap file on btrfs needs btrfs-progs 6.1 or newer; add swap by hand."),
        )
    steps(btrfs_plan(mount, size_mb), busy_ok=present is not None)
    added = sf._add_to_fstab(
        "Linux", path, sf._install_fstab
    )  # pylint: disable=protected-access
    return {"success": True, "path": path, "size_mb": size_mb, "kind": "btrfs",
            "created": present is None, "fstab_added": added}  # fmt: skip


def _check_pool_room(pool: str, size_mb: int) -> None:
    sf = _swap_file()
    total, free = pool_space(pool)
    if free - size_mb < max(sf.RESERVE_MB, int(total * sf.RESERVE_FRACTION)):
        raise sf.SwapRefused(
            "no_room",
            _("There is no room for a %d MB swap file that leaves enough space free.")
            % size_mb,
        )


def _ensure_zvol(system: str, pool: str, size_mb: int, steps: _Steps) -> Dict[str, Any]:
    sf = _swap_file()
    if system == "Linux" and pool not in LINUX_POOLS:
        raise sf.SwapRefused(
            "unsupported_filesystem",
            _("SysManage adds a swap volume only to a root pool named rpool or "
              "zroot, and this one is %s; add swap by hand.") % pool,
        )  # fmt: skip
    device = zvol_device(pool)
    present = zvol_exists(pool)
    if not present:
        _check_pool_room(pool, size_mb)
        steps([zvol_create(system, pool, size_mb)])
        _wait_for(device)
        if system == "Linux":
            steps([["mkswap", "-f", device]])
    steps([["swapon", device]], busy_ok=present)
    added = False
    if system == "Linux":  # FreeBSD's zvol rc script reads org.freebsd:swap
        added = sf._add_to_fstab(
            system, device, sf._install_fstab
        )  # pylint: disable=protected-access
    return {"success": True, "path": device, "size_mb": size_mb, "kind": "zfs",
            "created": not present, "fstab_added": added}  # fmt: skip


def ensure(
    system: str, size_mb: int, run: Optional[Callable] = None
) -> Optional[Dict[str, Any]]:
    """Add (or turn back on) the btrfs swap file or ZFS swap volume; None when
    this host has neither btrfs candidates nor a ZFS root."""
    if system not in ("Linux", "FreeBSD"):
        return None
    table = _mount_table(system)
    steps = _Steps(run)
    if system == "Linux":
        result = _ensure_btrfs(table, size_mb, steps)
        if result is not None:
            return result
    pool = root_pool(table)
    return _ensure_zvol(system, pool, size_mb, steps) if pool else None


def can_take(system: str) -> bool:
    """Does this host have a btrfs candidate mount (Linux) or a ZFS root?"""
    if system not in ("Linux", "FreeBSD"):
        return False
    table = _mount_table(system)
    if system == "Linux" and "btrfs" in {
        table.get(m, ("", ""))[1] for m in _swap_file().CANDIDATES
    }:
        return True
    return root_pool(table) is not None


def present(system: str) -> bool:
    """Is a swap of ours (btrfs file or ZFS volume) already on this host?"""
    if system not in ("Linux", "FreeBSD"):
        return False
    if system == "Linux" and any(
        os.path.exists(btrfs_paths(m)[1]) for m in _swap_file().CANDIDATES
    ):
        return True
    pool = root_pool(_mount_table(system))
    return bool(pool) and zvol_exists(pool)


def remove(system: str, run: Optional[Callable] = None) -> Optional[Dict[str, Any]]:
    """Turn off and remove our btrfs swap file or ZFS swap volume; None when
    there is none."""
    sf = _swap_file()
    run = run or sf._run  # pylint: disable=protected-access
    if system == "Linux":
        for mount in sf.CANDIDATES:
            subvolume, path = btrfs_paths(mount)
            if os.path.exists(path):
                run(["swapoff", path])
                sf._drop_from_fstab(path)  # pylint: disable=protected-access
                argv = ["btrfs", "subvolume", "delete", subvolume]
                return _finish(_delete(run, argv, "btrfs", mount=mount), path)
    pool = root_pool(_mount_table(system)) if system in ("Linux", "FreeBSD") else None
    if not pool or not zvol_exists(pool):
        return None
    device = zvol_device(pool)
    run(["swapoff", device])
    if system == "Linux":
        sf._drop_from_fstab(device)  # pylint: disable=protected-access
    argv = ["zfs", "destroy", zvol_name(pool)]
    return _finish(_delete(run, argv, "zvol", pool=pool), device)


def _delete(run: Callable, argv: List[str], kind: str, **where: str) -> Tuple[int, str]:
    """Through the root helper where the account elevates (no btrfs
    subvolume delete / zfs destroy through sudo since 28.24): it removes
    only SysManage's own swap, by its fixed name."""
    if root_files.use_helper():
        error = root_files.swap_remove(kind, **where)
        return (1, error) if error else (0, "")
    return run(argv)


def _finish(outcome: Tuple[int, str], path: str) -> Dict[str, Any]:
    code, err = outcome
    if code != 0:
        return {"success": False, "reason": "command_failed", "error": err}
    return {"success": True, "removed": True, "path": path}
