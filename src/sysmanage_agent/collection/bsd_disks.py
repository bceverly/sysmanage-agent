# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The real disks of a BSD host, and their partitions (ROADMAP 28.16 C2/C3).

The storage inventory used to glob ``/dev/wd*``, ``/dev/sd*``, ``/dev/ada*``,
``/dev/da*`` and ``/dev/nvd*`` and took any name without ``p`` or ``s`` in it
for a whole disk.  On OpenBSD and NetBSD every disklabel partition node
(``wd0a`` ... ``wd0p``, and wd1..wd3) passed that test, and each was sized
with FreeBSD's ``diskinfo`` (absent) or ``os.stat`` of a block node (0): t480
showed about 80 zero-size "physical disks".  FreeBSD 14 names NVMe namespaces
``nda*``, which the glob missed.

Each OS says which disks it has, without root:

* FreeBSD: ``sysctl kern.disks`` names them; ``sysctl kern.geom.conftxt``
  gives every disk's and partition's size and type.
* OpenBSD: ``sysctl hw.disknames`` (``sd0:<duid>,cd0:``); sizes from the
  boot messages (``sd0: 476940MB, 512 bytes/sector, 976773168 sectors``);
  partitions from ``disklabel`` (the agent runs as root there).
* NetBSD: ``sysctl hw.disknames`` (``wd0 cd0 dk0``); sizes from the boot
  messages (``wd0: ... 512 bytes/sect x 500118192 sectors``); GPT
  partitions are wedges (``dk0 at wd0: "EFI system", 262144 blocks at 2048,
  type: msdos``), and a disklabel through ``sudo -n disklabel <disk>``.

Optical drives, memory disks, RAM disks and vnode disks are not storage the
host keeps data on and are left out.
"""

import re
import subprocess  # nosec B404 # fixed argv, no shell
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate

DMESG_BOOT = "/var/run/dmesg.boot"
# Not disks the host stores data on: optical, memory, RAM, vnode, floppy.
_NOT_STORAGE = re.compile(r"^(cd|mcd|md|rd|vnd|fd)\d")
_DISK_NAME = re.compile(r"^[a-z]{1,8}\d{1,3}\Z")
# "<disk>: ...<sector><separator><count> sectors", one line each.  Read
# with string operations, not one regex: ``.*?(\d+)`` backtracks
# super-linearly on a long line of digits.
# OpenBSD: "sd0: 476940MB, 512 bytes/sector, 976773168 sectors"
_OPENBSD_SIZE = " bytes/sector, "
# NetBSD: "wd0: 238 GB, 496113 cyl, 16 head, 63 sec, 512 bytes/sect x 500118192 sectors"
_NETBSD_SIZE = " bytes/sect x "
_SECTORS = " sectors"
_WORD = re.compile(r"\w+")
# NetBSD wedge: 'dk0 at wd0: "EFI system", 262144 blocks at 2048, type: msdos'
_WEDGE = re.compile(
    r'^(dk\d+) at (\w+): "?(.*?)"?, (\d+) blocks at \d+, type: (\S+)', re.M
)
# disklabel partition line: "  a:  2097152  64  4.2BSD  2048 16384 1 # /"
_LABEL_PART = re.compile(r"^\s+([a-p]):\s+(\d+)\s+\d+\s+(\S+)", re.M)
_LABEL_SECTOR = re.compile(r"^bytes/sector:\s*(\d+)", re.M)
_LABEL_TOTAL = re.compile(r"^total sectors:\s*(\d+)", re.M)

Runner = Callable[[List[str]], Tuple[int, str]]


def run(argv: List[str]) -> Tuple[int, str]:
    """``(returncode, stdout)``; (-1, "") when it cannot run."""
    try:
        done = subprocess.run(  # nosec B603 # fixed argv
            argv, capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return -1, ""
    return done.returncode, done.stdout or ""


def read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def parse_disknames(text: str) -> List[str]:
    """Disk names from ``kern.disks`` / ``hw.disknames`` (space or comma
    separated; OpenBSD appends ``:<duid>``), storage disks only."""
    names = []
    for word in re.split(r"[\s,]+", (text or "").strip()):
        name = word.split(":", 1)[0]
        if _DISK_NAME.match(name) and not _NOT_STORAGE.match(name):
            if name not in names:
                names.append(name)
    return names


def _digits_from(text: str, start: int) -> str:
    """The run of digits (``\\d``) that starts at ``text[start]``."""
    end = start
    while end < len(text) and text[end].isdecimal():
        end += 1
    return text[start:end]


def _digits_before(text: str, end: int) -> str:
    """The run of digits (``\\d``) that ends just before ``text[end]``."""
    start = end
    while start and text[start - 1].isdecimal():
        start -= 1
    return text[start:end]


def _size_on_line(rest: str, separator: str) -> Optional[Tuple[str, str]]:
    """(sector, count) from the first ``<sector><separator><count> sectors``
    in ``rest``, or None."""
    at = rest.find(separator)
    while at != -1:
        sector = _digits_before(rest, at)
        count_at = at + len(separator)
        count = _digits_from(rest, count_at)
        if sector and count and rest.startswith(_SECTORS, count_at + len(count)):
            return sector, count
        at = rest.find(separator, at + 1)
    return None


def _dmesg_sizes(text: str, separator: str) -> List[Tuple[str, str, str]]:
    """(disk, sector, count) per ``<disk>: ...`` line that states a size."""
    found = []
    for line in (text or "").split("\n"):
        name, colon, rest = line.partition(": ")
        if not colon or not _WORD.fullmatch(name):
            continue
        size = _size_on_line(rest, separator)
        if size is not None:
            found.append((name, *size))
    return found


def parse_dmesg_sizes(text: str) -> Dict[str, int]:
    """``{disk: bytes}`` from OpenBSD or NetBSD boot messages (the last
    attach of each disk wins)."""
    sizes: Dict[str, int] = {}
    for separator in (_OPENBSD_SIZE, _NETBSD_SIZE):
        for name, sector, count in _dmesg_sizes(text, separator):
            sizes[name] = int(sector) * int(count)
    return sizes


def parse_dmesg_sector_sizes(text: str) -> Dict[str, int]:
    sectors: Dict[str, int] = {}
    for separator in (_OPENBSD_SIZE, _NETBSD_SIZE):
        for name, sector, _count in _dmesg_sizes(text, separator):
            sectors[name] = int(sector)
    return sectors


def parse_wedges(text: str, sector_sizes: Dict[str, int]) -> List[Dict[str, Any]]:
    """NetBSD wedges: ``[{name, parent, label, bytes, type}]``."""
    found: Dict[str, Dict[str, Any]] = {}
    for name, parent, label, blocks, kind in _WEDGE.findall(text or ""):
        found[name] = {
            "name": name,
            "parent": parent,
            "label": label,
            "bytes": int(blocks) * sector_sizes.get(parent, 512),
            "type": kind,
        }
    return list(found.values())


def parse_disklabel(text: str) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """``(total bytes or None, [{letter, bytes, type}])`` from ``disklabel``;
    the whole-disk ``c`` (and NetBSD's ``d``) and unused slots left out."""
    sector_match = _LABEL_SECTOR.search(text or "")
    sector = int(sector_match.group(1)) if sector_match else 512
    total_match = _LABEL_TOTAL.search(text or "")
    total = int(total_match.group(1)) * sector if total_match else None
    parts = []
    for letter, size, kind in _LABEL_PART.findall(text or ""):
        if kind == "unused" or int(size) == 0:
            continue
        if total is not None and int(size) * sector == total:
            continue  # the raw whole-disk partition (c, or d on NetBSD x86)
        parts.append({"letter": letter, "bytes": int(size) * sector, "type": kind})
    return total, parts


def parse_conftxt(text: str) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """FreeBSD ``kern.geom.conftxt``: ``({disk: bytes}, [{name, bytes, type,
    parent}])`` -- a partition's parent is the disk it sits on, however
    deeply nested (an MBR slice's BSD label)."""
    disks: Dict[str, int] = {}
    parts: List[Dict[str, Any]] = []
    root = ""
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[3].isdigit():
            continue
        depth, kind, name, size = fields[0], fields[1], fields[2], int(fields[3])
        if kind == "DISK":
            disks[name] = size
            root = name
        elif kind == "PART" and depth != "0" and root:
            extra = dict(zip(fields[5::2], fields[6::2]))
            parts.append({"name": name, "bytes": size,
                          "type": extra.get("ty", "unknown"), "parent": root})  # fmt: skip
    return disks, parts


def _freebsd(runner: Runner) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    _code, conftxt = runner(["sysctl", "-n", "kern.geom.conftxt"])
    sizes, parts = parse_conftxt(conftxt)
    code, names_text = runner(["sysctl", "-n", "kern.disks"])
    names = parse_disknames(names_text) if code == 0 else []
    if not names:
        names = parse_disknames(" ".join(sizes))
    disks = {name: sizes.get(name, 0) for name in names}
    return disks, [p for p in parts if p["parent"] in disks]


def _label_parts(disk: str, runner: Runner) -> Tuple[Optional[int], List[Dict]]:
    code, text = runner(elevate(["disklabel", disk]))
    if code != 0:
        return None, []
    total, parts = parse_disklabel(text)
    return total, [
        {"name": f"{disk}{p['letter']}", "bytes": p["bytes"], "type": p["type"],
         "parent": disk}  # fmt: skip
        for p in parts
    ]


def _open_netbsd(
    system: str, runner: Runner, reader: Callable[[str], str]
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    _code, names_text = runner(["sysctl", "-n", "hw.disknames"])
    dmesg = reader(DMESG_BOOT)
    sizes = parse_dmesg_sizes(dmesg)
    names = parse_disknames(names_text)
    wedges = parse_wedges(dmesg, parse_dmesg_sector_sizes(dmesg))
    wedge_names = {w["name"] for w in wedges}
    disks = {n: sizes.get(n, 0) for n in names if n not in wedge_names}
    if system == "NetBSD":
        disks = {n: s for n, s in disks.items() if not n.startswith("dk")}
    parts = [
        {
            "name": w["name"],
            "bytes": w["bytes"],
            "type": w["type"],
            "parent": w["parent"],
        }
        for w in wedges
        if w["parent"] in disks
    ]
    wedged = {w["parent"] for w in wedges}
    for disk in disks:
        if disk in wedged:
            continue  # a GPT disk: its wedges are its partitions
        total, label_parts = _label_parts(disk, runner)
        if total and not disks[disk]:
            disks[disk] = total
        parts.extend(label_parts)
    return disks, parts


def disks_and_partitions(
    system: str,
    runner: Optional[Runner] = None,
    reader: Optional[Callable[[str], str]] = None,
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """``({disk: bytes}, [partition])`` for ``system``; a size it cannot
    read is 0."""
    runner = runner or run
    reader = reader or read_text
    if system == "FreeBSD":
        return _freebsd(runner)
    if system in ("OpenBSD", "NetBSD"):
        return _open_netbsd(system, runner, reader)
    return {}, []
