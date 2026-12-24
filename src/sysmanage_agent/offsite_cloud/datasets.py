# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which ZFS datasets the off-site copy sends, and the commands for them.

* Every dataset at and under the storage path's own dataset -- each host's
  repository, the storage host's own (24.13), cloud photos -- is sent ON ITS
  OWN (``zfs send``, never ``-R``): restate's datasets appear as hosts are
  added, and a new one starts with a full instead of breaking a recursive
  incremental.  The operator may leave datasets out, and add others the
  storage host keeps (``include``).
* With ``data_pools`` (servers from 2026-12-20 on), so is every dataset and
  volume of every DATA pool: a pool other than the one ``/`` is on.  The
  storage host's own backup leaves exactly those out (``backup.self_backup``:
  "its data pools"), so without the cloud copy they are backed up nowhere.
  A dataset whose mountpoint is ``legacy`` or ``none`` is still a dataset,
  and a volume is sent like one.
* Streams are sent compressed (``zfs send -c``): blocks compressed on disk
  stay compressed, which the encryption after it could never undo.  An old
  uncompressed full and a new compressed incremental receive together.
  ``-L`` (large blocks) is NOT used: an incremental may not switch block
  sizes from the full it builds on, and the existing chains were sent
  without it.
* The copy keeps its own snapshots, ``<dataset>@sysmanage-offsite-<UTC
  time>``, as incremental bases -- never sanoid's or the seal's, which are
  pruned on their own schedules and would break the chain.  After a good
  upload only the new snapshot and its base are kept.
"""

import datetime
import re
from typing import Dict, Iterable, List, Optional, Set

SNAP_PREFIX = "sysmanage-offsite-"
# A pool name starts with a letter, so a name is never read as an option
# (``zfs receive -F...``, ROADMAP 28.2).
_DATASET = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]*(/[A-Za-z0-9_.:-]+)*")
_SNAP = re.compile(re.escape(SNAP_PREFIX) + r"\d{8}T\d{6}Z")


class DatasetError(ValueError):
    """A dataset or snapshot name the copy will not use."""


def valid_dataset(name: str) -> str:
    if not isinstance(name, str) or len(name) > 255 or not _DATASET.fullmatch(name):
        raise DatasetError(f"not a ZFS dataset name: {name!r}")
    return name


def valid_snapshot(name: str) -> str:
    if not isinstance(name, str) or not _SNAP.fullmatch(name):
        raise DatasetError(f"not an off-site copy snapshot: {name!r}")
    return name


def snapshot_name(moment: Optional[datetime.datetime] = None) -> str:
    moment = moment or datetime.datetime.now(datetime.timezone.utc)
    return SNAP_PREFIX + moment.astimezone(datetime.timezone.utc).strftime(
        "%Y%m%dT%H%M%SZ"
    )


def filesystems(listing: str) -> Dict[str, str]:
    """``zfs list -H -t filesystem,volume -o name,mountpoint`` -> {name:
    mountpoint} (``-`` for a volume)."""
    found: Dict[str, str] = {}
    for line in listing.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and _DATASET.fullmatch(parts[0]):
            found[parts[0]] = parts[1]
    return found


MAX_LISTED = 500


def _size_row(parts: List[str]) -> Optional[Dict[str, object]]:
    """One line of ``list_sizes`` (six fields), or of the four-field listing
    agents sent before 2026-12-20."""
    if len(parts) == 6:
        name, used, logical, physical, point, kind = parts
    elif len(parts) == 4:
        (name, used, logical, point), physical, kind = parts, "", "filesystem"
    else:
        return None
    if not (_DATASET.fullmatch(name) and used.isdigit() and logical.isdigit()):
        return None
    row: Dict[str, object] = {
        "name": name, "used": int(used), "send_bytes": int(logical),
        "mountpoint": point, "pool": pool_of(name), "type": kind,
    }  # fmt: skip
    if physical.isdigit():
        row["compressed_bytes"] = int(physical)
    return row


def sizes(listing: str) -> List[Dict[str, object]]:
    """``list_sizes()`` output -> the storage host's datasets with their
    sizes in bytes: what the server shows (with a monthly cost) before an
    operator adds one to the copy, and what it plans the nightly fulls with.
    ``send_bytes`` (``logicalreferenced``) is what an uncompressed full
    carries, ``compressed_bytes`` (``referenced``) about what a compressed
    one does.  Each row says its ``pool`` and whether it is a ``data_pool``
    (see ``data_pools``)."""
    found: List[Dict[str, object]] = []
    for line in listing.splitlines():
        row = _size_row(line.split("\t"))
        if row is not None:
            found.append(row)
        if len(found) >= MAX_LISTED:
            break
    points = {str(r["name"]): str(r["mountpoint"]) for r in found}
    data = set(data_pools(points))
    for row in found:
        row["data_pool"] = row["pool"] in data
    return found


def pool_of(name: str) -> str:
    return name.split("/", 1)[0]


def root_pool(found: Dict[str, str]) -> Optional[str]:
    """The pool ``/`` is on: the pool of a dataset whose mountpoint is ``/``
    (every boot environment's is; they share one pool).  None when the
    operating system is not on ZFS (nas: ext4)."""
    return next(
        (pool_of(name) for name, point in sorted(found.items()) if point == "/"), None
    )


def data_pools(found: Dict[str, str]) -> List[str]:
    """Every pool but the one ``/`` is on: the pools the storage host's own
    backup leaves out (``backup.self_backup.leave_out``)."""
    root = root_pool(found)
    return sorted({pool_of(name) for name in found} - {root})


def storage_dataset(found: Dict[str, str], storage_path: str) -> Optional[str]:
    """The dataset mounted exactly at the storage path."""
    wanted = storage_path.rstrip("/") or "/"
    return next(
        (name for name, point in found.items() if point.rstrip("/") == wanted), None
    )


def chosen(
    found: Dict[str, str], root: Optional[str], exclude: Iterable[str],
    include: Iterable[str], pools: Iterable[str] = (),
) -> List[str]:  # fmt: skip
    """The datasets to send, in a stable order: ``root`` and everything under
    it, and every dataset of ``pools``, minus ``exclude`` (and whatever is
    under an excluded one), plus ``include`` -- only datasets that exist."""
    left_out = {valid_dataset(d) for d in exclude}

    def excluded(name: str) -> bool:
        return any(name == d or name.startswith(d + "/") for d in left_out)

    picked: Set[str] = set()
    if root:
        picked = {n for n in found if n == root or n.startswith(root + "/")}
    wanted = set(pools)
    picked |= {n for n in found if pool_of(n) in wanted}
    picked |= {valid_dataset(d) for d in include if d in found}
    return sorted(n for n in picked if not excluded(n))


def offsite_snapshots(listing: str, dataset: str) -> List[str]:
    """Our snapshot names of ``dataset`` from ``zfs list -H -t snapshot -o
    name -d 1 <dataset>``, oldest first."""
    names = []
    for line in listing.splitlines():
        full = line.strip()
        if full.startswith(dataset + "@"):
            snap = full[len(dataset) + 1 :]
            if _SNAP.fullmatch(snap):
                names.append(snap)
    return sorted(names)


def to_remove(have: Iterable[str], keep: Iterable[Optional[str]]) -> List[str]:
    """The copy's snapshots to destroy: all but ``keep`` and, as the root
    helper's ``offsite_prune`` insists, never one of the two newest.  A full
    that starts a new chain (a rotated key, a dataset restored from the copy,
    which holds the chain it was received from) keeps its predecessor one
    more night instead of failing the prune (lab, 2026-12-24)."""
    names = list(have)
    kept = {k for k in keep if k} | set(sorted(names)[-2:])
    return [s for s in names if s not in kept]


# --- argv (the caller adds sudo and the zfs path) ---------------------------------


KINDS = "filesystem,volume"


def list_filesystems() -> List[str]:
    return ["zfs", "list", "-H", "-t", KINDS, "-o", "name,mountpoint"]


def list_sizes() -> List[str]:
    return ["zfs", "list", "-H", "-p", "-t", KINDS,
            "-o", "name,used,logicalreferenced,referenced,mountpoint,type"]  # fmt: skip


def list_snapshots(dataset: str) -> List[str]:
    return ["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-d", "1",
            valid_dataset(dataset)]  # fmt: skip


def take_snapshots(datasets: Iterable[str], snapshot: str) -> List[str]:
    """One ``zfs snapshot`` for all of them: atomic, a consistent moment.
    All of ONE pool: see ``snapshot_commands``."""
    valid_snapshot(snapshot)
    return ["zfs", "snapshot"] + [f"{valid_dataset(d)}@{snapshot}" for d in datasets]


def snapshot_commands(datasets: Iterable[str], snapshot: str) -> List[List[str]]:
    """``take_snapshots`` once per pool, in pool order.  ZFS refuses one
    ``zfs snapshot`` across pools ("multiple snapshots of same fs not
    allowed"; lab, 2026-12-22, with a data pool beside zroot), and an atomic
    moment across pools does not exist anyway: each pool's is its own."""
    by_pool: Dict[str, List[str]] = {}
    for name in datasets:
        by_pool.setdefault(pool_of(valid_dataset(name)), []).append(name)
    return [take_snapshots(by_pool[pool], snapshot) for pool in sorted(by_pool)]


def send(
    dataset: str, snapshot: str, base: Optional[str] = None, compressed: bool = False
) -> List[str]:
    """``zfs send [-c] [-i BASE] DATASET@SNAPSHOT``.  A stream started
    uncompressed is resumed uncompressed: a resume proves the parts it skips
    are the same bytes."""
    target = f"{valid_dataset(dataset)}@{valid_snapshot(snapshot)}"
    argv = ["zfs", "send"] + (["-c"] if compressed else [])
    if base:
        return argv + ["-i", f"{dataset}@{valid_snapshot(base)}", target]
    return argv + [target]


def destroy(dataset: str, snapshot: str) -> List[str]:
    return ["zfs", "destroy", f"{valid_dataset(dataset)}@{valid_snapshot(snapshot)}"]


# Properties a received stream may not set (ROADMAP 28.2): the copy is sent
# without -p, so an honest stream carries none and the restored dataset
# inherits them from its parent, as it is later mounted; ``-x`` keeps that so
# a crafted stream cannot mount itself over a system directory or share
# itself over NFS or SMB.
RECEIVE_INHERITED = ("mountpoint", "canmount", "sharenfs", "sharesmb")


def receive(dataset: str) -> List[str]:
    argv = ["zfs", "receive", "-u"]
    for prop in RECEIVE_INHERITED:
        argv += ["-x", prop]
    return argv + [valid_dataset(dataset)]


def parent(dataset: str) -> Optional[str]:
    """``tank/backups`` for ``tank/backups/restate``; None for a pool's root."""
    head, _sep, _tail = valid_dataset(dataset).rpartition("/")
    return head or None


def create_parents(dataset: str) -> List[str]:
    """``zfs receive`` refuses a dataset whose parent is missing -- as every
    parent is on a pool created again after it was lost (pool-dies drill,
    2026-12-01: ``tank/backups/restate`` onto a new ``tank``)."""
    return ["zfs", "create", "-p", valid_dataset(dataset)]
