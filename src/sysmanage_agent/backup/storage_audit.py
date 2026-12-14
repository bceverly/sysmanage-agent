# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Is this storage host set up so a backed-up host can only append? (24.1/24.5)

The documented storage layout, checked rather than assumed.  Read-only: it
reads the account database, ``getfacl``, file attributes and ``stat`` -- it
changes nothing.  Each finding is
``{"code", "level", "params"}``; ``level`` is ``error`` (backups are not
protected or will not work), ``warning`` (they work, with a weakness) or
``ok``.  The server turns the codes into messages with the fix.

Baseline (once per storage host): the backup service account exists.  Per
repository: Prepare storage has made it, it is its own filesystem, and its
directories enforce append-only (finished packs and snapshots owned by root,
the directories group-writable and append-only: the append-only flag on
Linux, an NFSv4 ACL on FreeBSD, or the sticky bit).  Hosts reach it through
restate-proxy alone (28.10), whose own findings come from proxy_mixin: there
is no NFS server or export to audit.
"""

import os
import posixpath
import stat
import subprocess  # nosec B404  # fixed argv, no shell
from typing import Any, Callable, Dict, List, Optional

# Unix-only: the agent also runs on Windows, where these modules do not
# exist and a storage host never runs (main.py imports this module there).
try:
    import grp
    import pwd
except ImportError:  # pragma: no cover - Windows
    grp = pwd = None  # type: ignore[assignment]

from src.sysmanage_agent.backup import storage_fs
from src.sysmanage_agent.backup import storage_space

ERROR, WARNING, OK = "error", "warning", "ok"
PROTECTED_DIR_MODE = 0o1770
FINISHED_SUFFIXES = (".tar.gz", ".idx", ".sum", ".seek")
TIMEOUT = 10


def _finding(code: str, level: str, **params) -> Dict[str, Any]:
    return {"code": code, "level": level, "params": params}


def _run(argv: List[str]) -> Optional[str]:
    try:
        done = subprocess.run(  # nosec B603  # fixed argv
            argv, capture_output=True, text=True, timeout=TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


# ---------------------------------------------------------------------------
# baseline
# ---------------------------------------------------------------------------


def baseline(account: str) -> List[Dict[str, Any]]:
    """The storage host's own set-up: the backup service account."""
    try:
        pwd.getpwnam(account)
        grp.getgrnam(account)
        return [_finding("service_account", OK, account=account)]
    except KeyError:
        return [_finding("service_account", ERROR, account=account)]


# ---------------------------------------------------------------------------
# the repository itself
# ---------------------------------------------------------------------------


ACL_DIR_MODE = 0o770


def acl_denies_delete(path: str, run=_run) -> bool:
    """Does ``path``'s NFSv4 ACL deny the group delete_child?  restate
    2.1.0.2 protects with that instead of the sticky bit where the
    filesystem has NFSv4 ACLs (ZFS on FreeBSD)."""
    text = run(["getfacl", path]) or ""
    for line in text.splitlines():
        fields = line.strip().split(":")
        if (
            len(fields) >= 4
            and fields[0] == "group@"
            and "D" in fields[1]
            and fields[-1] == "deny"
        ):
            return True
    return False


def _append_flag(path: str, attrs: Callable) -> bool:
    return bool((attrs(path) or 0) & storage_fs.ATTR_APPEND)


def _protected_dir(  # pylint: disable=too-many-arguments
    st: os.stat_result, gid: int, path: str, acl: Callable, flagged_top: bool
) -> bool:
    """root's and the hosts' group, and append-only: sticky 1770; or 0770
    with an NFSv4 ACL that denies the group deleting what it does not own;
    or (Linux) 0770 under a repository directory with the append-only flag,
    where restate protect makes each finished file immutable."""
    if st.st_uid != 0 or st.st_gid != gid:
        return False
    mode = stat.S_IMODE(st.st_mode)
    return mode == PROTECTED_DIR_MODE or (
        mode == ACL_DIR_MODE and (flagged_top or acl(path))
    )


def layout_findings(  # pylint: disable=too-many-arguments
    repository: str,
    account: str,
    lstat=os.lstat,
    acl=acl_denies_delete,
    attrs=storage_fs.file_attributes,
) -> List[Dict[str, Any]]:
    """Directories root-owned, group-writable and append-only (sticky, an
    NFSv4 ACL, or the append-only flag); finished packs and snapshots
    root-owned and read-only (and immutable, under the flag)."""
    try:
        gid = grp.getgrnam(account).gr_gid
    except KeyError:
        return [_finding("append_only_layout", ERROR, reason="no_account")]
    flagged = _append_flag(repository, attrs)
    loose = _loose_directories(repository, gid, lstat, acl, flagged)
    unprotected = _unprotected_packs(repository, lstat, attrs if flagged else None)
    if loose or unprotected:
        return [_finding("append_only_layout", WARNING, directories=loose,
                         unprotected_files=unprotected)]  # fmt: skip
    return [_finding("append_only_layout", OK)]


def _loose_directories(  # pylint: disable=too-many-arguments
    repository: str, gid: int, lstat: Callable, acl: Callable, flagged: bool
) -> List[str]:
    """The repository's directories that are not append-only."""
    loose = []
    for sub in ("", "packs", "snapshots"):
        try:
            path = posixpath.join(repository, sub)
            if not _protected_dir(lstat(path), gid, path, acl, flagged):
                loose.append(sub or ".")
        except OSError:
            continue  # not created yet (no capture so far)
    return loose


def _unprotected_packs(
    repository: str, lstat: Callable, attrs: Optional[Callable] = None
) -> int:
    """How many finished packs are not root's and read-only -- and, given
    ``attrs`` (the append-only flag scheme), immutable."""
    packs = posixpath.join(repository, "packs")
    try:
        names = os.listdir(packs)
    except OSError:
        return 0
    finished = [posixpath.join(packs, name) for name in names
                if name.endswith(FINISHED_SUFFIXES) and not name.startswith(".")]  # fmt: skip
    return sum(1 for path in finished if not _protected_file(path, lstat, attrs))


def _protected_file(path: str, lstat: Callable, attrs: Optional[Callable]) -> bool:
    """root's and read-only (and immutable, given ``attrs``); one that is
    gone meanwhile (a prune) counts as protected."""
    try:
        st = lstat(path)
    except OSError:
        return True
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o222:
        return False
    return not attrs or bool((attrs(path) or 0) & storage_fs.ATTR_IMMUTABLE)


def filesystem_findings(repository: str, read_text: Callable) -> List[Dict[str, Any]]:
    """Its own filesystem (dataset / subvolume / mount)?"""
    described = storage_fs.describe(repository, read_text=read_text)
    own = described["mount_point"] == posixpath.normpath(repository)
    if described["type"] == "btrfs" and described["btrfs_subvolume"]:
        own = True
    return [_finding("own_filesystem", OK if own else WARNING,
                     type=described["type"], mount_point=described["mount_point"])]  # fmt: skip


def audit(
    repository: str,
    *,
    account: str,
    read_text: Callable,
) -> List[Dict[str, Any]]:
    """Every finding for one repository on this storage host, whose hosts
    reach it through restate-proxy.  The repository is what Prepare storage
    makes (``repository_made``); until it is there a capture is refused (404
    no-repository), and there is nothing under it to check yet."""
    if not os.path.isdir(repository):
        return (
            baseline(account)
            + [_finding("repository_made", ERROR)]
            + space_findings(repository, read_text)
        )
    return (
        baseline(account)
        + [_finding("repository_made", OK)]
        + filesystem_findings(repository, read_text)
        + layout_findings(repository, account)
        + space_findings(repository, read_text)
    )


def space_findings(
    repository: str, read_text: Callable, measure: Optional[Callable] = None
) -> List[Dict[str, Any]]:
    """How full the storage under the storage path is, measured here: the
    server reads it from this finding (``storage_space``), not from the disk
    inventory, which on ZFS saw only the parent dataset (2026-11-03)."""
    root = posixpath.dirname(posixpath.normpath(repository))
    fstype = storage_fs.describe(root, read_text=read_text)["type"]
    found = (measure or storage_space.measure)(root, fstype)
    return [_finding("storage_space", OK, **found)] if found else []
