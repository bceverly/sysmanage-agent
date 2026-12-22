# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Validate a backup policy before anything is written (server ROADMAP 24.2).

A job file is run by restate AS ROOT, so whatever the server sends is treated
as hostile until proven otherwise: every action, key and value is checked
here, and nothing is written unless all of it passes.

The rules, in short:

* a ``host`` policy may capture, list snapshots and estimate -- never prune,
  check or copy: a host that can prune can delete its own history, so those
  run on the storage side (``storage`` role, the NAS's own agent);
* a host capture is always ``append_only``;
* the repository is ``<mount_point>/<repo_dir>``; the mount point sits under a
  backup root, and the real path of the repository must stay inside it (no
  ``..``, no symlink escape);
* a host reaches its repository through restate-proxy alone (28.10): a policy
  that still names an NFS export, mount or previous NFS repository is refused
  (``NfsRemoved``), and so is a storage policy whose target is not on the proxy;
* every path a job names is absolute and confined to an allow-listed root;
* booleans are booleans, counts are bounded integers, names match strict
  patterns, and an unknown key is an error.
"""

import ipaddress
import platform
import posixpath
import re
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import _

HOST_ACTIONS = ("capture", "snapshots", "estimate")
STORAGE_ACTIONS = (
    "prune", "check", "copy", "du", "repack", "protect", "seal", "signatures",
)  # fmt: skip
# ``self``: the storage host's own backup (24.13) -- it captures its OS into a
# repository on its own pool, written locally (nothing mounted), and runs that
# repository's storage-side jobs too.
SELF = "self"
ROLES = {
    "host": HOST_ACTIONS,
    "storage": STORAGE_ACTIONS,
    SELF: HOST_ACTIONS + STORAGE_ACTIONS,
}
# The roles that walk this machine's own files.
CAPTURING_ROLES = ("host", SELF)

# Where repositories and their mounts may live.
BACKUP_ROOTS = ("/srv", "/mnt", "/media", "/var/backups")
# macOS (25.8): none of those can be made -- the system volume is read-only --
# and mounts belong under /Volumes, where the server puts a Mac's mount point.
DARWIN_HOST_ROOTS = BACKUP_ROOTS + ("/Volumes",)
# A storage host may also keep its repositories at the mount point of a ZFS
# dataset of its own (ZFS mounts a pool at /<pool> by default, so a ZFS NAS
# has /tank/backups, not /srv/backups) -- but never a system tree: a
# root-on-ZFS system mounts datasets at /, /usr, /var and the rest, and the
# storage host runs restate as root over the path.
# A deny-list entry: /tmp is never a backup root.
_TMP_TREE = "/tmp"  # NOSONAR  # nosec B108  # a path refused, never written
SYSTEM_TREES = (
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
    "/libexec", "/opt", "/proc", "/root", "/run", "/sbin", "/sys",
    _TMP_TREE,
    "/usr", "/var",
)  # fmt: skip
RULES_ROOTS = ("/etc/restate", "/usr/share/restate")
# A tmpdir for restate (run as root) only under the backup roots: never a
# world-writable directory such as /tmp or /var/tmp, where another local user
# could plant the path first and steer root's temporary files.
TMP_ROOTS = BACKUP_ROOTS

# The keys the SERVER may send for each action.  The agent fills command,
# repository, result, progress, report_group and encrypt_to itself.
SERVER_KEYS = {
    "capture": {
        "rules",
        "all",
        "baseline_content",
        "quiesce",
        "quiesce_with",
        "hook_option",
        "one_file_system",
        "tmpdir",
        "syslog",
        "append_only",
        "keep_paths",
        "skip_paths",
    },
    "snapshots": set(),
    "estimate": {"rules", "all", "baseline_content", "keep_paths", "skip_paths"},
    "prune": {
        "keep_last",
        "keep_daily",
        "keep_weekly",
        "keep_monthly",
        "keep_yearly",
        "whole_packs",
        # Legal hold (27.2, restate 3.4.0.0): snapshots kept whatever the
        # keep-* rules say -- one line per held snapshot.
        "keep_snapshot",
    },
    "check": {"read_all", "metadata_only"},
    "copy": {"copy_to", "snapshot"},
    # What the repository holds and what each snapshot alone would free --
    # from the pack lists, reading no pack, so no key is needed.
    "du": set(),
    # Rewrite old packs as seekable ones (restate 2.0.0.8): restores of a
    # few files then read only the segments they need.  Keyless, local.
    "repack": {"dry_run"},
    # Make finished packs and snapshots root's and read-only (restate
    # 2.1.0.1); the agent fills ``group`` from the validated service account.
    "protect": set(),
    # restate ``snapshots`` on the STORAGE host, checked against the
    # signer's public key: which snapshots it signed, from the trusted side
    # (a host must never vouch for its own).  The agent adds trusted_key.
    "signatures": set(),
}

BOOLS = {
    "all",
    "baseline_content",
    "quiesce",
    "one_file_system",
    "syslog",
    "append_only",
    "whole_packs",
    "read_all",
    "metadata_only",
}
COUNTS = {"keep_last", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"}
MAX_COUNT = 10000
MAX_LIST = 64

_NAME = re.compile(r"^[a-z0-9_-]{1,64}\Z")
# The hook settings the server may give for one capture (``hook_option``,
# HOOK.KEY=VALUE), each value held to what that setting takes.  The hooks
# run as root, so nothing that names a file or a command is accepted: only
# these, which choose between the hook's own behaviors.
_UNIT = r"[A-Za-z0-9@_.:-]{1,128}"
HOOK_OPTIONS = {
    "postgresql": {
        "stop": r"always|never",
        "dump": r"auto|always|never",
        "dump_limit": r"[0-9]{1,15}[KMGT]?",
    },
    "openbao": {
        "storage": r"auto|raft|file",
        "unseal_unit": _UNIT,
        "unseal_wait": r"[0-9]{1,5}",
        # Where the hook asks whether it is unsealed: this host's own OpenBAO
        # only, never another address.
        "address": r"https?://(127\.0\.0\.1|localhost|\[::1\]):[0-9]{1,5}",
    },
}
_HOOK_OPTION = re.compile(r"^([a-z0-9_-]{1,64})\.([a-z0-9_]{1,64})=(.*)\Z")
_ACCOUNT = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
_REPO_DIR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_SNAPSHOT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}\Z")
_DATASET = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,254}\Z")
_KEY_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
MAX_KEY_BYTES = 65536


class PolicyError(ValueError):
    """The policy is refused; the message says why (sent to the server)."""


class NfsRemoved(PolicyError):
    """A policy (or a saved one) still names SysManage's NFS transport, which
    this agent no longer has (28.10): restate-proxy is the only way a host
    reaches its backup storage."""

    def __init__(self) -> None:
        super().__init__(nfs_removed_message())


def nfs_removed_message() -> str:
    """The plain reason an NFS job is refused, for the operator."""
    return _(
        "This backup target uses NFS, which this agent no longer supports. "
        "Switch the target to restate-proxy on the server, and the backup "
        "policy is sent again."
    )


def check_uuid(value: Any, what: str) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (TypeError, ValueError, AttributeError) as error:
        raise PolicyError(f"{what} is not a uuid") from error


def _under(path: str, roots) -> bool:
    return any(path == root or path.startswith(root + "/") for root in roots)


def storage_mount_point(value: Any, zfs_mounts: Callable[[], Any]) -> str:
    """The storage host's path: under BACKUP_ROOTS, or exactly a ZFS
    dataset's mount point outside the system trees."""
    if not isinstance(value, str) or not value.startswith("/"):
        raise PolicyError("mount_point must be an absolute path")
    if "\x00" in value or "\n" in value or ".." in value.split("/"):
        raise PolicyError("mount_point is not a plain path")
    normal = posixpath.normpath(value)
    if _under(normal, BACKUP_ROOTS):
        return normal
    if normal != "/" and not _under(normal, SYSTEM_TREES):
        if normal in set(zfs_mounts() or ()):
            return normal
    raise PolicyError(
        "mount_point is outside the allowed roots (/srv, /mnt, /media, "
        "/var/backups) and is not a ZFS dataset's own mount point"
    )


def confined_path(value: Any, roots, what: str) -> str:
    """An absolute, normalized path inside one of ``roots``."""
    if not isinstance(value, str) or not value.startswith("/"):
        raise PolicyError(f"{what} must be an absolute path")
    if "\x00" in value or "\n" in value or ".." in value.split("/"):
        raise PolicyError(f"{what} is not a plain path")
    normal = posixpath.normpath(value)
    if not _under(normal, roots):
        raise PolicyError(f"{what} is outside the allowed roots")
    return normal


def _bool(key: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{key} must be true or false")
    return value


def _count(key: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"{key} must be an integer")
    if not 0 <= value <= MAX_COUNT:
        raise PolicyError(f"{key} is out of range")
    return value


def _list(key: str, value: Any) -> List[Any]:
    if not isinstance(value, list) or len(value) > MAX_LIST:
        raise PolicyError(f"{key} must be a list of at most {MAX_LIST}")
    return value


# Operator path patterns for the capture's own rules file (``keep_paths`` ->
# ``state``, ``skip_paths`` -> ``expendable``).  One rules-file line each, so
# no line breaks or control characters, no leading/trailing space (restate
# reads the rest of the line as the pattern) and no ``#`` (a comment).
MAX_PATH_PATTERN = 512


def check_path_patterns(key: str, value: Any) -> List[str]:
    patterns = _list(key, value)
    for pattern in patterns:
        if (
            not isinstance(pattern, str)
            or not pattern
            or len(pattern) > MAX_PATH_PATTERN
            or pattern != pattern.strip()
            or pattern.startswith("#")
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in pattern)
        ):
            raise PolicyError(f"{key} patterns must be single-line text, no '#'")
    return patterns


def check_mount_points(value: Any) -> List[str]:
    """``include_mount``: the network or automount points an operator's keep
    path leads into, which restate (``skips_network_mounts``) then walks.
    The agent fills it from the host's mount table, never the server; each
    must be an absolute, normalized, single-line path."""
    points = _list("include_mount", value)
    for point in points:
        if (
            not isinstance(point, str)
            or not point.startswith("/")
            or len(point) > MAX_PATH_PATTERN
            or posixpath.normpath(point) != point
            or point != point.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in point)
        ):
            raise PolicyError("include_mount must be absolute, normalized paths")
    return points


def _string_value(key: str, value: Any) -> Any:
    if key in ("keep_paths", "skip_paths"):
        return check_path_patterns(key, value)
    if key == "rules":
        return [confined_path(v, RULES_ROOTS, key) for v in _list(key, value)]
    if key == "quiesce_with":
        names = _list(key, value)
        if not all(isinstance(n, str) and _NAME.match(n) for n in names):
            raise PolicyError("quiesce_with names must match [a-z0-9_-]+")
        return names
    if key == "hook_option":
        return [check_hook_option(item) for item in _list(key, value)]
    if key == "tmpdir":
        return confined_path(value, TMP_ROOTS, key)
    if key == "copy_to":
        # A configured copy stays on this host.  Only the agent's own
        # off-site copy job names an https:// replica (replicas.check_url).
        return confined_path(value, BACKUP_ROOTS, key)
    if key == "snapshot":
        return check_snapshot(value)
    raise PolicyError(f"unknown key {key}")


def check_hook_option(item: Any) -> str:
    """One ``HOOK.KEY=VALUE``: a known hook's known setting, its value one
    that setting takes."""
    match = _HOOK_OPTION.match(item) if isinstance(item, str) else None
    if not match:
        raise PolicyError("hook_option must be HOOK.KEY=VALUE")
    hook, setting, value = match.groups()
    allowed = HOOK_OPTIONS.get(hook, {}).get(setting)
    if allowed is None:
        raise PolicyError(f"hook_option {hook}.{setting} is not one the agent passes")
    if not re.fullmatch(allowed, value):
        raise PolicyError(f"hook_option {hook}.{setting} has a value it does not take")
    return item


def check_value(key: str, value: Any) -> Any:
    if key in BOOLS:
        return _bool(key, value)
    if key in COUNTS:
        return _count(key, value)
    if key == "keep_snapshot":
        return [check_snapshot(name) for name in _list(key, value)]
    return _string_value(key, value)


def check_snapshot(value: Any) -> str:
    if not isinstance(value, str) or not _SNAPSHOT.match(value):
        raise PolicyError("snapshot name is not valid")
    return value


def check_job(role: str, action: str, job: Any) -> Dict[str, Any]:
    """One action's server-sent keys, validated (agent keys not yet added)."""
    if action == "seal":
        return check_seal(job)
    if not isinstance(job, dict):
        raise PolicyError(f"{action} job must be an object")
    allowed = SERVER_KEYS[action]
    unknown = sorted(set(job) - allowed)
    if unknown:
        raise PolicyError(f"{action} job has keys it may not set: {', '.join(unknown)}")
    checked = {key: check_value(key, value) for key, value in job.items()}
    if action == "capture" and role in CAPTURING_ROLES:
        if checked.get("append_only") is False:
            raise PolicyError("a host capture is always append-only")
        checked["append_only"] = True
    return checked


_SEAL_KEYS = {
    "none": set(),
    "zfs_snapshot": {"dataset"},
    "btrfs_snapshot": {"subvolume", "snapshot_dir"},
}
_SEAL_PATH = re.compile(r"^/[A-Za-z0-9_./-]*\Z")


def _seal_path(value: Any, what: str) -> str:
    """An absolute, normalized btrfs path a root command may be given."""
    if (
        not isinstance(value, str)
        or not _SEAL_PATH.match(value)
        or posixpath.normpath(value) != value
        or value == "/"
        or any(part.startswith("-") or part == ".." for part in value.split("/"))
    ):
        raise PolicyError(f"seal {what} must be an absolute, normalized path")
    return value


def check_seal(job: Any) -> Dict[str, Any]:
    """The storage-side seal: a ZFS snapshot of the dataset, a read-only btrfs
    snapshot of the subvolume, or nothing."""
    if not isinstance(job, dict) or job.get("mode") not in _SEAL_KEYS:
        raise PolicyError("seal mode must be zfs_snapshot, btrfs_snapshot or none")
    mode = job["mode"]
    keys = set(job) - {"keep_days"}
    if keys != {"mode"} | _SEAL_KEYS[mode]:
        raise PolicyError(
            f"seal job for {mode} must have exactly {sorted(_SEAL_KEYS[mode])}"
        )
    if mode == "none":
        return {"mode": "none"}
    # How long the storage host keeps its seals (24.5); absent: kept for ever.
    keep = {}
    if job.get("keep_days") is not None:
        keep["keep_days"] = _count("keep_days", job["keep_days"])
        if not 1 <= keep["keep_days"] <= 3650:
            raise PolicyError("seal keep_days must be between 1 and 3650")
    if mode == "zfs_snapshot":
        dataset = job["dataset"]
        if (
            not isinstance(dataset, str)
            or not _DATASET.match(dataset)
            or ".." in dataset.split("/")
        ):
            raise PolicyError("seal dataset is not a valid ZFS dataset name")
        return {"mode": mode, "dataset": dataset, **keep}
    subvolume = _seal_path(job["subvolume"], "subvolume")
    snapshot_dir = _seal_path(job["snapshot_dir"], "snapshot_dir")
    if snapshot_dir == subvolume or snapshot_dir.startswith(subvolume + "/"):
        # A snapshot inside the tree it snapshots would nest into the next one.
        raise PolicyError("seal snapshot_dir must be outside the subvolume")
    return {"mode": mode, "subvolume": subvolume, "snapshot_dir": snapshot_dir, **keep}


# restate's own post-quantum public key (restate keygen, 5.1): four lines,
# the 1624-byte ML-KEM-1024 + X448 public key in base64 (2168 characters).
_PQ_PUBLIC = re.compile(
    r"\Arestate-public-key 1\nkem ML-KEM-1024\+X448\nid [0-9A-F]{16}\n"
    r"key [A-Za-z0-9+/]{2164}[A-Za-z0-9+/=]{4}\Z"
)


def _utf8(text: str) -> bytes:
    """``text`` as UTF-8, or too long to pass when it cannot be: JSON carries
    lone surrogates, which raised UnicodeEncodeError here (28.2 fuzz)."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return b"\0" * (MAX_KEY_BYTES + 1)


# restate keygen --signing's public half (ML-DSA-87 + Ed448, 2649 bytes).
_PQ_SIGNING_PUBLIC = re.compile(
    r"\Arestate-signing-public-key 1\nalg ML-DSA-87\+Ed448\nid [0-9A-F]{16}\n"
    r"name [ !#-\[\]-~]{1,200}\nkey [A-Za-z0-9+/]{3532}\Z"
)


def check_signing_key(text: Any) -> Optional[str]:
    """The snapshot signer's post-quantum PUBLIC key (``trusted_pq_key``,
    restate 5.4 dual signatures), or None when none was sent."""
    if text is None:
        return None
    if not isinstance(text, str) or len(_utf8(text)) > MAX_KEY_BYTES:
        raise PolicyError("trusted_pq_key must be a restate signing public key")
    stripped = text.strip()
    if not _PQ_SIGNING_PUBLIC.match(stripped):
        raise PolicyError(
            "trusted_pq_key is not a restate post-quantum signing PUBLIC key"
        )
    return stripped + "\n"


def check_key(text: Any, what: str = "encrypt_key") -> Optional[str]:
    """An armored OpenPGP public key -- or, as ``encrypt_key``, a restate
    post-quantum public key -- or None when none was sent."""
    if text is None:
        return None
    if not isinstance(text, str) or len(_utf8(text)) > MAX_KEY_BYTES:
        raise PolicyError(f"{what} must be an armored public key")
    stripped = text.strip()
    if what == "encrypt_key" and stripped.startswith("restate-"):
        if not _PQ_PUBLIC.match(stripped):
            raise PolicyError(f"{what} is not a restate post-quantum PUBLIC key")
        return stripped + "\n"
    if not stripped.startswith(_KEY_BEGIN) or "PRIVATE KEY" in stripped:
        raise PolicyError(f"{what} must be an armored PUBLIC key")
    return stripped + "\n"


# ---------------------------------------------------------------------------
# the target: mount point and repository
# ---------------------------------------------------------------------------


def _unescape(field: str) -> str:
    """mountinfo octal escapes (``\\040`` is a space)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def mount_types(mountinfo_text: str) -> Dict[str, str]:
    """``{mount point: filesystem type}`` from /proc/self/mountinfo."""
    found = {}
    for line in mountinfo_text.splitlines():
        before, sep, after = line.partition(" - ")
        fields = before.split()
        if not sep or len(fields) < 5 or not after.split():
            continue
        found[_unescape(fields[4])] = after.split()[0]
    return found


def check_target(
    role: str,
    target: Any,
    *,
    realpath: Callable[[str], str] = posixpath.realpath,
    isdir: Callable[[str], bool] = posixpath.isdir,
    zfs_mounts: Callable[[], Any] = lambda: (),
    system: Optional[str] = None,
) -> Tuple[str, str]:
    """``(mount_point, repository)`` for the target, both real paths.
    A host mounts nothing (it reaches the repository through restate-proxy),
    so only a storage host's mount point must exist here.  ``system``:
    platform.system(), looked up when not given."""
    if not isinstance(target, dict):
        raise PolicyError("target must be an object")
    mount_point = _target_mount_point(role, target, zfs_mounts, system)
    repo_dir = target.get("repo_dir")
    if not isinstance(repo_dir, str) or not _REPO_DIR.match(repo_dir):
        raise PolicyError("repo_dir must be a single directory name")
    if role in ("storage", SELF) and not isdir(mount_point):
        raise PolicyError("mount_point is not a directory on this host")
    real_mount = realpath(mount_point)
    repository = posixpath.join(mount_point, repo_dir)
    if (
        not _under(realpath(repository), (real_mount,))
        or realpath(repository) == real_mount
    ):
        raise PolicyError("repository escapes the mount point")
    return real_mount, posixpath.join(real_mount, repo_dir)


def _target_mount_point(
    role: str, target: Dict[str, Any], zfs_mounts: Callable, system: Optional[str]
) -> str:
    """The target's mount point: a storage dataset's, or one under the
    roots a backed-up host may mount at (``/Volumes`` too on a Mac)."""
    if role in ("storage", SELF):
        return storage_mount_point(target.get("mount_point"), zfs_mounts)
    darwin = (system or platform.system()) == "Darwin"
    roots = DARWIN_HOST_ROOTS if darwin else BACKUP_ROOTS
    return confined_path(target.get("mount_point"), roots, "mount_point")


def check_address(value: Any) -> Optional[str]:
    """The backed-up host's address, or None when the server does not know
    it."""
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as error:
        raise PolicyError("client_address is not an IP address") from error


def check_account(value: Any) -> str:
    """The storage host's backup service account (default ``restate``)."""
    if value in (None, ""):
        return "restate"
    if not isinstance(value, str) or not _ACCOUNT.match(value):
        raise PolicyError("service_account is not a valid account name")
    return value


def _names_nfs(block: Any) -> bool:
    """A target (or its previous repository) still carries an NFS export to
    mount: ``{"nfs": {"server", "path"}}`` -- the transport removed in 28.10.
    An empty or null ``nfs`` names nothing."""
    return isinstance(block, dict) and block.get("nfs") not in (None, {})


def check_previous(
    target: Any, mount_point: str, repository: str
) -> Optional[Dict[str, Any]]:
    """The repository before an encrypted one (Pro+ backup_engine: restate
    cannot convert a repository, so encryption starts a new one and the old
    stays restorable): ``{"repository"}`` beside the current one under the
    same mount point, or None.  One that names an NFS export is refused."""
    previous = target.get("previous") if isinstance(target, dict) else None
    if previous in (None, {}):
        return None
    if _names_nfs(previous):
        raise NfsRemoved()
    if not isinstance(previous, dict) or not set(previous) <= {"repo_dir", "nfs"}:
        raise PolicyError("previous must have repo_dir only")
    repo_dir = previous.get("repo_dir")
    if not isinstance(repo_dir, str) or not _REPO_DIR.match(repo_dir):
        raise PolicyError("previous repo_dir must be a single directory name")
    where = posixpath.join(mount_point, repo_dir)
    if where == repository:
        raise PolicyError("previous repo_dir must differ from repo_dir")
    return {"repository": where}


def check_not_nfs(role: str, target: Any, proxy: Optional[Dict[str, Any]]) -> None:
    """Refuse a policy that still uses SysManage's NFS transport (28.10): a
    host target with an NFS export, with no restate-proxy, or told to capture
    some other way than through it; a storage target not on the proxy, or
    asked to export the repository over NFS."""
    host_on_nfs = role == "host" and (
        _names_nfs(target) or not proxy or proxy.get("capture") is False
    )
    storage_off_proxy = role == "storage" and (not proxy or not proxy.get("enabled"))
    if host_on_nfs or storage_off_proxy:
        raise NfsRemoved()


def check_policy(params: Any, **fs) -> Dict[str, Any]:
    """The whole ``backup_configure`` request, validated and normalized."""
    if not isinstance(params, dict):
        raise PolicyError("parameters must be an object")
    policy_id = check_uuid(params.get("policy_id"), "policy_id")
    role = params.get("role")
    # A list or object here raised TypeError (unhashable) out of the
    # validator instead of a refusal (28.2 fuzz).
    if not isinstance(role, str) or role not in ROLES:
        raise PolicyError("role must be host, storage or self")
    jobs = params.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise PolicyError("jobs must name at least one action")
    refused = sorted(set(jobs) - set(ROLES[role]))
    if refused:
        raise PolicyError(f"a {role} policy may not run: {', '.join(refused)}")
    target = params.get("target") or {}
    proxy = _check_proxy(
        role, target.get("proxy") if isinstance(target, dict) else None
    )
    mount_point, repository = check_target(role, params.get("target"), **fs)
    check_not_nfs(role, target, proxy)
    return {
        "policy_id": policy_id,
        "role": role,
        "mount_point": mount_point,
        "repository": repository,
        "client_address": check_address(target.get("client_address")),
        "service_account": check_account(target.get("service_account")),
        "previous": (
            check_previous(target, mount_point, repository) if role == "host" else None
        ),
        "jobs": {action: check_job(role, action, job) for action, job in jobs.items()},
        # restate-proxy (25.5): where a host reads its repository over HTTPS,
        # or the grants a storage host writes for one host.
        "proxy": proxy,
        # Off-site copies (27.3): the storage host's replicas, or None when
        # the server sent none (an older server).
        "replicas": _check_replicas(role, params.get("replicas")),
        # And the off-site copies a backed-up host may read (restore and
        # browse) when its own storage host is lost; None when not sent.
        "offsite": _check_offsite(role, params.get("offsite")),
        "encrypt_key": check_key(params.get("encrypt_key")),
        # The snapshot signer's public key (Pro+ 24.6): restores check it,
        # and the storage side's ``signatures`` listing.
        "trusted_key": (
            check_key(params.get("trusted_key"), "trusted_key")
            if role in CAPTURING_ROLES or "signatures" in jobs
            else None
        ),
        # Its post-quantum half (restate 5.4), sent only to an agent whose
        # restate checks both signatures (``dual_signatures``).
        "trusted_pq_key": (
            check_signing_key(params.get("trusted_pq_key"))
            if role in CAPTURING_ROLES or "signatures" in jobs
            else None
        ),
    }


def _check_proxy(role: str, proxy: Any) -> Optional[Dict[str, Any]]:
    """The restate-proxy part of a target, checked for this role."""
    # pylint: disable-next=import-outside-toplevel  # it imports PolicyError
    from src.sysmanage_agent.backup import proxy_access  # noqa: PLC0415

    if role == "host":
        return proxy_access.check_host_proxy(proxy)
    if role == "storage":
        return proxy_access.check_storage_proxy(proxy)
    return None


def _check_replicas(role: str, value: Any) -> Optional[List[Dict[str, Any]]]:
    """A storage policy's off-site replicas -- or the storage host's own
    backup's (``self``, 24.13: the server's backup is the one a lost site
    needs most); refused for any other role."""
    if value is None:
        return None
    if role not in ("storage", SELF):
        raise PolicyError("only a storage policy may have replicas")
    # pylint: disable-next=import-outside-toplevel  # it imports PolicyError
    from src.sysmanage_agent.backup import replicas  # noqa: PLC0415

    return replicas.check_replicas(value)


def _check_offsite(role: str, value: Any) -> Optional[List[Dict[str, Any]]]:
    """A host policy's off-site copies (backup.offsite); refused for any
    other role."""
    # pylint: disable-next=import-outside-toplevel  # it imports PolicyError
    from src.sysmanage_agent.backup import offsite  # noqa: PLC0415

    return offsite.check_offsite(role, value)
