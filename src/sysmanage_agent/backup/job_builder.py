# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Complete a validated policy into restate job files (server ROADMAP 24.2).

The server sends only the keys an operator chooses; the agent adds the ones
it must control itself -- which command runs, against which repository, and
where the result lands -- so the server can never point a root job at an
arbitrary path.
"""

import posixpath
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from src.sysmanage_agent.backup import agent_trust
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_paths

RESTORE_ACTION = "restore"
MAX_PATTERNS = 100
MAX_PATTERN = 512


def result_path(state_dir: str, policy_id: str, action: str) -> str:
    return posixpath.join(state_dir, "backup", f"{policy_id}.{action}.result.json")


def progress_path(state_dir: str, policy_id: str, action: str) -> str:
    return posixpath.join(state_dir, "backup", f"{policy_id}.{action}.progress.ndjson")


def restore_root(state_dir: str, run_id: str) -> str:
    return posixpath.join(state_dir, "restore", run_id)


def _reports(state_dir: str, policy_id: str, action: str, group: str) -> Dict[str, Any]:
    return {
        "result": result_path(state_dir, policy_id, action),
        "progress": progress_path(state_dir, policy_id, action),
        "report_group": group,
    }


RULES_DIR = restate_paths.etc("rules.d")
# The policy's jobs that walk the host's files (its rules apply to them).
WALKS = ("capture", "estimate")
# Keys that become the policy's rules file, never job keys.
_PATH_RULE_KEYS = ("keep_paths", "skip_paths")
NOT_AN_OBJECT = "parameters must be an object"


def rules_path(policy_id: str) -> str:
    """The policy's own rules file: root-owned, under /etc/restate."""
    return posixpath.join(RULES_DIR, f"{policy_id}.rules")


def network_rules_path(policy_id: str) -> str:
    """The policy's network-mount rules file (see network_mounts): the
    host's network and automount points, refreshed before each capture."""
    return posixpath.join(RULES_DIR, f"{policy_id}.netmounts.rules")


def self_rules_path(policy_id: str) -> str:
    """The storage host's own backup's rules file (24.13, see self_backup):
    the backups, the data pools and rebuildable caches, left out."""
    return posixpath.join(RULES_DIR, f"{policy_id}.self.rules")


# SQLite's scratch files beside a database: the rollback journal, the
# write-ahead log and its index.  They appear and vanish while the agent
# writes, so a capture that met one mid-read was incomplete (mail, 2026-11-12).
SCRATCH_SUFFIXES = ("-journal", "-wal", "-shm")


def agent_scratch(database_path: Optional[str]) -> List[str]:
    """The agent's own database's scratch files, left out of every capture
    (the database itself is kept)."""
    if not database_path or not database_path.startswith("/"):
        return []
    return [database_path + suffix for suffix in SCRATCH_SUFFIXES]


def policy_rules(policy: Dict[str, Any], scratch: Sequence[str] = ()) -> Optional[str]:
    """The rules file for the operator's paths and the agent's own scratch
    files, or None when there are none.

    ``keep_paths`` are ``state`` (kept even where the built-in rules leave
    them out, e.g. ~/Downloads), ``skip_paths`` are ``expendable`` (left
    out, as restate treats caches).  restate's LAST matching rule wins, so
    the skips come after the keeps: a path matching both is left out.  The
    agent's ``scratch`` comes last of all, so no keep brings it back.
    """
    capture = policy["jobs"].get("capture") or {}
    keep = capture.get("keep_paths") or []
    skip = capture.get("skip_paths") or []
    if not set(policy["jobs"]) & set(WALKS):
        scratch = ()  # the storage side walks nothing of this host
    if not keep and not skip and not scratch:
        return None
    lines = ["# Written by sysmanage-agent from the backup policy; replaced on"]
    lines.append("# every configure.  Later rules win: leave-outs follow keeps.")
    lines += [f"state {pattern}" for pattern in keep]
    lines += [f"expendable {pattern}" for pattern in skip]
    if scratch:
        lines.append("# The agent's own database's scratch files.")
        lines += [f"expendable {path}" for path in scratch]
    return "\n".join(lines) + "\n"


def record_path(state_dir: str, policy_id: str) -> str:
    """The repository-state record shared by ``check`` and ``prune``.

    restate's ``check --record`` reports each change once, then records what
    it saw; ``prune`` must use the SAME record or its own removals read as
    tampering on the next check (restate 2.0).  Agent-chosen, like result.
    """
    return posixpath.join(state_dir, "backup", f"{policy_id}.record")


# The storage host (the NAS) holds no private key, so restate can only prune
# whole packs and check metadata there (restate 2.0): forced, never left to
# the server, so a keyless repository is never asked for what needs the key.
# Signatures listed on the storage host (its job runs restate ``snapshots``).
SIGNATURES_ACTION = "signatures"
_KEYLESS_STORAGE = {
    "prune": {"whole_packs": True},
    "check": {"metadata_only": True, "read_all": False},
    # repack rewrites packs, so it shares the record like prune: its own
    # removals must not read as tampering on the next check.
    "repack": {},
}


def build_jobs(
    policy: Dict[str, Any],
    *,
    state_dir: str,
    group: str,
    key_installed: bool,
    can_create: bool = False,
    network_rules: bool = False,
    include_mounts: Optional[List[str]] = None,
    scratch: Sequence[str] = (),
) -> Dict[str, Dict[str, Any]]:
    """``{action: full job}`` for every restate action in the policy.

    ``seal`` is not a restate job (the agent snapshots the NAS's dataset
    itself), so it is left out here.  ``can_create``: this restate takes the
    capture key ``create`` (a capture through restate-proxy drops it: the
    storage host's prepare makes the repository).  ``network_rules``: the agent's network-mount
    rules file is installed, and the walks (capture, estimate) read it.
    ``scratch``: the agent's own scratch files, in the policy's rules file.
    ``include_mounts``: the network mounts an operator's keep path leads
    into, which a restate that skips network mounts walks all the same
    (``include_mount``).  A status job takes none: restate walks what the
    snapshot's capture recorded, and the key would replace it.
    """
    mounts = v.check_mount_points(list(include_mounts or []))
    jobs = {}
    for action, keys in policy["jobs"].items():
        if action == "seal":
            continue
        job = _action_keys(policy, action, keys, network_rules, scratch)
        if mounts and action in WALKS:
            job["include_mount"] = list(mounts)
        job.update(_extra_keys(policy, action, state_dir, key_installed, can_create))
        job.update(_reports(state_dir, policy["policy_id"], action, group))
        jobs[action] = job
    return jobs


def _extra_keys(
    policy: Dict[str, Any],
    action: str,
    state_dir: str,
    key_installed: bool,
    can_create: bool,
) -> Dict[str, Any]:
    """What one action adds to the server's keys and its rules files."""
    if action == "capture":
        return _capture_keys(policy, key_installed, can_create)
    if action == SIGNATURES_ACTION:
        return _signatures_keys(policy)
    if action in _KEYLESS_STORAGE:
        return dict(
            _KEYLESS_STORAGE[action], record=record_path(state_dir, policy["policy_id"])
        )
    if action == "protect":
        # After each capture, on the storage host: finished packs and
        # snapshots become root's, read-only and (Linux) immutable, the
        # directories writable by the hosts' (mapped) group and
        # append-only (never sticky) -- hosts append only.
        return {"group": policy.get("service_account") or "restate"}
    return {}


def _action_keys(
    policy: Dict[str, Any],
    action: str,
    keys: Dict[str, Any],
    network_rules: bool = False,
    scratch: Sequence[str] = (),
) -> Dict[str, Any]:
    """The server's keys for ``action``, its rules files and repository.

    The network-mount rules come BEFORE the operator's: restate's last match
    wins, so an operator's keep inside a share still decides (and the agent
    leaves an opted-in share out of the network file in the first place)."""
    job = {key: value for key, value in keys.items() if key not in _PATH_RULE_KEYS}
    if action in WALKS:
        files = [network_rules_path(policy["policy_id"])] if network_rules else []
        if policy_rules(policy, scratch):
            files.append(rules_path(policy["policy_id"]))
        if policy.get("role") == v.SELF:
            # Last, so it wins: no operator keep brings the backups back in.
            files.append(self_rules_path(policy["policy_id"]))
        if files:
            job["rules"] = list(job.get("rules") or []) + files
    job["command"] = action
    if action != "estimate":  # estimate reads the live host, no repository
        job["repository"] = policy["repository"]
    return job


def _signatures_keys(policy: Dict[str, Any]) -> Dict[str, Any]:
    """The storage side's listing is restate ``snapshots``, checked against
    the signer's key when the policy has one.  It refuses nothing: restate
    only reports which key, if any, signed each snapshot."""
    extra: Dict[str, Any] = {"command": "snapshots"}
    if policy.get("trusted_key"):
        extra["trusted_key"] = [contract.trusted_key_path(policy["policy_id"])]
        if policy.get("trusted_pq_key"):
            # restate 5.4: index.sig.pq checked against the post-quantum key.
            extra["trusted_key"].append(
                contract.trusted_pq_key_path(policy["policy_id"])
            )
    return extra


def _capture_keys(
    policy: Dict[str, Any], key_installed: bool, can_create: bool
) -> Dict[str, Any]:
    """What only a capture gets: the encryption key and ``create``."""
    extra: Dict[str, Any] = {}
    if key_installed:
        extra["encrypt_to"] = contract.key_path(policy["policy_id"])
    if can_create:
        extra["create"] = True
    return extra


def _patterns(value: Any, what: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_PATTERNS:
        raise v.PolicyError(f"{what} must be a list of at most {MAX_PATTERNS}")
    for pattern in value:
        if (
            not isinstance(pattern, str)
            or not pattern
            or len(pattern) > MAX_PATTERN
            or any(ch in pattern for ch in "\n\r\x00")
        ):
            raise v.PolicyError(f"{what} patterns must be single-line text")
    return value


_WILDCARDS = set("*?[")


def _in_place_includes(include: List[str]) -> List[str]:
    """An in-place restore names what it replaces: at least one pattern, each
    an absolute path whose first component is literal -- ``/etc/nginx`` or
    ``/home/*/.config``, never ``/``, ``/*`` or ``**/x``.  Putting a whole
    host back over itself is a rebuild (24.9, Enterprise), not a file
    restore."""
    if not include:
        raise v.PolicyError("a restore into place needs at least one path")
    for pattern in include:
        first = pattern.lstrip("/").split("/", 1)[0]
        if not pattern.startswith("/") or not first or _WILDCARDS & set(first):
            raise v.PolicyError(
                f"a restore into place needs specific paths, not {pattern!r}"
            )
    return include


def _restore_flags(params: Dict[str, Any]) -> Tuple[bool, bool, bool, bool]:
    """``dry_run``, ``allow_unverified``, ``in_place`` and ``packages``,
    each a real boolean, and a package restore only in place."""
    dry_run = params.get("dry_run", True)
    allow_unverified = params.get("allow_unverified", False)
    in_place = params.get("in_place", False)
    packages = params.get("packages", False)
    if not all(
        isinstance(x, bool) for x in (dry_run, allow_unverified, in_place, packages)
    ):
        raise v.PolicyError(
            "dry_run, allow_unverified, in_place and packages must be true or false"
        )
    if packages and not dry_run and not in_place:
        # restate installs the packages onto the running system: a staging
        # directory cannot receive them (Pro+ 24.6).
        raise v.PolicyError("a package restore runs on this host itself: in place only")
    return dry_run, allow_unverified, in_place, packages


def _restore_paths(
    params: Dict[str, Any], in_place: bool, state_dir: str
) -> Dict[str, List[str]]:
    """The restore's ``include`` / ``exclude`` keys (only those that are set);
    in place, specific paths only and the agent's own state and trust
    configuration (agent_trust) left out."""
    include = _patterns(params.get("include"), "include")
    exclude = _patterns(params.get("exclude"), "exclude")
    if in_place:
        include = _in_place_includes(include)
        exclude = exclude + [state_dir.rstrip("/") or "/"]
        exclude += agent_trust.restore_excludes()
    out: Dict[str, List[str]] = {}
    if include:
        out["include"] = include
    if exclude:
        out["exclude"] = exclude
    return out


def build_restore_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    trusted_key: Union[None, str, List[str]] = None,
    can_plan: bool = False,
    decrypt_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """A restore job, into a staging directory the AGENT chooses or, with
    ``in_place``, over the host's own files.

    A preview (``dry_run``) becomes restate's ``plan`` when this restate
    takes it: the plan comes from the snapshot's index and the host's files,
    reading no pack, so it takes seconds; ``dry_run`` reads (and checks)
    every byte of the snapshot first.

    The server never chooses the root: it is ``<state>/restore/<run_id>``,
    or ``/`` for ``in_place`` (24.9).  In place, restate writes each file
    beside its destination, checks it against the snapshot's digest and
    renames it over the old one, never following a symbolic link, and
    ``check_first`` refuses a damaged snapshot before anything is written;
    the paths must be specific (``_in_place_includes``) and the agent's own
    state directory is always left out, so a restore cannot put back an old
    copy of the agent's database and host token, and so is its trust
    configuration (settings, pins, sudo and helper rules: agent_trust).  Unsigned snapshots are
    restored only when the server explicitly allows it.
    """
    if not isinstance(params, dict):
        raise v.PolicyError(NOT_AN_OBJECT)
    run_id = v.check_uuid(params.get("run_id"), "run_id")
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    dry_run, allow_unverified, in_place, packages = _restore_flags(params)
    job: Dict[str, Any] = {
        "command": RESTORE_ACTION,
        "repository": repository,
        "restore_root": "/" if in_place else restore_root(state_dir, run_id),
        "dry_run": dry_run,
        "check_first": True,
    }
    if dry_run and can_plan:
        job["plan"] = True
        del job["dry_run"], job["check_first"]  # both read the packs
    if packages:
        # The snapshot's repositories, keys and packages at their versions
        # first -- and what it did not have removed -- then the files; a
        # preview's result carries the script (``packages.script``).
        job["packages"] = True
    if params.get("snapshot"):
        job["snapshot"] = v.check_snapshot(params["snapshot"])
    job.update(_restore_paths(params, in_place, state_dir))
    # Both may be given: the signer's key checks a signed snapshot (refused,
    # exit 4, when the signature is bad or someone else's), and the server
    # allows an UNSIGNED one only when the operator acknowledged it.
    if trusted_key:
        # Every installed signer key: the OpenPGP one and, from restate 5.4,
        # the post-quantum one -- each signature against the key of its kind.
        job["trusted_key"] = (
            list(trusted_key) if isinstance(trusted_key, list) else [trusted_key]
        )
    if allow_unverified:
        job["allow_unverified"] = True
    if decrypt_with:
        job["decrypt_with"] = list(decrypt_with)  # this run's key files
    job.update(_reports(state_dir, policy_id, RESTORE_ACTION, group))
    return job


LIST_ACTION = "list"
STATUS_ACTION = "status"
MAX_PATH = 4096


def _browse_path(value: Any) -> str:
    """An absolute, normalized path inside a snapshot (default ``/``)."""
    if value in (None, ""):
        return "/"
    if (
        not isinstance(value, str)
        or len(value) > MAX_PATH
        or not value.startswith("/")
        or posixpath.normpath(value) not in (value, value.rstrip("/"))
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise v.PolicyError("path must be an absolute, normalized path")
    return posixpath.normpath(value)


def build_list_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    decrypt_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Browse one directory of a snapshot from its index alone (restate
    ``list``, 2.1.0.4+): no pack is read, so it takes seconds."""
    if not isinstance(params, dict):
        raise v.PolicyError(NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    name = v.check_snapshot(params.get("snapshot"))
    job = {
        "command": LIST_ACTION,
        "snapshot": f"{repository}::{name}",
        "path": _browse_path(params.get("path")),
    }
    if decrypt_with:
        job["decrypt_with"] = list(decrypt_with)
    job.update(_reports(state_dir, policy_id, LIST_ACTION, group))
    return job


def build_status_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    decrypt_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """What changed on this host since a snapshot (restate ``status`` as a
    job, 2.1.0.4+), the newest unless one is named.

    No classification keys: restate 2.2.0.2+ classifies the live tree by the
    rules the snapshot's capture recorded (``capture_rules`` in the result),
    and a ``rules`` key would REPLACE them.  2.2.0.1 refused ``rules`` in a
    status job outright; a snapshot from before 2.2.0.2 recorded no rules,
    so its status also lists what that capture left out (lab 2026-10-24).
    """
    if not isinstance(params, dict):
        raise v.PolicyError(NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    job: Dict[str, Any] = {"command": STATUS_ACTION, "root": "/"}
    if params.get("snapshot"):
        job["snapshot"] = f"{repository}::{v.check_snapshot(params['snapshot'])}"
    else:
        job["repository"] = repository
    if decrypt_with:
        job["decrypt_with"] = list(decrypt_with)
    job.update(_reports(state_dir, policy_id, STATUS_ACTION, group))
    return job


DIFF_ACTION = "diff"


def build_diff_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    decrypt_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Two snapshots of the host's current repository compared, by package
    too (restate ``diff --packages`` as a job): the Pro+ drift timeline
    (24.7).  ``to`` defaults to the newest and ``from`` to the snapshot
    before it.  Read from the indexes; the result holds the first 1000
    changes and package changes, and the job exits 1 when they differ.  No
    ``trusted_key``: it would refuse every unsigned snapshot, and a diff
    restores nothing."""
    if not isinstance(params, dict):
        raise v.PolicyError(NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    job: Dict[str, Any] = {
        "command": DIFF_ACTION,
        "repository": repository,
        "packages": True,
    }
    for end in ("from", "to"):
        if params.get(end):
            job[end] = v.check_snapshot(params[end])
    if decrypt_with:
        job["decrypt_with"] = list(decrypt_with)
    job.update(_reports(state_dir, policy_id, DIFF_ACTION, group))
    return job


# Scheduled verification (Pro+ 24.6): restate ``check --read-all`` run on the
# backed-up HOST -- an encrypted repository can only be read with its secret
# keys, which the storage host never holds and the host receives for one job
# at a time.  Read-only (restate takes the shared readers lock), so it runs
# beside captures; it reads every pack through the host's mount.
VERIFY_ACTION = "verify"


def build_verify_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    decrypt_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """A full-read check of the host's current repository: a test restore
    that writes nothing."""
    if not isinstance(params, dict):
        raise v.PolicyError(NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    job: Dict[str, Any] = {
        "command": "check",
        "repository": repository,
        "read_all": True,
    }
    if decrypt_with:
        job["decrypt_with"] = list(decrypt_with)
    job.update(_reports(state_dir, policy_id, VERIFY_ACTION, group))
    return job


# Read-only host jobs written fresh from each request, by action: the
# restate command each runs (a verification is ``check``) and its builder.
BROWSE_JOBS = {
    LIST_ACTION: (LIST_ACTION, build_list_job),
    STATUS_ACTION: (STATUS_ACTION, build_status_job),
    VERIFY_ACTION: ("check", build_verify_job),
    DIFF_ACTION: (DIFF_ACTION, build_diff_job),
}
