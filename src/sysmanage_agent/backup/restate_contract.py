# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The restate contract, in ONE place (server ROADMAP Phase 24).

Everything that depends on how restate itself behaves lives here and nowhere
else: where job files go, how a job file is written, what the feature probe
must say, what the result and progress files look like, and how exit codes
map to statuses.  restate is a separate project with its own releases, so a
change on its side is a change to this file only.

The contract was agreed with the restate project on 2026-10-20 for restate
2.0.0.0:

* ``restate features --json`` prints one JSON object: ``version``,
  ``job_keys`` (every key a job file may use), ``commands``, ``options``,
  ``hooks`` (the hooks present on this host).
* A job file is ``/etc/restate/jobs.d/<name>.conf``: one ``key = value`` per
  line, ``#`` comments, repeatable keys repeated.  It must be root-owned and
  not group- or world-writable; restate refuses an unknown key, a duplicated
  scalar or a bad value (exit 2).
* ``restate-job@.service`` runs ``/usr/sbin/restate run
  /etc/restate/jobs.d/%i.conf``.
* The result is one JSON object written atomically to the job's ``result``
  path; progress is NDJSON appended to the ``progress`` path.  restate runs with
  umask 077, so both are 0600 root unless ``report_group`` names a group --
  which is why every job names the agent's own group.
"""

import json
import os
import platform
import posixpath
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from src.sysmanage_agent.backup import restate_paths
from src.sysmanage_agent.backup import system_packages

# /etc/restate on Unix, %ProgramData%\restate on Windows (restate_paths).
JOBS_DIR = restate_paths.etc("jobs.d")
KEYS_DIR = restate_paths.etc("keys")
UNIT_TEMPLATE = "restate-job@.service"
# Where a package or a local install puts the unit (any one will do).  A
# source build's ``make install`` uses /usr/local/lib/systemd/system, which
# systemd also loads from.
UNIT_DIRS = (
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
)

MIN_MAJOR = 2
RESULT_SCHEMA = 1

# Exit status -> result status (restate's own words, the server's too).
EXIT_STATUS = {
    0: "ok",
    1: "different",
    2: "failed",
    3: "incomplete",
    4: "untrusted",
    5: "busy",
}

# Every key the agent may render, by kind.  The probe's ``job_keys`` must
# list each one a job actually uses, or that restate is too old for it.
BOOL_KEYS = frozenset(
    {
        "all",
        "create",
        "baseline_content",
        "quiesce",
        "one_file_system",
        "append_only",
        "read_all",
        "metadata_only",
        "record",
        "whole_packs",
        "dry_run",
        "plan",
        "check_first",
        "allow_unverified",
        "syslog",
        "keep_network",
        "rewrap",
    }
)
INT_KEYS = frozenset(
    {"keep_last", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly"}
)
LIST_KEYS = frozenset(
    {
        "rules",
        "quiesce_with",
        "hook_option",
        "include",
        "exclude",
        "trusted_key",
        "include_mount",
    }
)
SCALAR_KEYS = frozenset(
    {
        "command",
        "repository",
        "snapshot",
        "copy_to",
        "restore_root",
        "tmpdir",
        "encrypt_to",
        "result",
        "progress",
        "report_group",
        "sign_with",
    }
)


def job_name(policy_id: str, action: str) -> str:
    """``<policy uuid>.<action>``: the unit instance and the job file stem."""
    return f"{policy_id}.{action}"


def job_path(policy_id: str, action: str) -> str:
    return posixpath.join(JOBS_DIR, job_name(policy_id, action) + ".conf")


def key_path(policy_id: str) -> str:
    return posixpath.join(KEYS_DIR, policy_id + ".asc")


def trusted_key_path(policy_id: str) -> str:
    """The snapshot signer's PUBLIC key: restores check signatures with it."""
    return posixpath.join(KEYS_DIR, policy_id + ".trusted.asc")


def trusted_pq_key_path(policy_id: str) -> str:
    """The signer's post-quantum PUBLIC key (restate 5.4 dual signatures):
    restores check a snapshot's index.sig.pq with it, beside the OpenPGP one."""
    return posixpath.join(KEYS_DIR, policy_id + ".trusted.pq.pub")


def unit_name(policy_id: str, action: str) -> str:
    return f"restate-job@{job_name(policy_id, action)}.service"


def unit_installed(exists=os.path.exists) -> bool:
    return any(exists(posixpath.join(d, UNIT_TEMPLATE)) for d in UNIT_DIRS)


# ---------------------------------------------------------------------------
# feature probe
# ---------------------------------------------------------------------------


def parse_features(stdout: str) -> Optional[Dict[str, Any]]:
    """The probe's JSON object, or None when it is not one."""
    try:
        data = json.loads(stdout or "")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _major(version: Any) -> int:
    try:
        return int(str(version).split(".", 1)[0])
    except ValueError:
        return 0


def features_usable(features: Optional[Dict[str, Any]]) -> bool:
    """A restate this agent can drive: major >= 2 and it lists its job keys."""
    if not features:
        return False
    keys = features.get("job_keys")
    return _major(features.get("version")) >= MIN_MAJOR and isinstance(keys, list)


# Keys sent only when this restate lists them in ``job_keys`` -- newer than
# the 2.0 contract, so an older restate still gets every job it can run.
# ``create``: a capture makes its own repository when the directory is
# missing or empty (and refuses a non-empty one that is not a repository).
# ``plan``: a restore preview worked out from the snapshot's index alone,
# reading no pack -- seconds, where ``dry_run`` reads the whole snapshot.
# ``keep_yearly`` (2.2.0.12): a storage host whose restate lacks it is refused
# the policy (``tool_outdated``), never given a prune without the yearly rule.
# ``include_mount`` (after 2.2.0.14): a network mount an operator's keep path
# leads into, walked by a restate that otherwise skips network mounts.
# ``hook_option`` (3.0.0.0): a hook's setting for one capture
# (``postgresql.stop=never``); without it the hook runs on its own file's
# settings, so the agent leaves it out for an older restate (backup_operations).
# ``keep_snapshot`` (3.4.0.0): legal hold -- a prune keeps the named
# snapshots too; the server places a hold only where the storage host's
# restate lists it (``storage_abilities``), and an older restate refuses the
# key outright rather than pruning a held snapshot.
# ``keep_network`` (4.1.0.2): a restore onto another host keeps that host's
# network settings itself; without it they are left out by name (transfer).
GATED_KEYS = frozenset(
    {
        "create",
        "plan",
        "keep_yearly",
        "include_mount",
        "hook_option",
        "keep_snapshot",
        "keep_network",
        # rekey's ``rewrap``: rendered only when the restate reports
        # ``rekey_rewrap`` (rewraps(); rekey.build_rekey_job).
        "rewrap",
    }
)


def supports(features: Optional[Dict[str, Any]], key: str) -> bool:
    """Whether this restate lists ``key`` among its job keys."""
    return key in set((features or {}).get("job_keys") or [])


# ``keep_network`` (restate 4.1.0.2): a restore leaves out the image's
# network settings -- netplan, NetworkManager, systemd-networkd, ifupdown and
# /etc/sysconfig on Linux, SystemConfiguration on macOS -- so the machine
# keeps its own.  restate knows no BSD's (they live in rc.conf, with the rest
# of the system's settings).
KEEP_NETWORK_SYSTEMS = frozenset({"Linux", "Darwin"})


def keeps_network(
    features: Optional[Dict[str, Any]], system: Optional[str] = None
) -> bool:
    """Whether this restate's ``keep_network`` keeps this system's network."""
    system = system if system is not None else platform.system()
    return system in KEEP_NETWORK_SYSTEMS and supports(features, "keep_network")


def supports_command(features: Optional[Dict[str, Any]], command: str) -> bool:
    """Whether this restate has ``command`` (``repack`` arrived in 2.0.0.8)."""
    return command in set((features or {}).get("commands") or [])


# Storage actions that need a newer restate than the 2.0 contract (repack
# 2.0.0.8, protect 2.1.0.1): their job file is installed only when
# ``restate features`` lists the command.
GATED_COMMANDS = frozenset({"repack", "protect"})


def supports_job_command(features: Optional[Dict[str, Any]], command: str) -> bool:
    """Whether this restate runs ``command`` from a job file (2.1.0.4 lists
    them as ``job_commands``: ``list``, and ``status`` -- which existed
    before only as a command line)."""
    return command in set((features or {}).get("job_commands") or [])


def _job_abilities(features: Optional[Dict[str, Any]]) -> List[str]:
    """The abilities ``host_abilities`` reads from restate's job contract
    (commands, result members and keys), in its order."""
    found = [c for c in ("list", "status") if supports_job_command(features, c)]
    if "capture.cache" in set((features or {}).get("result_members") or []):
        found.append("cache")
    if "decrypt_with" in set((features or {}).get("job_keys") or []):
        # restate takes a secret key for one job: an encrypted repository
        # can be restored, browsed and compared (Pro+ backup_engine, S4).
        found.append("decrypt")
    if supports_job_command(features, "check"):
        # A full-read check can run here (Pro+ scheduled verification).
        found.append("verify")
    if supports_job_command(features, "diff") and supports(features, "from"):
        # Two snapshots compared, by package too (Pro+ drift timeline, 24.7).
        found.append("diff")
    if supports(features, "packages"):
        # A restore puts the snapshot's packages back first (Pro+ 24.6).
        found.append("packages")
    return found


def host_abilities(features: Optional[Dict[str, Any]]) -> List[str]:
    """What a backed-up host's restate can do beyond the 2.0 contract that
    the server offers in the UI: browse a snapshot, show what changed, and
    report its write cache."""
    found = _job_abilities(features)
    if supports(features, "hook_option"):
        # A hook's setting for one capture (restate 3.0.0.0): the server's own
        # policy keeps its PostgreSQL running (25.9).  Reported by this agent
        # only, so the server never sends the key to one that would refuse it.
        found.append("hook_option")
    if reads_remote(features):
        # Reads a repository through restate-proxy (restate 3.1.0.0, 25.5):
        # the server then sends the proxy's address, and this agent makes
        # its own token for it.
        found.append(REMOTE_ABILITY)
        # ...and so an off-site copy of its repository, on another storage
        # host, when its own is lost (27.3): restore and browse take
        # ``offsite``.
        found.append(OFFSITE_READ)
    if captures_remote(features):
        # Captures through it too (restate 3.2.0.0): the only way a host
        # backs up (28.10).
        found.append(REMOTE_CAPTURE)
    if seals_post_quantum(features):
        # restate 5.1: captures seal to an ML-KEM-1024 + X448 key, and this
        # agent takes one (job_validation, key_files); the server's Pro+
        # engine makes such keys only for hosts that say so.
        found.append(POST_QUANTUM_KEYS)
    if verifies_dual(features):
        # restate 5.4: checks index.sig.pq too, so the server sends the
        # signer's post-quantum public key beside the OpenPGP one.
        found.append(DUAL_SIGNATURES)
        # ...and this agent can store that key (its root helper takes
        # <policy>.trusted.pq.pub in /etc/restate/keys): the server sends the
        # key only then.  Agents before 3.16.1.52 refused the file, and every
        # configure with it failed (production, 2026-12-27).
        found.append(TRUSTED_PQ_FILE)
    if rekeys(features) and rekeys_protected(features):
        # restate 5.5: a rekey through the proxy signs again each index it
        # rewrites (``sign_with``), so the server may offer the rekey -- and
        # 6.0 counts a file the proxy staged (202) for the storage host to
        # put in place, where an older client took it for an error.
        found.append(REKEY)
        if rewraps(features):
            # restate 6.0.0.15: ``rekey --rewrap`` also moves files sealed
            # to another post-quantum key (the header reopened with the old
            # secret, the data untouched): the server may then switch a
            # post-quantum repository onto a tenant's own key in place.
            found.append(REKEY_REWRAP)
    found.extend(package_coverage(features))
    return found


DUAL_SIGNATURES = "dual_signatures"
TRUSTED_PQ_FILE = "trusted_pq_file"
REKEY = "rekey"
REKEY_UNDO = "rekey_undo"


def verifies_dual(features: Optional[Dict[str, Any]]) -> bool:
    """restate 5.4: signs and checks a snapshot with one OpenPGP and one
    post-quantum key at once (``signatures.dual``)."""
    signatures = (features or {}).get("signatures")
    return isinstance(signatures, dict) and signatures.get("dual") is True


def rekeys(features: Optional[Dict[str, Any]]) -> bool:
    """restate 5.5: ``rekey`` as a job that signs again what it rewrites
    (``encryption.rekey_resign``).  Earlier rekeys left every signature made
    before them broken, so the server never asks one of them."""
    encryption = (features or {}).get("encryption")
    return (
        isinstance(encryption, dict)
        and encryption.get("rekey_resign") is True
        and supports_job_command(features, "rekey")
        and supports(features, "sign_with")
    )


REKEY_REWRAP = "rekey_rewrap"
# restate-proxy ``--features`` (6.0.0.15): its rekey session takes a header
# rewrapped from one post-quantum key to another.  A client facing an older
# proxy refuses before changing anything (exit 2).
PROXY_REKEY_REWRAP = "proxy_rekey_rewrap"


def rewraps(features: Optional[Dict[str, Any]]) -> bool:
    """restate 6.0.0.15: ``rekey --rewrap`` (``"rekey_rewrap": true``) moves
    files sealed to any keys other than the target set, post-quantum ones
    included, with the old secret given in ``decrypt_with``."""
    return rekeys(features) and (features or {}).get(REKEY_REWRAP) is True


def _rekey_rewrap_storage(features: Optional[Dict[str, Any]]) -> bool:
    """The storage host takes a rewrap: its restate and its restate-proxy
    both say so, on top of everything a rekey through it needs."""
    return (
        _rekey_undo(features)
        and rewraps(features)
        and (features or {}).get(PROXY_REKEY_REWRAP) is True
    )


POST_QUANTUM_KEYS = "post_quantum_keys"


def seals_post_quantum(features: Optional[Dict[str, Any]]) -> bool:
    """restate seals to (and reads with) its own post-quantum keys: its
    features name the scheme (``encryption.post_quantum``, restate 5.1)."""
    encryption = (features or {}).get("encryption")
    return isinstance(encryption, dict) and bool(encryption.get("post_quantum"))


REINSTALL = "reinstall"
PACKAGE_LIST = "package_list"


_DETECT = object()


def package_coverage(
    features: Optional[Dict[str, Any]], manager: Any = _DETECT
) -> List[str]:
    """``reinstall`` when a restore reinstalls this host's own packages,
    ``package_list`` when restate only lists them (the build sheet's manual
    step), nothing when this restate does not say
    (``restore_package_managers``, restate 3.5.0.4): the server shows the
    host's backup as full or files plus a package list from what restate
    itself does, not from the OS's name."""
    if not isinstance((features or {}).get("restore_package_managers"), list):
        return []
    if manager is _DETECT:
        manager = system_packages.system_manager()
    managers = set(features["restore_package_managers"])
    return [REINSTALL if manager and manager in managers else PACKAGE_LIST]


REMOTE_ABILITY = "remote_repository"
REMOTE_CAPTURE = "remote_capture"
OFFSITE_READ = "offsite_read"


def reads_remote(features: Optional[Dict[str, Any]]) -> bool:
    """restate reads a repository at an https:// URL, with a token file --
    and can run curl, which it does that with.  restate looks for curl in
    fixed places, not on PATH (``programs`` in its features says whether it
    found it): a NetBSD host with pkgsrc's /usr/pkg/bin/curl and an older
    restate said it could, then failed every run (lab, 2026-11-10)."""
    programs = (features or {}).get("programs")
    has_curl = not isinstance(programs, dict) or programs.get("curl") is not False
    return (
        bool((features or {}).get(REMOTE_ABILITY))
        and supports(features, "repository_token_file")
        and has_curl
    )


def can_encrypt(features: Optional[Dict[str, Any]]) -> bool:
    """restate finds gpg, which ``--encrypt-to`` runs.  It looks in fixed
    places (``programs`` in its features); an older restate that does not
    say is taken at its word."""
    programs = (features or {}).get("programs")
    return not isinstance(programs, dict) or programs.get("gpg") is not False


def captures_remote(features: Optional[Dict[str, Any]]) -> bool:
    """restate also captures into a repository at an https:// URL."""
    return reads_remote(features) and bool((features or {}).get(REMOTE_CAPTURE))


def storage_abilities(features: Optional[Dict[str, Any]]) -> List[str]:
    """What the storage host's restate can do that the server must know
    before offering it: ``keep_yearly`` (restate 2.2.0.12), since a policy
    may keep yearly snapshots only where the prune that honors it runs, and
    ``sign`` (the ``sign`` job command with ``sign_with``), since snapshots
    are signed on the storage host, between the capture and protect, and
    ``signatures``: this agent lists them there, checked against the
    signer's key, so the server learns them from the trusted side; and
    ``proxy_bandwidth``, the proxy reads bandwidth lines in a grant; and
    ``replica_copy``, it copies snapshots into another storage host's
    repository through that host's restate-proxy (``copies_remote``)."""
    checks = (
        ("keep_yearly", lambda f: supports(f, "keep_yearly")),
        ("keep_snapshot", _keeps_snapshots),
        (
            "sign",
            lambda f: supports_job_command(f, "sign") and supports(f, "sign_with"),
        ),
        ("signatures", lambda f: supports(f, "trusted_key")),
        ("proxy_bandwidth", _proxy_bandwidth),
        # Off-site copies (27.3): the server sends this host its replicas
        # and asks it to copy snapshots into them only then.
        (REPLICA_COPY, copies_remote),
        (PROXY_POST_QUANTUM, _proxy_post_quantum),
        (POST_QUANTUM_KEYS, _post_quantum_keys),
        # Dual signatures (restate 5.4): its restate signs with both keys at
        # once AND its restate-proxy serves index.sig.pq -- an older proxy
        # refuses the file, so no snapshot is dual-signed before both are.
        (DUAL_SIGNATURES, _dual_signatures),
        # This agent stores the signer's post-quantum public key there (see
        # host_abilities): the server sends it to the storage host only then.
        (TRUSTED_PQ_FILE, _dual_signatures),
        # Rekey (restate 5.5): its proxy takes the re-signed indexes of a
        # rekey session, and its restate drops the undo journal as a job.
        (REKEY_UNDO, _rekey_undo),
        # Clone to a VM (27.2): an autoinstall seed that reads one snapshot
        # through the proxy, with a grant for that one restore.
        (CLONE_VM, clone_ready),
        # Backups of hosts that are gone (28.24, restate 5.6.0.0): every
        # repository under a path listed (``repos``), and one removed whole
        # once its identity is confirmed (``destroy``).
        (REPO_LIST, lambda f: (f or {}).get("repos") is True),
        (REPO_DESTROY, lambda f: (f or {}).get("destroy") is True),
        # restate 6.0.0.10: a rekey run here rewrites the stale .sum of each
        # pack an older rekey moved (``rekey_sums``), and a copy from a
        # rekeyed repository brings an older copy across (``copy_rewrap``).
        (REKEY_SUMS, repairs_sums),
        (COPY_REWRAP, copies_rewrapped),
        # restate 6.0.0.15: its restate and its proxy take ``rekey
        # --rewrap`` (one post-quantum key to another): a repository, or an
        # off-site copy of one, moves onto a tenant's own key in place.
        (REKEY_REWRAP, _rekey_rewrap_storage),
        # The tenant's key host (28.5): a grant for its one read, with the
        # keys a transfer's grant uses.
        (KEY_HOST_GRANT, grants_key_host),
    )
    return [name for name, check in checks if check(features)]


KEY_HOST_GRANT = "key_host_grant"
_KEY_HOST_GRANT_KEYS = frozenset({"snapshot", "once", "expires"})


def grants_key_host(features: Optional[Dict[str, Any]]) -> bool:
    """This storage host's restate-proxy grants one read for a while."""
    features = features or {}
    keys = set(features.get("grant_keys") or [])
    return features.get("restore_grant") is not False and _KEY_HOST_GRANT_KEYS <= keys


REKEY_SUMS = "rekey_sums"
COPY_REWRAP = "copy_rewrap"


def repairs_sums(features: Optional[Dict[str, Any]]) -> bool:
    """restate 6.0.0.10: a rekey writes each moved pack's .sum, and one run
    on the storage host writes again those an older rekey left stale."""
    return rekeys(features) and (features or {}).get(REKEY_SUMS) is True


def copies_rewrapped(features: Optional[Dict[str, Any]]) -> bool:
    """restate 6.0.0.10: ``copy`` from a rekeyed repository gives each file
    an older copy holds with the same data the source's new header (no
    secret key, kilobytes sent), where before it refused the snapshot."""
    return copies_remote(features) and (features or {}).get(COPY_REWRAP) is True


REPO_LIST = "repo_list"
REPO_DESTROY = "repo_destroy"


def _keeps_snapshots(features: Optional[Dict[str, Any]]) -> bool:
    """Legal hold (27.2): restate 3.4.0.0 keeps named snapshots in a prune."""
    return (
        supports(features, "keep_snapshot")
        or (features or {}).get("keep_snapshot") is True
    )


def _proxy_bandwidth(features: Optional[Dict[str, Any]]) -> bool:
    """restate-proxy reads a grant's bandwidth lines (restate 3.2.1.4 lists
    ``grant_keys``): the server sends its Pro+ bandwidth rules only then."""
    keys = (features or {}).get("grant_keys")
    return isinstance(keys, list) and "bandwidth" in keys


def _proxy_post_quantum(features: Optional[Dict[str, Any]]) -> bool:
    """restate 5.3.0.0: the proxy takes post_quantum_tls in proxy.conf; the
    server sends it (following "Refuse classical connections") only then."""
    return "post_quantum_tls" in ((features or {}).get(PROXY_CONFIG_KEYS) or [])


def _post_quantum_keys(features: Optional[Dict[str, Any]]) -> bool:
    """restate 5.1 here and in the restate-proxy that will take the packs
    (``with_proxy`` puts the proxy's grant_keys in; rekey_to came with 5.1):
    a proxy before it answers 422 to a post-quantum pack, and a restate
    before it refuses the repository once one is in.  And both must mark the
    repository without a rename (``marks_post_quantum_in_place``)."""
    return (
        seals_post_quantum(features)
        and "rekey_to" in set((features or {}).get("grant_keys") or [])
        and marks_post_quantum_in_place(features)
    )


# restate / restate-proxy ``--features``: the repository marker gets its
# ``post-quantum`` line without renaming a new file over it (28.18).
POST_QUANTUM_MARKER = "post_quantum_marker"
PROXY_PQ_MARKER = "proxy_post_quantum_marker"


def marks_post_quantum_in_place(features: Optional[Dict[str, Any]]) -> bool:
    """The first post-quantum file marks the repository: restate up to at
    least 5.6.0.14 does it by renaming a new marker over the old one, which
    the append-only rule ``storage_prepare`` gives every repository forbids
    (Linux ``chattr +a``, the FreeBSD ACL), so every post-quantum capture
    or rekey through the proxy failed (HTTP 422).  Neither the storage
    host's restate (its own captures, the rekey journal) nor its proxy (the
    hosts' captures) may be the old kind, so until both say so the server
    keeps making OpenPGP keys and offers no rekey."""
    found = features or {}
    return found.get(POST_QUANTUM_MARKER) is True and found.get(PROXY_PQ_MARKER) is True


def _dual_signatures(features: Optional[Dict[str, Any]]) -> bool:
    return verifies_dual(features) and (features or {}).get(PROXY_DUAL) is True


# restate ``features``: a rekey can replace the headers of a repository that
# storage_prepare made append-only and ``restate protect`` made root-owned and
# immutable (a root-side apply step on the storage host).  restate 5.6.0.15
# renames a staged file over chunk-key, which both forbid, so every rekey
# through the proxy failed ("putting it in place: Operation not permitted",
# lab 2026-12-23); until restate says so the move is not offered (Bryan,
# 2026-12-23).  restate 6.0: the proxy stages what its account cannot
# replace (202) and the storage host's root puts it in place (a rekey job
# with ``apply``), so both programs on the storage host must say so.
REKEY_PROTECTED = "rekey_protected"
PROXY_REKEY_PROTECTED = "proxy_rekey_protected"


def rekeys_protected(features: Optional[Dict[str, Any]]) -> bool:
    """This restate can rekey an append-only, protected repository (it
    reports ``"rekey_protected": true``)."""
    return (features or {}).get(REKEY_PROTECTED) is True


def applies_staged(
    features: Optional[Dict[str, Any]], system: Optional[str] = None
) -> bool:
    """The storage host can take a rekey of a protected repository: its
    restate-proxy stages what it cannot replace, and its restate (which
    reports it too) puts that in place as root, as a job (``apply``).

    On Linux ``restate protect`` also makes each snapshot's DIRECTORY
    immutable, and restate 6.0.0.1's ``--apply`` and ``--undo`` lift only
    the file's flag, so every snapshot file failed ("Operation not
    permitted", lab 2026-12-23) and the repository was left half moved.
    Until restate says it handles that (``REKEY_APPLY_DIRS``), a Linux
    storage host does not offer the move; FreeBSD's protect sets no such
    flag and was proven whole."""
    if (system or platform.system()) == "Linux" and (features or {}).get(
        REKEY_APPLY_DIRS
    ) is not True:
        return False
    return (
        rekeys_protected(features)
        and (features or {}).get(PROXY_REKEY_PROTECTED) is True
        and supports(features, "apply")
    )


# restate ``features`` (since 6.0.0.2): its rekey --apply and --undo put a
# file in place inside a directory protect made immutable, lifting and
# restoring the directory's own flags, and never follow a link in staging.
REKEY_APPLY_DIRS = "rekey_apply_dirs"


def _rekey_undo(features: Optional[Dict[str, Any]]) -> bool:
    return (
        rekeys(features)
        and marks_post_quantum_in_place(features)
        and applies_staged(features)
        and supports(features, "drop_undo")
        and (features or {}).get(PROXY_REKEY_RESIGN) is True
        and "rekey_to" in set((features or {}).get("grant_keys") or [])
    )


CLONE_VM = "clone_vm"


def clone_ready(features: Optional[Dict[str, Any]]) -> bool:
    """restate 3.5.0.2: the buildsheet and autoinstall jobs, ``image_from``,
    and a proxy that grants one restore of one snapshot (its own
    ``--features``, merged in by ``with_proxy``, says so)."""
    features = features or {}
    commands = set(features.get("job_commands") or [])
    keys = set(features.get("grant_keys") or [])
    return (
        {"buildsheet", "autoinstall"} <= commands
        and features.get("image_from") is True
        and features.get("restore_grant") is not False
        and {"snapshot", "once", "expires"} <= keys
    )


REPLICA_COPY = "replica_copy"


def copies_remote(features: Optional[Dict[str, Any]]) -> bool:
    """restate copies a snapshot INTO a repository behind restate-proxy, as
    a job: ``copy`` is a job command taking ``copy_to`` and the token file,
    and it writes through a proxy (``remote_capture``, restate 3.2.0.0:
    "capture into one, and copy into one", with curl found)."""
    if not (
        supports_command(features, "copy")
        and supports_job_command(features, "copy")
        and supports(features, "copy_to")
        and captures_remote(features)
    ):
        return False
    per_command = (features or {}).get("job_command_keys")
    if not isinstance(per_command, dict):
        return True  # a restate that does not list keys per command
    keys = per_command.get("copy")
    return isinstance(keys, list) and {"copy_to", "repository_token_file"} <= set(keys)


_HOOK = re.compile(r"^[a-z0-9_-]{1,32}\Z")


def present_hooks(features: Optional[Dict[str, Any]]) -> List[str]:
    """Quiesce hooks this restate lists (2.1+ lists only hooks whose app is
    present on the host); malformed names dropped."""
    hooks = (features or {}).get("hooks") or []
    if not isinstance(hooks, list):
        return []
    return sorted({h for h in hooks if isinstance(h, str) and _HOOK.match(h)})


def unsupported_keys(features: Dict[str, Any], keys: Iterable[str]) -> List[str]:
    """Keys a job uses that this restate does not list."""
    known = set(features.get("job_keys") or [])
    return sorted(k for k in set(keys) if k not in known)


# ---------------------------------------------------------------------------
# job files
# ---------------------------------------------------------------------------


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def render_job(job: Dict[str, Any]) -> str:
    """A job file's text.  ``command`` first; list keys one line per item.

    The values have been validated already (``backup.job_validation``); this
    only refuses what would break the line format itself.
    """
    lines = ["# Written by sysmanage-agent; replaced on every configure."]
    for key in ["command"] + sorted(k for k in job if k != "command"):
        values = job[key] if isinstance(job[key], list) else [job[key]]
        for value in values:
            text = _value(value)
            if "\n" in text or "\r" in text:
                raise ValueError(f"newline in job value for {key}")
            lines.append(f"{key} = {text}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# results and progress
# ---------------------------------------------------------------------------


def status_for_exit(code: Optional[int]) -> str:
    return EXIT_STATUS.get(code, "failed") if code is not None else "failed"


def parse_result(text: str) -> Optional[Dict[str, Any]]:
    """The result object, or None when the file is not a schema-1 result."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("schema", RESULT_SCHEMA) != RESULT_SCHEMA:
        return None
    return data


def outcome(
    result: Optional[Dict[str, Any]], unit_exit: Optional[int]
) -> Tuple[str, Optional[int]]:
    """``(status, exit)``: the result file wins; the unit's exit is a fallback.

    A run that left no result is never ``ok``: a unit that never started also
    shows ``ExecMainStatus=0``.
    """
    if result is not None and isinstance(result.get("exit"), int):
        code = result["exit"]
        status = result.get("status")
        if status not in EXIT_STATUS.values():
            status = status_for_exit(code)
        return status, code
    if unit_exit == 0:
        return "failed", unit_exit
    return status_for_exit(unit_exit), unit_exit


def last_progress(lines: Iterable[str]) -> Optional[Dict[str, Any]]:
    """The newest parsable progress object among ``lines``."""
    latest = None
    for line in lines:
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if isinstance(data, dict):
            latest = data
    return latest


# Grant keys an older restate-proxy refuses: one restore of one snapshot
# (restate 3.5.0.2).  Every proxy that exists reads ``repository``,
# ``operations``, ``token_sha256``, ``expires``, ``label`` and
# ``max_sessions`` (restate session, 2026-11-29); a proxy that cannot say
# what it reads (no ``restate-proxy --features``) is taken to read those and
# not these.
RESTORE_GRANT_KEYS = frozenset({"snapshot", "once"})


PROXY_CONFIG_KEYS = "proxy_config_keys"
PROXY_POST_QUANTUM = "proxy_post_quantum"
# restate-proxy 5.4/5.5 ``--features`` booleans, kept apart from restate's.
PROXY_DUAL = "proxy_dual_signatures"
PROXY_REKEY_RESIGN = "proxy_rekey_resign"


def with_proxy(
    features: Optional[Dict[str, Any]], proxy: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """restate's features with ``grant_keys`` (and ``restore_grant``) taken
    from the restate-proxy that will read the grants."""
    if features is None:
        return None
    merged = dict(features)
    if proxy and isinstance(proxy.get("grant_keys"), list):
        merged["grant_keys"] = list(proxy["grant_keys"])
        merged["restore_grant"] = proxy.get("restore_grant") is True
    else:
        merged["grant_keys"] = [key for key in features.get("grant_keys") or []
                                if key not in RESTORE_GRANT_KEYS]  # fmt: skip
        merged["restore_grant"] = False
    # The proxy's own settings file (restate 5.3.0.0: ``config_keys``).
    keys = (proxy or {}).get("config_keys")
    merged[PROXY_CONFIG_KEYS] = list(keys) if isinstance(keys, list) else []
    merged[PROXY_DUAL] = (proxy or {}).get("dual_signatures") is True
    merged[PROXY_REKEY_RESIGN] = (proxy or {}).get("rekey_resign") is True
    merged[PROXY_REKEY_PROTECTED] = (proxy or {}).get(REKEY_PROTECTED) is True
    merged[PROXY_REKEY_REWRAP] = (proxy or {}).get(REKEY_REWRAP) is True
    # No proxy here: restate's own answer stands for it.
    marker_from = proxy if proxy else features
    merged[PROXY_PQ_MARKER] = marker_from.get(POST_QUANTUM_MARKER) is True
    return merged
