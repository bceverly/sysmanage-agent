# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Moving an encrypted repository onto its post-quantum key (server ROADMAP
28.18, restate 5.5 ``rekey``).

A key rotation to a post-quantum key seals every NEW file to it; the files
written before stay wrapped to the older OpenPGP (RSA) keys.  restate's
``rekey`` rewraps each of them: it opens the file's session key with the old
secret key and seals it to the new public key, never touching the data.

* The backed-up HOST runs it (``REKEY_ACTION``), through restate-proxy: the
  host already receives its own secret keys for one job at a time, and the
  storage host never holds one.  The proxy lets a rekey session replace only
  key packets, sealed to the key ids the host's grant names (``rekey_to``),
  and keeps what it replaced in its undo journal.  The run's keys are fetched
  for it alone: the old keys (``decrypt_with``) and, for a repository with
  signed snapshots, the signer's keys (``sign_with``) -- a rekey rewrites
  each snapshot's stored index, so restate signs it again with every kind
  of key it was signed with.  It never drops a signature.
* ``dry_run`` reads only the start of each file (a read session, no key):
  how many files and bytes are left and how old they are.
* A repository ``storage_prepare`` made append-only, and ``restate protect``
  root-owned and immutable, is one the proxy's account cannot change, by
  design (restate 6.0): the proxy keeps each new header in
  ``STAGING/CLIENT/rekey-apply`` instead, answers 202, and the host's rekey
  counts it ``staged``.  The STORAGE host then puts them in place as root
  (``APPLY_ACTION``, a rekey job with ``apply``): under the prune lock,
  each file checked again against the undo journal and kept with its owner,
  mode and flags; one changed since it was staged is refused and stays
  staged.  ``restate rekey --undo`` discards what is staged and not applied.
* ``rewrap`` (restate 6.0.0.15): a repository whose files are sealed to a
  post-quantum key SysManage holds, switched onto a tenant's own key in
  place (server ROADMAP 28.5), is moved by ``rekey --rewrap``: each header
  sealed to keys other than exactly the new one is reopened with the old
  secret (``decrypt_with``) and made again; the data is untouched.
* Once the repository reads with the post-quantum key alone, the STORAGE
  host removes the undo journal (``DROP_UNDO_ACTION``): it still holds the
  RSA-wrapped session keys.  restate refuses while any file is still wrapped
  to OpenPGP, so it can never drop a journal that is still needed.
"""

import platform
import posixpath
import re
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v

REKEY_ACTION = "rekey"
# The restate release that ships ``rekey --rewrap`` (6.0.0.15, 2026-12-28).
# Only said in messages: restate's feature report (``rekey_rewrap``) is the
# gate.
RESTATE_REWRAP_VERSION = "6.0.0.15"
DROP_UNDO_ACTION = "rekey_drop_undo"
APPLY_ACTION = "rekey_apply"
# restate 6.0.0.10 (``rekey_sums``): on the storage host, as root, a rekey of
# the repository it keeps to the policy's own post-quantum key rewrites the
# .sum of every pack an older rekey left stale.  No secret key: every file
# is post-quantum by then.  Its dry run counts them (``sums_rewritten``).
SUMS_ACTION = "rekey_sums"
# The storage host's own rekey jobs (backup_operations routes them here).
STORAGE_ACTIONS = (DROP_UNDO_ACTION, APPLY_ACTION, SUMS_ACTION)
UNDO_DIR = "rekey-undo"
APPLY_DIR = "rekey-apply"
# restate-proxy's own staging directory, per platform (restate's packaging:
# the systemd unit and OpenRC use /var/lib, the BSD rc scripts /var/db).
LINUX_STAGING = "/var/lib/restate-proxy/staging"
BSD_STAGING = "/var/db/restate-proxy/staging"
_PQ_PUBLIC_FIRST = "restate-public-key 1"
# A proxy client: a host's UUID, or an off-site copy's ``replica-<UUID>``
# (its source's copy brings the copy onto the post-quantum key, and what
# that staged is put in place on the copy's storage host).
_CLIENT = re.compile(
    r"^(replica-)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
MAX_SIGNING_KEYS = 2


def proxy_staging(system: Optional[str] = None) -> str:
    """Where this host's restate-proxy keeps its staging (and so the undo
    journals of rekeys, ``STAGING/CLIENT/rekey-undo``)."""
    return LINUX_STAGING if (system or platform.system()) == "Linux" else BSD_STAGING


def is_post_quantum_public(text: Optional[str]) -> bool:
    """The policy's installed encryption key is restate's own post-quantum
    public key (``restate keygen``), the only kind a rekey seals to."""
    return bool(text) and text.lstrip().startswith(_PQ_PUBLIC_FIRST)


def wants_rewrap(params: Any) -> bool:
    """The server asks for ``rekey --rewrap`` (restate 6.0.0.15): files
    sealed to another POST-QUANTUM key move too, a repository switched onto
    a tenant's own key in place.  Without it, a rekey is what it was."""
    rewrap = params.get("rewrap", False) if isinstance(params, dict) else False
    if not isinstance(rewrap, bool):
        raise v.PolicyError("rewrap must be true or false")
    return rewrap


def build_rekey_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    encrypt_to: str,
    decrypt_with: Optional[List[str]] = None,
    sign_with: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Rewrap the repository's OpenPGP files to the post-quantum key
    ``encrypt_to`` (the policy's own, installed at configure).  A dry run
    takes no key; a real one needs the old keys, and the signer's keys when
    the repository has signed snapshots (restate refuses to leave one bad)."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    dry_run = params.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise v.PolicyError("dry_run must be true or false")
    if len(sign_with or []) > MAX_SIGNING_KEYS:
        raise v.PolicyError("a rekey signs with at most two keys")
    rewrap = wants_rewrap(params)
    if rewrap and not dry_run and not decrypt_with:
        # restate's own refusal (exit 2), said before anything is installed.
        raise v.PolicyError(
            _(
                "A rewrap needs the secret key the files are sealed to now, "
                "and the server sent none"
            )
        )
    job: Dict[str, Any] = {
        "command": REKEY_ACTION,
        "repository": repository,
        "encrypt_to": encrypt_to,
        "dry_run": dry_run,
    }
    if rewrap:
        job["rewrap"] = True
    if decrypt_with and not dry_run:
        job["decrypt_with"] = list(decrypt_with)
    if sign_with and not dry_run:
        job["sign_with"] = list(sign_with)
    job.update(
        job_builder._reports(  # pylint: disable=protected-access
            state_dir, policy_id, REKEY_ACTION, group
        )
    )
    return job


def _storage_job(  # pylint: disable=too-many-arguments
    params: Any,
    *,
    key: str,
    action: str,
    repository: str,
    state_dir: str,
    group: str,
    staging: Optional[str],
) -> Dict[str, Any]:
    """A rekey job of the storage host's: ``key`` (``drop_undo`` or
    ``apply``) names the host's directory under the proxy's own staging --
    the client a validated UUID, the rest fixed, the repository the one this
    agent prepared -- so the job reaches no path the server chose."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    client = params.get("client")
    if not isinstance(client, str) or not _CLIENT.match(client):
        raise v.PolicyError("client must be the host's proxy client name")
    subdir = APPLY_DIR if key == "apply" else UNDO_DIR
    job: Dict[str, Any] = {
        "command": REKEY_ACTION,
        "repository": repository,
        key: posixpath.join(staging or proxy_staging(), client, subdir),
    }
    job.update(
        job_builder._reports(  # pylint: disable=protected-access
            state_dir, policy_id, action, group
        )
    )
    return job


def build_drop_undo_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    staging: Optional[str] = None,
) -> Dict[str, Any]:
    """On the storage host: remove the undo journal the proxy kept for the
    host's rekey (``client``, the host's proxy client name), with its local
    repository.  No key: restate checks every file is post-quantum first."""
    return _storage_job(
        params, key="drop_undo", action=DROP_UNDO_ACTION, repository=repository,
        state_dir=state_dir, group=group, staging=staging,
    )  # fmt: skip


def build_apply_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    staging: Optional[str] = None,
) -> Dict[str, Any]:
    """On the storage host, as root (restate 6.0): put in place what the
    host's rekey through the proxy staged (``STAGING/CLIENT/rekey-apply``),
    where the proxy's account could not replace a file.  No key."""
    return _storage_job(
        params, key="apply", action=APPLY_ACTION, repository=repository,
        state_dir=state_dir, group=group, staging=staging,
    )  # fmt: skip


def build_sums_job(
    params: Any,
    *,
    repository: str,
    state_dir: str,
    group: str,
    encrypt_to: str,
) -> Dict[str, Any]:
    """On the storage host, as root (restate 6.0.0.10, ``rekey_sums``): a
    rekey of the repository it keeps to the policy's post-quantum key
    ``encrypt_to`` (installed at configure), which writes again the .sum of
    each pack an older rekey left stale -- a keyless ``check
    --metadata-only`` took those packs for damaged ones.  Run on the storage
    host itself, never through the proxy: a client sees every file rekeyed
    and sends nothing.  No secret key; ``dry_run`` only counts them."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    dry_run = params.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise v.PolicyError("dry_run must be true or false")
    job: Dict[str, Any] = {
        "command": REKEY_ACTION,
        "repository": repository,
        "encrypt_to": encrypt_to,
        "dry_run": dry_run,
    }
    job.update(
        job_builder._reports(  # pylint: disable=protected-access
            state_dir, policy_id, SUMS_ACTION, group
        )
    )
    return job
