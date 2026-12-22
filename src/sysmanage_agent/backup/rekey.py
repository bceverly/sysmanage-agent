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
* Once the repository reads with the post-quantum key alone, the STORAGE
  host removes the undo journal (``DROP_UNDO_ACTION``): it still holds the
  RSA-wrapped session keys.  restate refuses while any file is still wrapped
  to OpenPGP, so it can never drop a journal that is still needed.
"""

import platform
import posixpath
import re
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v

REKEY_ACTION = "rekey"
DROP_UNDO_ACTION = "rekey_drop_undo"
UNDO_DIR = "rekey-undo"
# restate-proxy's own staging directory, per platform (restate's packaging:
# the systemd unit and OpenRC use /var/lib, the BSD rc scripts /var/db).
LINUX_STAGING = "/var/lib/restate-proxy/staging"
BSD_STAGING = "/var/db/restate-proxy/staging"
_PQ_PUBLIC_FIRST = "restate-public-key 1"
# A proxy client: a host's UUID (restate-proxy's own rule for the name).
_CLIENT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
MAX_SIGNING_KEYS = 2


def proxy_staging(system: Optional[str] = None) -> str:
    """Where this host's restate-proxy keeps its staging (and so the undo
    journals of rekeys, ``STAGING/CLIENT/rekey-undo``)."""
    return LINUX_STAGING if (system or platform.system()) == "Linux" else BSD_STAGING


def is_post_quantum_public(text: Optional[str]) -> bool:
    """The policy's installed encryption key is restate's own post-quantum
    public key (``restate keygen``), the only kind a rekey seals to."""
    return bool(text) and text.lstrip().startswith(_PQ_PUBLIC_FIRST)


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
    job: Dict[str, Any] = {
        "command": REKEY_ACTION,
        "repository": repository,
        "encrypt_to": encrypt_to,
        "dry_run": dry_run,
    }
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
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    policy_id = v.check_uuid(params.get("policy_id"), "policy_id")
    client = params.get("client")
    if not isinstance(client, str) or not _CLIENT.match(client):
        raise v.PolicyError("client must be the host's proxy client name")
    job: Dict[str, Any] = {
        "command": REKEY_ACTION,
        "repository": repository,
        "drop_undo": posixpath.join(staging or proxy_staging(), client, UNDO_DIR),
    }
    job.update(
        job_builder._reports(  # pylint: disable=protected-access
            state_dir, policy_id, DROP_UNDO_ACTION, group
        )
    )
    return job
