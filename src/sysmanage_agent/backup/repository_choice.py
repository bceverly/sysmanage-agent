# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which of a host policy's repositories a job reads (Pro+ backup_engine).

Encryption starts a NEW repository (restate cannot convert one in place), and
the plain one before it stays restorable.  A restore or a snapshot listing
says ``previous: true`` to read that one; everything else -- captures, and
any request that does not say so -- uses the current repository.  The agent
only ever reads a repository the server configured it with; a request cannot
name a path.

Through restate-proxy (25.5) a read job -- restore, browse, compare, verify
-- names the repository's URL (``remote``); whether it may is
``reads_remote``: the target is on the proxy, this restate reads through
one, and the host has made its token for that repository.  The capture and
its snapshot listing go the same way once ``captures_remote`` (restate
3.2.0.0 captures through a proxy): their job files name the URL.  A host
never mounts its repository (28.10): a job that cannot go through the proxy
is refused when it starts.

A read job may instead name one of the host's off-site copies (27.3,
``offsite``): that copy's URL, through the far side's proxy with the host's
read token for it, and nothing mounted either.
"""

from typing import Any, Dict, Optional, Tuple

from src.sysmanage_agent.backup import offsite
from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup.job_validation import PolicyError

Choice = Tuple[str, bool]


def choose(
    policy: Dict[str, Any], params: Dict[str, Any], remote: bool = False
) -> Choice:
    """``(repository, previous)`` for this request: through the proxy (a
    URL) when ``remote``, and an off-site copy's URL when the request names
    one."""
    offsite_id = offsite.requested(params)
    if offsite_id:
        return offsite.find(policy.get("offsite"), offsite_id)["url"], False
    wanted = params.get("previous", False)
    if not isinstance(wanted, bool):
        raise PolicyError("previous must be true or false")
    url = access.url_for(policy.get("proxy"), wanted) if remote else None
    if url:
        return url, wanted
    if not wanted:
        return policy["repository"], False
    previous = policy.get("previous")
    if not previous:
        raise PolicyError("this host has no previous repository")
    return previous["repository"], True


def read_target(
    policy_id: str,
    policy: Dict[str, Any],
    params: Dict[str, Any],
    features: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Where a read job (a restore or a browse job) reads: ``repository``,
    ``previous``, ``remote`` (nothing mounted), the ``keys`` it adds to reach
    a repository through a proxy, and the ``offsite`` copy it reads or
    None.  A request without ``offsite`` reads exactly as before."""
    offsite_id = offsite.requested(params)
    if offsite_id:
        found = offsite.source(policy_id, policy, offsite_id, features)
        return {"repository": found["repository"], "previous": False,
                "remote": True, "keys": found["keys"], "offsite": offsite_id}  # fmt: skip
    remote = reads_remote(policy, params, features)
    repository, previous = choose(policy, params, remote)
    keys = access.job_keys(policy_id, policy["proxy"], previous) if remote else {}
    return {"repository": repository, "previous": previous, "remote": remote,
            "keys": keys, "offsite": None}  # fmt: skip


# The configured host jobs that name the repository: through the proxy
# when the host captures through it (estimate reads the live host only).
REMOTE_JOBS = ("capture", "snapshots")


def captures_remote(
    policy: Dict[str, Any],
    tokens: Optional[Dict[str, Any]],
    features: Optional[Dict[str, Any]],
) -> bool:
    """Whether this host's capture goes through the proxy: it has one (the
    only way, 28.10), its restate can, and its token is made."""
    return (
        policy.get("role") == "host"
        and bool(policy.get("proxy"))
        and contract.captures_remote(features)
        and bool((tokens or {}).get("current"))
    )


def reads_remote(
    policy: Dict[str, Any], params: Dict[str, Any], features: Optional[Dict[str, Any]]
) -> bool:
    """Whether this read job goes through the proxy."""
    previous = params.get("previous") is True
    tokens = policy.get("proxy_tokens") or {}
    return (
        contract.reads_remote(features)
        and access.url_for(policy.get("proxy"), previous) is not None
        and bool(tokens.get("previous" if previous else "current"))
    )
