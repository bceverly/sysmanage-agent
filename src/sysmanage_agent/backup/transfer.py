# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Restore one host's snapshot onto another enrolled host (server 27.2).

Two halves, each checked here before anything is written:

* the STORAGE host (``transfer_grant``): a restate-proxy grant for that one
  snapshot and one restore, read only, for a few hours, for the client
  ``xfer-<run id>``.  The server sends only the SHA-256 of the token; the
  token itself goes to the host that restores.
* the host that RESTORES it (``transfer``): restate ``restore`` of the whole
  snapshot into place, read through that proxy client, ``as`` this host's
  own name -- so the snapshot's identity (machine-id, SSH host keys, the
  SysManage agent's database and settings) is left out and this host stays
  itself.  The agent's own state directory and its trust configuration
  (settings, pins, sudo and helper rules: agent_trust) are always left out.

Nothing is written to the source host; the snapshot comes back through the
storage host's proxy only.
"""

import posixpath
import re
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.backup import agent_trust
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract

GRANT_ACTION = "transfer_grant"
ACTION = "transfer"
CLIENT_PREFIX = "xfer-"
LABEL_PREFIX = "sysmanage-agent transfer "
TRANSFER_DIR = "/etc/restate/transfer"
DEFAULT_HOURS = 6
MAX_HOURS = 24

# This host's own network settings, kept unless the operator chose the
# snapshot's (``keep_network``): a static address the source had would put
# two live hosts on one address (restate classes these as state, which
# ``--as`` restores).  Where this host's restate has ``keep_network``
# (4.1.0.2) it leaves out its own list of them; these are left out by name
# where it has not -- an older restate, or a BSD, whose network settings
# restate does not know.
NETWORK_CONFIG = (
    "/etc/netplan",
    "/etc/network/interfaces",
    "/etc/network/interfaces.d",
    "/etc/NetworkManager/system-connections",
    "/etc/systemd/network",
    "/etc/sysconfig/network-scripts",
    "/etc/sysconfig/network",
    "/etc/cloud/cloud.cfg.d",
)
# Not in restate's ``keep_network`` list: cloud-init's settings, which can
# write a network configuration of their own at boot.
BEYOND_KEEP_NETWORK = ("/etc/cloud/cloud.cfg.d",)
GRANT_KEYS = frozenset({"snapshot", "once", "expires"})
_SHA256 = re.compile(r"^[0-9a-f]{64}\Z")
_TOKEN = re.compile(r"^rsp_[A-Za-z0-9_-]{20,200}\Z")
_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def client_for(run_id: str) -> str:
    """The proxy client the restoring host reads as: the grant run's."""
    return CLIENT_PREFIX + run_id


def label(run_id: str) -> str:
    return LABEL_PREFIX + run_id


def work_dir(run_id: str) -> str:
    return posixpath.join(TRANSFER_DIR, run_id)


def paths(run_id: str) -> Dict[str, str]:
    """The restoring host's files for one transfer (root's)."""
    base = work_dir(run_id)
    return {
        "token": posixpath.join(base, "token"),
        "ca": posixpath.join(base, "proxy-ca.pem"),
        "trusted_key": posixpath.join(base, "signer.asc"),
    }


def _hours(value: Any) -> int:
    if value is None:
        return DEFAULT_HOURS
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= MAX_HOURS
    ):
        raise v.PolicyError(f"hours must be between 1 and {MAX_HOURS}")
    return value


# --- the storage host's half ------------------------------------------------


def grant_unsupported(features: Optional[Dict[str, Any]]) -> Optional[str]:
    """Why this storage host's restate-proxy cannot grant one restore of one
    snapshot (the keys a clone's grant uses), or None."""
    features = features or {}
    keys = set(features.get("grant_keys") or [])
    if features.get("restore_grant") is not False and GRANT_KEYS <= keys:
        return None
    return _("This storage host's restate-proxy cannot grant one restore of one "
             "snapshot; upgrade restate to 3.5.0.3 or later.")  # fmt: skip


def check_grant(params: Any, run_id: str) -> Dict[str, Any]:
    """The server's grant request: the snapshot, the token's hash, hours."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    digest = params.get("token_sha256")
    if not isinstance(digest, str) or not _SHA256.match(digest):
        raise v.PolicyError("token_sha256 must be 64 hex digits")
    return {
        "snapshot": v.check_snapshot(params.get("snapshot")),
        "token_sha256": digest,
        "hours": _hours(params.get("hours")),
        "client": client_for(run_id),
    }


def render_grant(repository: str, request: Dict[str, Any], run_id: str,
                 max_sessions: bool) -> str:  # fmt: skip
    """Read only, that snapshot alone, one restore, for hours."""
    lines = [
        "# Written by sysmanage-agent for one restore onto another host. Do not",
        "# edit: the agent removes it once it has expired.",
        f"repository = {repository}",
        "operations = read",
        f"snapshot = {request['snapshot']}",
        "once = true",
    ]
    if max_sessions:
        lines.append("max_sessions = 2")
    lines += [
        f"token_sha256 = {request['token_sha256']}",
        f"expires = {clone.expires_at(request['hours'])}",
        f"label = {label(run_id)}",
    ]
    return proxy_access.grant_text(lines)


# --- the restoring host's half ----------------------------------------------


def unsupported(features: Optional[Dict[str, Any]]) -> Optional[str]:
    """Why this host's restate cannot restore another host's snapshot."""
    if contract.reads_remote(features) and contract.supports(features, "as"):
        return None
    return _("This restate cannot restore another host's snapshot through "
             "restate-proxy as a copy of this host; upgrade restate to 3.5.0.2 "
             "or later.")  # fmt: skip


def check_request(params: Any, run_id: str) -> Dict[str, Any]:
    """The server's restore request; nothing written yet."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    proxy = proxy_access.check_host_proxy(params.get("proxy"))
    if proxy is None or set(proxy) - {"url", "pin_sha256", "ca"}:
        raise v.PolicyError("proxy must have url, and optionally pin_sha256 or ca")
    grant_run = v.check_uuid(params.get("grant_run_id"), "grant_run_id")
    if not proxy["url"].endswith("/v1/" + client_for(grant_run)):
        raise v.PolicyError("proxy url must name the grant's client")
    token = params.get("token")
    if not isinstance(token, str) or not _TOKEN.match(token):
        raise v.PolicyError("token is not a restate-proxy token")
    name = params.get("as")
    if not isinstance(name, str) or not _NAME.match(name):
        raise v.PolicyError("as must be a host name (letters, digits, hyphens)")
    flags = [params.get(k, False) for k in ("packages", "allow_unverified")]
    # A server from before the choice always kept this host's network.
    flags.append(params.get("keep_network", True))
    if not all(isinstance(flag, bool) for flag in flags):
        raise v.PolicyError(
            "packages, allow_unverified and keep_network must be true or false"
        )
    return {
        "run_id": run_id,
        "snapshot": v.check_snapshot(params.get("snapshot")),
        "proxy": proxy,
        "token": token,
        "as": name,
        "packages": flags[0],
        "allow_unverified": flags[1],
        "keep_network": flags[2],
        "trusted_key": v.check_key(params.get("trusted_key"), "trusted_key"),
    }


def network_keys(keep: bool, features: Optional[Dict[str, Any]],
                 system: Optional[str] = None) -> Dict[str, Any]:  # fmt: skip
    """How the restore keeps this host's network settings: restate's own
    ``keep_network`` where it has it for this system, else each path left
    out by name; nothing when the operator chose the snapshot's."""
    if not keep:
        return {"exclude": []}
    if contract.keeps_network(features, system):
        return {"keep_network": True, "exclude": list(BEYOND_KEEP_NETWORK)}
    return {"exclude": list(NETWORK_CONFIG)}


def job(request: Dict[str, Any], *, policy_id: str, state_dir: str, group: str,
        keys: List[str], features: Optional[Dict[str, Any]] = None,
        system: Optional[str] = None) -> Dict[str, Any]:  # fmt: skip
    """The whole snapshot restored into place, as a copy with this host's
    identity; the agent's own state and trust configuration left out, as
    for any restore in place,
    and this host's network settings unless the operator chose otherwise."""
    files = paths(request["run_id"])
    network = network_keys(request.get("keep_network", True), features, system)
    out: Dict[str, Any] = {
        "command": job_builder.RESTORE_ACTION,
        "repository": request["proxy"]["url"],
        "repository_token_file": files["token"],
        "snapshot": request["snapshot"],
        "restore_root": "/",
        "check_first": True,
        "as": request["as"],
        "exclude": [
            state_dir.rstrip("/") or "/",
            *agent_trust.restore_excludes(system),
            *network.pop("exclude"),
        ],
        **network,
    }
    if request["proxy"].get("ca"):
        out["repository_ca_file"] = files["ca"]
    if request["proxy"].get("pin_sha256"):
        out["repository_pin_sha256"] = proxy_access.pin_base64(
            request["proxy"]["pin_sha256"]
        )
    if request["packages"]:
        out["packages"] = True
    if request["trusted_key"]:
        out["trusted_key"] = [files["trusted_key"]]
    if request["allow_unverified"]:
        out["allow_unverified"] = True
    if keys:
        out["decrypt_with"] = list(keys)
    out.update(job_builder._reports(  # pylint: disable=protected-access
        state_dir, policy_id, ACTION, group))  # fmt: skip
    return out


def expired_grants(listdir, read_text, now=None) -> List[str]:
    """This agent's transfer grants that have expired."""
    return clone.expired_grants(listdir, read_text, now, prefix=CLIENT_PREFIX,
                                label_prefix=LABEL_PREFIX)  # fmt: skip
