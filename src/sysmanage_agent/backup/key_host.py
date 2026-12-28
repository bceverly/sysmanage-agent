# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The tenant's key host (server ROADMAP 28.5, decided 2026-12-27).

A tenant whose backups are sealed to its OWN key restores, browses,
verifies and drills them in SysManage through one of its hosts that holds
the secret key: the KEY HOST.  The key never passes through SysManage: the
tenant's administrator installs it there as root, in

    /etc/restate/tenant-key/   root-owned, writable by root alone
        <name>.sec             a restate post-quantum secret key (0600)
        <name>.pub             its public half (any mode)
        <name>.secret.asc      an armored OpenPGP secret key (0600)
        <name>.public.asc      its public half

and restate reads it from there for each run: the agent never opens a
secret key file (it checks only who owns it and its mode), and nothing of
it is ever reported.  Three halves, each checked here before anything is
written:

* ``key_host_check`` (the key host): what is installed -- the key ids of
  the public halves (the server matches them to the tenant's key), and any
  file whose owner or mode would let someone else read or replace a key;
* ``key_host_grant`` (the STORAGE host): a restate-proxy grant, read only,
  for the client ``kh-<grant run id>``, for that one snapshot when one is
  named, one session, a few hours.  The server sends only the token's
  SHA-256; the token goes to the key host with the read;
* ``key_host`` (the key host): the read itself through that proxy client
  -- a restore into this host's staging directory (into place only when
  the snapshot is this host's own), a listing, a full-read check, or a
  drill (a full restore that writes nothing) -- decrypted with the
  tenant's key, plus, while a repository moved onto the tenant's key still
  has files on the keys SysManage held, those keys for that one run.
"""

import base64
import binascii
import hashlib
import os
import posixpath
import re
import stat
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_paths
from src.sysmanage_agent.backup import transfer

CHECK_ACTION = "key_host_check"
GRANT_ACTION = "key_host_grant"
ACTION = "key_host"
ACTIONS = (CHECK_ACTION, GRANT_ACTION, ACTION)
CLIENT_PREFIX = "kh-"
LABEL_PREFIX = "sysmanage-agent key host "
KEY_DIR = restate_paths.etc("tenant-key")
OPS = ("list", "restore", "verify", "drill")
# The restate job each op runs as (its name is one sudo allows).
JOB_ACTION = {
    "list": job_builder.LIST_ACTION,
    "restore": job_builder.RESTORE_ACTION,
    "verify": job_builder.VERIFY_ACTION,
    "drill": job_builder.RESTORE_ACTION,
}
SNAPSHOT_OPS = ("list", "restore", "drill")
INSTALLED, MISSING, UNSAFE = "installed", "missing", "unsafe"
SECRET_SUFFIXES = (".sec", ".secret.asc")
PUBLIC_SUFFIXES = (".pub", ".public.asc")
MAX_KEYS = 8
MAX_PUBLIC = 1 << 20
_PQ_ID = re.compile(r"^id ([0-9A-Fa-f]{16})\s*$", re.MULTILINE)
_ARMOR = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----",
    re.DOTALL,
)


def client_for(grant_run_id: str) -> str:
    return CLIENT_PREFIX + grant_run_id


def label(run_id: str) -> str:
    return LABEL_PREFIX + run_id


# --- what the key host holds -------------------------------------------------


def _stem(name: str, suffixes) -> Optional[str]:
    for suffix in suffixes:
        if name.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)]
    return None


def _pq_id(text: str) -> Optional[str]:
    if not text.lstrip().startswith("restate-public-key 1"):
        return None
    found = _PQ_ID.search(text)
    return found.group(1).upper() if found else None


def _packet(data: bytes) -> Optional[Tuple[int, bytes]]:
    """The first OpenPGP packet: (tag, body); new and old formats."""
    if len(data) < 2 or not data[0] & 0x80:
        return None
    if data[0] & 0x40:  # new format
        tag, first = data[0] & 0x3F, data[1]
        if first < 192:
            start, length = 2, first
        elif first < 224 and len(data) > 2:
            start, length = 3, ((first - 192) << 8) + data[2] + 192
        elif first == 255 and len(data) > 5:
            start, length = 6, int.from_bytes(data[2:6], "big")
        else:
            return None
    else:
        tag, kind = (data[0] >> 2) & 0x0F, data[0] & 0x03
        size = {0: 1, 1: 2, 2: 4}.get(kind)
        if size is None or len(data) < 1 + size:
            return None
        start, length = 1 + size, int.from_bytes(data[1 : 1 + size], "big")
    body = data[start : start + length]
    return (tag, body) if len(body) == length else None


def openpgp_fingerprint(armored: str) -> Optional[str]:
    """The primary key's fingerprint of an armored OpenPGP public key: v4
    (SHA-1) or v6 (SHA-256), upper-case hex; None when it is not one."""
    found = _ARMOR.search(armored or "")
    if not found:
        return None
    lines = [
        line.strip()
        for line in found.group(1).strip().splitlines()
        if line.strip() and ":" not in line and not line.startswith("=")
    ]
    try:
        data = base64.b64decode("".join(lines), validate=True)
    except (binascii.Error, ValueError):
        return None
    packet = _packet(data)
    if packet is None or packet[0] != 6 or not packet[1]:
        return None
    body = packet[1]
    if body[0] == 4:
        digest = hashlib.sha1(  # nosec B324  # nosemgrep: insecure-hash-algorithm-sha1  # OpenPGP v4 fingerprints are SHA-1 by definition (RFC 4880 12.2); an identifier, not a security check
            b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False
        ).hexdigest()
    elif body[0] == 6:
        digest = hashlib.sha256(
            b"\x9b" + len(body).to_bytes(4, "big") + body
        ).hexdigest()
    else:
        return None
    return digest.upper()


def _public_id(path: str, read: Callable[[str], Optional[str]]) -> Optional[str]:
    text = read(path) or ""
    return _pq_id(text) or openpgp_fingerprint(text)


def _unsafe(info: os.stat_result, secret: bool) -> bool:
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        return True
    if secret and info.st_mode & 0o077:
        return True
    return bool(info.st_mode & 0o022)  # nobody else may replace it


def _dir_problem(lstat: Callable[[str], os.stat_result]) -> Optional[str]:
    try:
        info = lstat(KEY_DIR)
    except FileNotFoundError:
        return ""  # nothing installed: no problem, just missing
    except OSError as error:
        return str(error)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        return _("%s must be a directory owned by root that only root can change") % (
            KEY_DIR
        )
    return None


def _entries(listdir: Callable[[str], List[str]]) -> Tuple[List[str], List[str]]:
    names = sorted(listdir(KEY_DIR))
    secrets_ = [n for n in names if _stem(n, SECRET_SUFFIXES)][:MAX_KEYS]
    publics = [n for n in names if _stem(n, PUBLIC_SUFFIXES)][:MAX_KEYS]
    return secrets_, publics


def _empty(state: str, problems: List[str]) -> Dict[str, Any]:
    return {"state": state, "key_ids": [], "kinds": [], "secrets": [],
            "problems": problems}  # fmt: skip


def _unsafe_files(names: List[str], secret_names: List[str], lstat) -> List[str]:
    """A problem for each key file someone other than root could read or
    replace."""
    out = []
    for name in names:
        path = posixpath.join(KEY_DIR, name)
        if _unsafe(lstat(path), name in secret_names):
            out.append(_("%s must be a file owned by root; a secret key readable "
                         "by root alone (mode 600)") % path)  # fmt: skip
    return out


def _public_ids(
    public_names: List[str], read
) -> Tuple[List[str], List[str], List[str]]:
    """(key ids, kinds, problems) of the public halves."""
    ids, kinds, problems = [], [], []
    for name in public_names:
        found = _public_id(posixpath.join(KEY_DIR, name), read)
        if found is None:
            problems.append(_("%s is not a public backup key") % name)
            continue
        ids.append(found)
        kinds.append("post-quantum" if len(found) == 16 else "openpgp")
    return ids, sorted(set(kinds)), problems


def _unpaired(secret_names: List[str], public_names: List[str]) -> List[str]:
    stems = {_stem(n, PUBLIC_SUFFIXES) for n in public_names}
    return [
        _("%s has no public half beside it, so its key id cannot be checked") % name
        for name in secret_names
        if _stem(name, SECRET_SUFFIXES) not in stems
    ]


def inspect(listdir=os.listdir, lstat=os.lstat, read=None) -> Dict[str, Any]:
    """What is installed: ``state``, ``key_ids``, ``kinds``, ``secrets`` (the
    secret key files restate reads), ``problems``.  No secret key file is
    opened."""
    problem = _dir_problem(lstat)
    if problem is not None:
        return _empty(UNSAFE, [problem]) if problem else _empty(MISSING, [])
    secret_names, public_names = _entries(listdir)
    unsafe = _unsafe_files(secret_names + public_names, secret_names, lstat)
    ids, kinds, bad_public = _public_ids(public_names, read or _read_public)
    if not secret_names:
        state = MISSING
    else:
        state = UNSAFE if unsafe else INSTALLED
    return {
        "state": state,
        "key_ids": ids,
        "kinds": kinds,
        "secrets": [posixpath.join(KEY_DIR, n) for n in secret_names],
        "problems": unsafe + bad_public + _unpaired(secret_names, public_names),
    }


def _read_public(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(MAX_PUBLIC)
    except (OSError, UnicodeDecodeError):
        return None


def abilities(features: Optional[Dict[str, Any]]) -> List[str]:
    """The ops this host's restate can run through restate-proxy."""
    if not contract.reads_remote(features):
        return []
    out = [op for op in OPS if contract.supports_job_command(
        features, "check" if op == "verify" else JOB_ACTION[op])]  # fmt: skip
    return out


def check_result(
    features: Optional[Dict[str, Any]], found: Dict[str, Any]
) -> Dict[str, Any]:
    """The report for the server: never a secret key file's path or content."""
    problems = list(found["problems"])
    ops = abilities(features)
    if not ops:
        problems.append(_("This host's restate cannot read a repository through "
                          "restate-proxy; upgrade restate."))  # fmt: skip
    return {
        "state": found["state"],
        "key_ids": found["key_ids"],
        "kinds": found["kinds"],
        "abilities": ops,
        "problems": problems[:8],
    }


def grant_outdated_text() -> str:
    return _("This storage host's restate-proxy cannot grant the key host one "
             "read; upgrade restate to 3.5.0.3 or later.")  # fmt: skip


def read_outdated_text() -> str:
    return _("This host's restate cannot run that read through restate-proxy; "
             "upgrade restate.")  # fmt: skip


def not_own_text() -> str:
    return _("Only this host's own backups are restored into place here.")


# --- the storage host's grant ------------------------------------------------


def check_grant(params: Any, run_id: str) -> Dict[str, Any]:
    """The server's grant request: the token's hash, hours, and the
    snapshot when the read is of one."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    digest = params.get("token_sha256")
    if not isinstance(digest, str) or not re.match(r"^[0-9a-f]{64}\Z", digest):
        raise v.PolicyError("token_sha256 must be 64 hex digits")
    snapshot = params.get("snapshot")
    return {
        "snapshot": v.check_snapshot(snapshot) if snapshot is not None else None,
        "token_sha256": digest,
        "hours": transfer._hours(
            params.get("hours")
        ),  # pylint: disable=protected-access
        "client": client_for(run_id),
    }


def render_grant(repository: str, request: Dict[str, Any], run_id: str,
                 max_sessions: bool) -> str:  # fmt: skip
    """Read only, one session, for hours; that snapshot alone when named."""
    lines = [
        "# Written by sysmanage-agent for one read on the tenant's key host. Do",
        "# not edit: the agent removes it once it has expired.",
        f"repository = {repository}",
        "operations = read",
    ]
    if request["snapshot"]:
        # One snapshot, one session.  A whole-repository full-read check
        # opens more than one session, which ``once`` would refuse (lab,
        # 2026-12-27): its grant ends by its expiry instead.
        lines += [f"snapshot = {request['snapshot']}", "once = true"]
    if max_sessions:
        lines.append("max_sessions = 2")
    lines += [
        f"token_sha256 = {request['token_sha256']}",
        f"expires = {transfer.clone.expires_at(request['hours'])}",
        f"label = {label(run_id)}",
    ]
    return proxy_access.grant_text(lines)


def expired_grants(listdir, read_text, now=None) -> List[str]:
    return transfer.clone.expired_grants(listdir, read_text, now, prefix=CLIENT_PREFIX,
                                         label_prefix=LABEL_PREFIX)  # fmt: skip


# --- the read on the key host ------------------------------------------------


def check_request(params: Any, run_id: str) -> Dict[str, Any]:
    """The server's read request; nothing written yet."""
    if not isinstance(params, dict):
        raise v.PolicyError(job_builder.NOT_AN_OBJECT)
    op = params.get("op")
    if op not in OPS:
        raise v.PolicyError("op must be one of " + ", ".join(OPS))
    proxy = proxy_access.check_host_proxy(params.get("proxy"))
    if proxy is None or set(proxy) - {"url", "pin_sha256", "ca"}:
        raise v.PolicyError("proxy must have url, and optionally pin_sha256 or ca")
    grant_run = v.check_uuid(params.get("grant_run_id"), "grant_run_id")
    if not proxy["url"].endswith("/v1/" + client_for(grant_run)):
        raise v.PolicyError("proxy url must name the grant's client")
    token = params.get("token")
    if not isinstance(token, str) or not re.match(
        r"^rsp_[A-Za-z0-9_-]{20,200}\Z", token
    ):
        raise v.PolicyError("token is not a restate-proxy token")
    if op in SNAPSHOT_OPS:
        v.check_snapshot(params.get("snapshot"))
    if params.get("packages"):
        raise v.PolicyError("a key host restores files only, never packages")
    if not isinstance(params.get("needs_key", False), bool):
        raise v.PolicyError("needs_key must be true or false")
    return {
        "run_id": run_id,
        "op": op,
        "proxy": proxy,
        "token": token,
        "trusted_key": v.check_key(params.get("trusted_key"), "trusted_key"),
    }


def job(request: Dict[str, Any], params: Dict[str, Any], *, state_dir: str,
        group: str, decrypt_with: List[str],
        can_plan: bool = False) -> Dict[str, Any]:  # fmt: skip
    """The restate job for the read, through the grant's proxy client."""
    files = transfer.paths(request["run_id"])
    repository = request["proxy"]["url"]
    op = request["op"]
    if op in ("restore", "drill"):
        body = dict(params)
        if op == "drill":  # a full restore that writes nothing
            body.update({"dry_run": True, "in_place": False, "include": [],
                         "exclude": []})  # fmt: skip
        built = job_builder.build_restore_job(
            body, repository=repository, state_dir=state_dir, group=group,
            trusted_key=[files["trusted_key"]] if request["trusted_key"] else None,
            can_plan=can_plan and op == "restore", decrypt_with=decrypt_with,
        )  # fmt: skip
    elif op == "list":
        built = job_builder.build_list_job(params, repository=repository,
                                           state_dir=state_dir, group=group,
                                           decrypt_with=decrypt_with)  # fmt: skip
    else:
        built = job_builder.build_verify_job(params, repository=repository,
                                             state_dir=state_dir, group=group,
                                             decrypt_with=decrypt_with)  # fmt: skip
    built["repository_token_file"] = files["token"]
    if request["proxy"].get("ca"):
        built["repository_ca_file"] = files["ca"]
    if request["proxy"].get("pin_sha256"):
        built["repository_pin_sha256"] = proxy_access.pin_base64(
            request["proxy"]["pin_sha256"]
        )
    return built
