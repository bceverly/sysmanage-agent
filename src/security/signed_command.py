# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Signed server messages: what an agent obeys (ROADMAP 28.4).

WHY
---
TLS, the agent's mTLS certificate and the post-quantum channel protect the
CONNECTION.  None of them says the server meant a command: a row written
straight into the message queue table, a relay, or a stolen WebSocket session
could still command a host.  So the server signs each message it queues for a
host, and the agent checks the signature before acting on it.

THE DESIGN (decided 2026-12-10)
-------------------------------
* Two signatures over the same bytes: Ed25519 and ML-DSA-87.  Both must
  verify, so the scheme is as strong as the stronger of the two (a quantum
  attacker breaks only Ed25519; a flaw found in the young ML-DSA leaves
  Ed25519 standing).
* The signed bytes bind the message id, type and payload to the host it was
  queued for, a validity window and a random nonce.  The agent refuses a
  message for another host, one outside its window, and one whose nonce it
  has already obeyed (a replay).
* The command keys are an installation's own, published in a COMMAND-KEYS
  document signed by the server's ML-DSA-87 identity key -- the key agents
  already pin (25.10, 28.18, 28.23).  An agent trusts command keys only under
  that pin: no new trust on first use.  The document lists every key a signed
  message may name; a new key is announced ANNOUNCE_AHEAD_SECONDS before the
  server signs with it, so agents learn it first.  Losing the command keys
  strands nothing: the server makes new ones and announces them under the
  identity key.  Losing the identity key is the existing deliberate re-pin.
* Each agent also holds an ML-DSA-87 key of its own and signs
  ``auth_proof_bytes`` when it asks for a connection token; once the server
  holds an agent's public key, its host token alone no longer gets one.
* Signed at the moment a message is QUEUED (the one place a host and a
  message are both in hand), so a row that bypassed the server's own code
  carries no signature.  The window is therefore as long as the queue may
  hold a message on purpose (a maintenance window); the nonce, not the
  window, is what stops a replay.

Shared, byte-identical, by sysmanage-agent (src/security/signed_command.py)
and sysmanage (backend/security/signed_command.py).  Change both or neither.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import pq_channel
from .pq_channel import ChannelError

PROTOCOL = "smcmd"
VERSION = 1
SUITE = "Ed25519+MLDSA87"
# The message types an agent obeys.  Others (ping, ack, broadcast, ...) do
# nothing a forger could use and stay unsigned-tolerant.
SIGNED_TYPES = frozenset({"command", "host_approved", "logging_config_update"})
MAX_SKEW_SECONDS = 600
MAX_AUTH_SKEW_SECONDS = 300
# A message may wait in the queue for a maintenance window (168 h by default,
# message_queue.held_max_age_hours); the window allows that plus a margin.
MAX_VALIDITY_SECONDS = 8 * 24 * 3600
ANNOUNCE_AHEAD_SECONDS = 25 * 3600
MAX_DOCUMENT_CHARS = 1024 * 1024

_CONTEXT = b"SysManage signed message v1\n"
_ANNOUNCE_CONTEXT = b"SysManage command keys v1\n"
_AUTH_CONTEXT = b"SysManage agent auth v1\n"
_ED_PK = 32
_ED_SIG = 64
_MLDSA_PK = 2592
_MLDSA_SIG = 4627
_NONCE_BYTES = 16


class Refused(ChannelError):
    """A message (or a command-keys document) that must not be obeyed.

    ``code`` is stable and machine-readable: unsigned, malformed, unknown_key,
    bad_signature, wrong_host, expired, not_yet_valid, replayed, no_pin,
    no_pq."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code


@dataclass(frozen=True)
class CommandKey:
    """The public halves of one command-signing key pair."""

    kid: str
    ed25519: bytes
    mldsa: bytes
    active_from: int


def canonical(value: Any) -> bytes:
    """The one byte encoding both ends sign and check."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def key_id(ed25519_public: bytes, mldsa_public: bytes) -> str:
    return hashlib.sha256(ed25519_public + mldsa_public).hexdigest()[:32]


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: Any, expected_len: int, what: str) -> bytes:
    try:
        return pq_channel._b64d(value, expected_len)  # pylint: disable=protected-access
    except ChannelError as error:
        raise Refused("malformed", f"the {what} is not valid") from error


def _signed_bytes(envelope: Dict[str, Any], meta: Dict[str, Any]) -> bytes:
    return _CONTEXT + canonical(
        {
            "message_id": envelope.get("message_id"),
            "message_type": envelope.get("message_type"),
            "data": envelope.get("data"),
            "host_id": meta["host_id"],
            "issued_at": meta["issued_at"],
            "expires_at": meta["expires_at"],
            "nonce": meta["nonce"],
            "kid": meta["kid"],
        }
    )


def auth_proof_bytes(host_id: Any, timestamp: int) -> bytes:
    """What an agent signs with its own ML-DSA key when it asks for a
    connection token: its host and the time, so a proof expires on its own
    (the server allows MAX_AUTH_SKEW_SECONDS either way)."""
    return _AUTH_CONTEXT + canonical(
        {"host_id": str(host_id).lower(), "ts": int(timestamp)}
    )


# --------------------------------------------------------------------- server


def sign(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    envelope: Dict[str, Any],
    host_id: Any,
    keys: Tuple[Any, Any, str],
    issued_at: int,
    expires_at: int,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """The ``signature`` field for ``envelope`` (a JSON-ready message).

    ``keys`` is ``(ed25519 private key, ML-DSA-87 private key, key id)``."""
    ed_key, mldsa_key, kid = keys
    meta: Dict[str, Any] = {
        "v": VERSION,
        "kid": kid,
        "host_id": str(host_id).lower(),
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
        "nonce": nonce or _b64e(os.urandom(_NONCE_BYTES)),
    }
    data = _signed_bytes(envelope, meta)
    meta["ed25519"] = _b64e(ed_key.sign(data))
    meta["mldsa87"] = _b64e(mldsa_key.sign(data))
    return meta


def announcement(keys: List[CommandKey], identity_key, issued_at: int) -> dict:
    """The command-keys document, signed by the server's ML-DSA identity key."""
    body = json.dumps(
        {
            "v": VERSION,
            "suite": SUITE,
            "issued_at": int(issued_at),
            "identity": _b64e(identity_key.public_key().public_bytes_raw()),
            "keys": [
                {
                    "kid": key.kid,
                    "ed25519": _b64e(key.ed25519),
                    "mldsa87": _b64e(key.mldsa),
                    "active_from": int(key.active_from),
                }
                for key in keys
            ],
        }
    )
    return {
        PROTOCOL: "command_keys",
        "body": body,
        "sig": _b64e(identity_key.sign(_ANNOUNCE_CONTEXT + body.encode("utf-8"))),
    }


# ---------------------------------------------------------------------- agent


def _mldsa_public_class():
    found = pq_channel.modules()
    if found is None:
        raise Refused("no_pq", "this crypto library has no ML-DSA")
    return found[1].MLDSA87PublicKey


def _parse_keys(entries: Any) -> List[CommandKey]:
    if not isinstance(entries, list) or not entries:
        raise Refused("malformed", "the command-keys document lists no keys")
    keys = []
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("active_from"), int):
            raise Refused("malformed", "a command key entry is not valid")
        ed_public = _b64d(entry.get("ed25519"), _ED_PK, "Ed25519 command key")
        mldsa_public = _b64d(entry.get("mldsa87"), _MLDSA_PK, "ML-DSA command key")
        kid = key_id(ed_public, mldsa_public)
        if entry.get("kid") != kid:
            raise Refused("malformed", "a command key's id does not match the key")
        keys.append(CommandKey(kid, ed_public, mldsa_public, entry["active_from"]))
    return keys


def verify_announcement(
    document: Any, pinned_sha256: Optional[str]
) -> Tuple[str, List[CommandKey]]:
    """``(identity key SHA-256, keys)`` of a genuine command-keys document.

    Trust comes only from the pinned identity key: with no pin there is
    nothing to check the document against, and it is refused."""
    if not pinned_sha256 or pinned_sha256 == "unreadable":
        raise Refused("no_pin", "this agent has not pinned the server's identity")
    if isinstance(document, str) and len(document) <= MAX_DOCUMENT_CHARS:
        try:
            document = json.loads(document)
        except ValueError as error:
            raise Refused(
                "malformed", "the command-keys document is not JSON"
            ) from error
    if not isinstance(document, dict) or document.get(PROTOCOL) != "command_keys":
        raise Refused("malformed", "expected a command-keys document")
    body_text = document.get("body")
    if not isinstance(body_text, str) or len(body_text) > MAX_DOCUMENT_CHARS:
        raise Refused("malformed", "the command-keys document has no body")
    try:
        body = json.loads(body_text)
    except ValueError as error:
        raise Refused("malformed", "the command-keys body is not JSON") from error
    if not isinstance(body, dict) or body.get("v") != VERSION:
        raise Refused("malformed", "unsupported command-keys version")
    identity = _b64d(body.get("identity"), _MLDSA_PK, "identity key")
    identity_sha256 = pq_channel.key_sha256(identity)
    if identity_sha256 != pinned_sha256.strip().lower():
        raise Refused(
            "bad_signature",
            "the command keys are signed by an identity key this agent has not pinned",
        )
    signature = _b64d(document.get("sig"), _MLDSA_SIG, "command-keys signature")
    try:
        _mldsa_public_class().from_public_bytes(identity).verify(
            signature, _ANNOUNCE_CONTEXT + body_text.encode("utf-8")
        )
    except (InvalidSignature, ValueError) as error:
        raise Refused(
            "bad_signature", "the command-keys signature does not verify"
        ) from error
    return identity_sha256, _parse_keys(body.get("keys"))


def _meta(envelope: Dict[str, Any]) -> Dict[str, Any]:
    meta = envelope.get("signature")
    if meta is None:
        raise Refused("unsigned", "the message is not signed")
    if not isinstance(meta, dict) or meta.get("v") != VERSION:
        raise Refused("malformed", "the message signature is not valid")
    for name in ("issued_at", "expires_at"):
        if not isinstance(meta.get(name), int) or isinstance(meta.get(name), bool):
            raise Refused("malformed", "the message signature has no validity window")
    for name in ("kid", "host_id", "nonce"):
        if not isinstance(meta.get(name), str) or not meta[name]:
            raise Refused("malformed", "the message signature is incomplete")
    return meta


def _check_window(meta: Dict[str, Any], now: int) -> None:
    if meta["expires_at"] - meta["issued_at"] > MAX_VALIDITY_SECONDS:
        raise Refused("malformed", "the message claims too long a validity")
    if meta["issued_at"] > now + MAX_SKEW_SECONDS:
        raise Refused("not_yet_valid", "the message is dated in the future")
    if meta["expires_at"] < now - MAX_SKEW_SECONDS:
        raise Refused("expired", "the message has expired")


def verify(
    envelope: Dict[str, Any],
    keys: Dict[str, CommandKey],
    host_id: Optional[str],
    now: int,
) -> Dict[str, Any]:
    """Check ``envelope``'s signature; return its signature fields.

    ``host_id`` is the host this agent is (None before it has one: the
    caller decides what such an agent may accept).  The caller checks the
    nonce against what it has already obeyed."""
    meta = _meta(envelope)
    key = keys.get(meta["kid"])
    if key is None:
        raise Refused("unknown_key", "the message is signed by an unknown key")
    if host_id is not None and meta["host_id"] != str(host_id).lower():
        raise Refused("wrong_host", "the message was signed for another host")
    _check_window(meta, now)
    data = _signed_bytes(envelope, meta)
    ed_signature = _b64d(meta.get("ed25519"), _ED_SIG, "Ed25519 signature")
    mldsa_signature = _b64d(meta.get("mldsa87"), _MLDSA_SIG, "ML-DSA signature")
    try:
        Ed25519PublicKey.from_public_bytes(key.ed25519).verify(ed_signature, data)
        _mldsa_public_class().from_public_bytes(key.mldsa).verify(mldsa_signature, data)
    except (InvalidSignature, ValueError) as error:
        raise Refused(
            "bad_signature", "the message signature does not verify"
        ) from error
    return meta
