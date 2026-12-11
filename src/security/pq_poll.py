# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The post-quantum seal for HTTP polling (ROADMAP 28.23).

WHY
---
An agent whose network refuses the WebSocket polls over ordinary POSTs.  The
WebSocket channel (pq_channel.py) cannot cover that: its handshake takes three
messages on one connection, and the server runs several workers, any of which
may answer the next POST.  Left unsealed, polling was also the way round the
channel -- a middleman with a forged classical certificate could refuse the
WebSocket upgrade, push the agent onto polling and read it there.

THE DESIGN (decided 2026-12-10, Bryan)
-------------------------------------
The server publishes a POLL KEY -- an ML-KEM-768 key and an X25519 key -- in a
document signed by its ML-DSA-87 identity key, the key agents pin.  Each poll
is then one request and one response, with nothing shared between workers but
the key file:

* the agent checks the document's signature against its pin, encapsulates to
  the ML-KEM key, adds an ephemeral X25519 exchange, and derives two AES-256
  keys with HKDF-SHA-384 over both secrets, salted with everything sent in the
  clear (key id, ciphertext, ephemeral key, timestamp);
* it seals the poll -- its tokens included, so a TLS breaker sees no
  credential -- with the first key; the server answers sealed with the second.
  Only the holder of the poll key can derive them, so the answer also proves
  the server;
* the timestamp is bound into the keys and the AES-GCM associated data, and
  the server refuses one outside MAX_SKEW_SECONDS: an old poll cannot be
  replayed later.  Within the window a replay re-sends messages the server
  already de-duplicates by message_id, and its answer is unreadable to the
  replayer.

Poll keys live KEY_LIFETIME_SECONDS and are then deleted, so recorded polls
stay private once a key is gone even if the server is later compromised --
forward secrecy per rotation period rather than per poll, the price of needing
no shared session state.

Shared, byte-identical, by sysmanage-agent (src/security/pq_poll.py) and
sysmanage (backend/security/pq_poll.py).  Change both or neither.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import pq_channel
from .pq_channel import ChannelError

PROTOCOL = "smpq_poll"
VERSION = 1
SUITE = "X25519MLKEM768-MLDSA87-AES256GCM-HKDFSHA384"
KEY_LIFETIME_SECONDS = 24 * 3600
# An agent keeps using a key it fetched until shortly before it expires.
REFRESH_MARGIN_SECONDS = 3600
MAX_SKEW_SECONDS = 300
MAX_ENVELOPE_CHARS = 8 * 1024 * 1024


class StaleKey(ChannelError):
    """The poll named a key the server no longer has (or never had): the
    agent fetches the current one and retries.  Not an attack signal."""


_SIG_CONTEXT = b"SysManage PQ poll key v1"
_KDF_INFO = b"SysManage PQ poll v1 keys"
_AAD_PREFIX = b"SysManage PQ poll v1"
# A fixed nonce is safe here, and the only correct choice: every AES key is
# derived fresh for one poll (from a new ML-KEM encapsulation and a new
# X25519 key) and seals exactly one message in each direction, each under its
# own key -- a (key, nonce) pair is never reused.
_NONCE = bytes(12)
_KEM_CT = 1088
_KEM_PK = 1184
_X25519 = 32
_MLDSA_PK = 2592


def _raw_x25519(public: X25519PublicKey) -> bytes:
    return public.public_bytes_raw()


def key_id(mlkem_public: bytes, x25519_public: bytes) -> str:
    """A poll key's id: the first 16 bytes of SHA-256 over both halves, hex."""
    return hashlib.sha256(mlkem_public + x25519_public).hexdigest()[:32]


def _signed_data(body: str) -> bytes:
    return _SIG_CONTEXT + b"\x00" + hashlib.sha384(body.encode("utf-8")).digest()


def _derive(header: bytes, secrets: bytes) -> Tuple[bytes, bytes]:
    """``(request_key, response_key)`` from both shared secrets."""
    keys = HKDF(
        algorithm=hashes.SHA384(),
        length=64,
        salt=hashlib.sha384(header).digest(),
        info=_KDF_INFO,
    ).derive(secrets)
    return keys[:32], keys[32:]


def _header(kid: str, ciphertext: bytes, ephemeral: bytes, timestamp: int) -> bytes:
    """Everything a request sends in the clear, bound into keys and AAD."""
    return b"\x00".join(
        [
            _AAD_PREFIX,
            kid.encode("ascii"),
            ciphertext,
            ephemeral,
            str(timestamp).encode("ascii"),
        ]
    )


def _open(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(_NONCE, sealed, aad)
    except InvalidTag as error:
        raise ChannelError(
            "a sealed poll failed authentication (altered, or not for this key)"
        ) from error


def _envelope(value: Any, kind: str) -> Dict[str, Any]:
    if isinstance(value, (str, bytes)):
        if len(value) > MAX_ENVELOPE_CHARS:
            raise ChannelError(f"the {kind} is too large")
        try:
            value = json.loads(value)
        except ValueError as error:
            raise ChannelError(f"expected a {kind}") from error
    if not isinstance(value, dict) or value.get(PROTOCOL) != kind:
        raise ChannelError(f"expected a {kind}")
    return value


# --------------------------------------------------------------------- server


@dataclass
class PollKey:
    """One poll key pair and its lifetime (server side)."""

    mlkem: Any  # MLKEM768PrivateKey (cryptography's or pq_native's)
    x25519: X25519PrivateKey
    not_after: int

    @property
    def kid(self) -> str:
        return key_id(
            self.mlkem.public_key().public_bytes_raw(),
            _raw_x25519(self.x25519.public_key()),
        )

    @classmethod
    def generate(cls, now: Optional[float] = None) -> "PollKey":
        """A fresh key, valid for KEY_LIFETIME_SECONDS."""
        found = pq_channel.modules()
        if found is None:
            raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
        start = int(now if now is not None else time.time())
        return cls(
            found[0].MLKEM768PrivateKey.generate(),
            X25519PrivateKey.generate(),
            start + KEY_LIFETIME_SECONDS,
        )

    def to_record(self) -> Dict[str, Any]:
        """The private key as stored on disk (seeds, base64)."""
        return {
            "mlkem_seed": pq_channel._b64e(  # pylint: disable=protected-access
                self.mlkem.private_bytes_raw()
            ),
            "x25519": pq_channel._b64e(  # pylint: disable=protected-access
                self.x25519.private_bytes_raw()
            ),
            "not_after": self.not_after,
        }

    @classmethod
    def from_record(cls, record: Dict[str, Any]) -> "PollKey":
        """The key :meth:`to_record` wrote."""
        found = pq_channel.modules()
        if found is None:
            raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
        b64d = pq_channel._b64d  # pylint: disable=protected-access
        return cls(
            found[0].MLKEM768PrivateKey.from_seed_bytes(b64d(record["mlkem_seed"], 64)),
            X25519PrivateKey.from_private_bytes(b64d(record["x25519"], _X25519)),
            int(record["not_after"]),
        )


def publication(
    poll_key: PollKey, signing_key, features: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """The signed document agents fetch: the poll key's public halves, and
    (servers from 3.16.0.6) ``features``: what this server takes sealed.  It
    sits inside the signed body, so no one in the middle can add or strip it;
    a document without it is from an older server (see :data:`LEGACY_SEALED`).
    """
    b64e = pq_channel._b64e  # pylint: disable=protected-access
    fields: Dict[str, Any] = {
        "v": VERSION,
        "suite": SUITE,
        "kid": poll_key.kid,
        "mlkem": b64e(poll_key.mlkem.public_key().public_bytes_raw()),
        "x25519": b64e(_raw_x25519(poll_key.x25519.public_key())),
        "mldsa": b64e(signing_key.public_key().public_bytes_raw()),
        "not_after": poll_key.not_after,
    }
    if features is not None:
        fields["features"] = features
    body = json.dumps(fields)
    return {
        PROTOCOL: "poll_key",
        "body": body,
        "sig": b64e(signing_key.sign(_signed_data(body))),
    }


class SealedReply:
    """Seals the server's answer to one opened request."""

    def __init__(self, key: bytes, aad: bytes):
        self._key = key
        self._aad = aad

    def seal(self, text: str) -> Dict[str, Any]:
        """The response envelope carrying ``text``."""
        sealed = AESGCM(self._key).encrypt(
            _NONCE, text.encode("utf-8"), self._aad + b"\x00response"
        )
        return {
            PROTOCOL: "poll_response",
            "data": pq_channel._b64e(sealed),  # pylint: disable=protected-access
        }


def open_request(
    keys: Dict[str, PollKey], envelope: Any, now: Optional[float] = None
) -> Tuple[str, SealedReply]:
    """``(request_text, reply)`` for a sealed poll, or ChannelError.

    ``keys`` maps key id to the server's current (and previous) poll keys.
    """
    frame = _envelope(envelope, "poll_request")
    if frame.get("v") != VERSION or frame.get("suite") != SUITE:
        raise ChannelError("unsupported poll seal version or suite")
    poll_key = keys.get(frame.get("kid"))
    current = time.time() if now is None else now
    if poll_key is None or poll_key.not_after < current:
        raise StaleKey("unknown or expired poll key; fetch the current one")
    timestamp = frame.get("ts")
    if not isinstance(timestamp, int) or abs(current - timestamp) > MAX_SKEW_SECONDS:
        raise ChannelError(
            "the sealed poll's time is too far from the server's; check the clock"
        )
    b64d = pq_channel._b64d  # pylint: disable=protected-access
    ciphertext = b64d(frame.get("ct"), _KEM_CT)
    ephemeral = b64d(frame.get("x25519"), _X25519)
    try:
        kem_secret = poll_key.mlkem.decapsulate(ciphertext)
        x_secret = poll_key.x25519.exchange(
            X25519PublicKey.from_public_bytes(ephemeral)
        )
    except ValueError as error:
        raise ChannelError("the sealed poll's key exchange is not usable") from error
    header = _header(frame["kid"], ciphertext, ephemeral, timestamp)
    request_key, response_key = _derive(header, kem_secret + x_secret)
    text = _open(request_key, b64d(frame.get("data")), header + b"\x00request")
    return text.decode("utf-8"), SealedReply(response_key, header)


def is_sealed_request(value: Any) -> bool:
    """Whether a poll body is a sealed request (rather than a plain poll)."""
    return isinstance(value, dict) and value.get(PROTOCOL) == "poll_request"


# --------------------------------------------------------------------- agent


# The agent REST calls a server sealed before it said so in ``features``
# (3.16.0.5 and older): the backup-secret calls only.  Registration and
# /api/agent/auth went plain there, and the connection token in the URL.
LEGACY_SEALED = frozenset(
    {
        "/api/agent/backup-key",
        "/api/agent/cloud-backup-secret",
        "/api/agent/cloud-backup-code",
        "/api/agent/offsite-cloud-secret",
    }
)


@dataclass
class PublishedKey:
    """A poll key the agent has checked against its pin."""

    kid: str
    mlkem: bytes
    x25519: bytes
    not_after: int
    server_key_sha256: str
    # The signed ``features``; None = a server from before it published them.
    features: Optional[Dict[str, Any]] = None

    @property
    def legacy(self) -> bool:
        """Signed by a server that does not say what it seals (3.16.0.5 or older)."""
        return self.features is None

    def seals(self, path: str) -> bool:
        """Whether this server takes ``path`` inside the seal."""
        if self.features is None:
            return path in LEGACY_SEALED
        return path in (self.features.get("sealed") or ())

    def token_in_channel(self) -> bool:
        """Whether this server takes the connection token inside the channel."""
        return bool(self.features and self.features.get("token_in_channel"))

    def fresh(self, now: Optional[float] = None) -> bool:
        """Still worth using (not within REFRESH_MARGIN_SECONDS of expiry)."""
        current = time.time() if now is None else now
        return current < self.not_after - REFRESH_MARGIN_SECONDS


def verify_publication(document: Any, pinned_sha256: Optional[str]) -> PublishedKey:
    """Check a poll-key document; ChannelError unless it is genuine.

    ``pinned_sha256`` is the server ML-DSA key this agent trusts; None accepts
    any key (first contact) -- the caller pins ``server_key_sha256`` then.
    """
    found = pq_channel.modules()
    if found is None:
        raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
    frame = _envelope(document, "poll_key")
    body_text = frame.get("body")
    if not isinstance(body_text, str):
        raise ChannelError("the poll key document has no body")
    try:
        body = json.loads(body_text)
    except ValueError as error:
        raise ChannelError("the poll key body is not JSON") from error
    if not isinstance(body, dict):
        raise ChannelError("the poll key body is not an object")
    if body.get("v") != VERSION or body.get("suite") != SUITE:
        raise ChannelError("unsupported poll seal version or suite")
    b64d = pq_channel._b64d  # pylint: disable=protected-access
    signer = b64d(body.get("mldsa"), _MLDSA_PK)
    signer_sha256 = pq_channel.key_sha256(signer)
    if pinned_sha256 and signer_sha256 != pinned_sha256.strip().lower():
        raise ChannelError(
            "the poll key is signed by a post-quantum key this agent has not "
            f"pinned (pinned {pinned_sha256[:16]}..., offered {signer_sha256[:16]}...)"
        )
    try:
        found[1].MLDSA87PublicKey.from_public_bytes(signer).verify(
            b64d(frame.get("sig")), _signed_data(body_text)
        )
    except (InvalidSignature, ValueError) as error:
        raise ChannelError("the poll key's signature does not verify") from error
    mlkem = b64d(body.get("mlkem"), _KEM_PK)
    x25519 = b64d(body.get("x25519"), _X25519)
    if body.get("kid") != key_id(mlkem, x25519):
        raise ChannelError("the poll key's id does not match its keys")
    not_after = body.get("not_after")
    if not isinstance(not_after, int):
        raise ChannelError("the poll key has no expiry")
    features = body.get("features")
    if features is not None and (
        not isinstance(features, dict)
        or not isinstance(features.get("sealed", []), list)
    ):
        raise ChannelError("the poll key's features are malformed")
    return PublishedKey(body["kid"], mlkem, x25519, not_after, signer_sha256, features)


class SealedPoll:
    """One sealed request; :meth:`open_reply` reads the server's answer."""

    def __init__(self, published: PublishedKey, text: str, now: Optional[float] = None):
        found = pq_channel.modules()
        if found is None:
            raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
        if not published.fresh(now):
            raise ChannelError("the poll key is about to expire; fetch the current one")
        try:
            kem_secret, ciphertext = (
                found[0]
                .MLKEM768PublicKey.from_public_bytes(published.mlkem)
                .encapsulate()
            )
        except ValueError as error:
            raise ChannelError("the server's poll key is not usable") from error
        ephemeral_key = X25519PrivateKey.generate()
        ephemeral = _raw_x25519(ephemeral_key.public_key())
        x_secret = ephemeral_key.exchange(
            X25519PublicKey.from_public_bytes(published.x25519)
        )
        timestamp = int(time.time() if now is None else now)
        self._header = _header(published.kid, ciphertext, ephemeral, timestamp)
        request_key, self._response_key = _derive(self._header, kem_secret + x_secret)
        b64e = pq_channel._b64e  # pylint: disable=protected-access
        self.envelope = {
            PROTOCOL: "poll_request",
            "v": VERSION,
            "suite": SUITE,
            "kid": published.kid,
            "ct": b64e(ciphertext),
            "x25519": b64e(ephemeral),
            "ts": timestamp,
            "data": b64e(
                AESGCM(request_key).encrypt(
                    _NONCE, text.encode("utf-8"), self._header + b"\x00request"
                )
            ),
        }

    def open_reply(self, envelope: Any) -> str:
        """The server's answer, or ChannelError if it is not authentic."""
        frame = _envelope(envelope, "poll_response")
        sealed = pq_channel._b64d(frame.get("data"))  # pylint: disable=protected-access
        return _open(self._response_key, sealed, self._header + b"\x00response").decode(
            "utf-8"
        )
