# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The post-quantum channel inside the agent WebSocket (ROADMAP 28.23).

This file is identical in sysmanage (backend/security/pq_channel.py) and
sysmanage-agent (src/security/pq_channel.py).  Change both or neither.

WHY
---
TLS between the agent and nginx already uses hybrid post-quantum key
exchange (X25519MLKEM768, ROADMAP 28.18), so traffic recorded today stays
secret.  But TLS *authentication* is still classical: the server's
certificate and the CA the agent trusts are RSA or ECDSA.  Someone who could
break those could present a forged certificate, sit between the agent and the
server, read every command and inject their own -- and the agent runs as root
or SYSTEM.  Post-quantum certificates for TLS do not exist yet in nginx,
browsers or public CAs.

So the agent and the SysManage backend run a second, post-quantum
authenticated key exchange INSIDE the WebSocket, end to end (it passes
through nginx and any TLS-inspecting proxy untouched), and encrypt every
message with the keys it produces.  A middleman holding a forged classical
certificate sees only ciphertext it can neither read nor forge; the worst it
can do is drop the connection.

THE HANDSHAKE (three frames, then data)
---------------------------------------
1. agent -> server, ``client_hello``: a fresh X25519 public key and 32 random
   bytes.
2. server -> agent, ``server_hello``: ``body`` is a JSON string holding a fresh
   X25519 public key, a fresh ML-KEM-768 encapsulation key, 32 random bytes and
   the server's long-term ML-DSA-87 public key; ``sig`` is the ML-DSA-87
   signature over ``SIG_CONTEXT || 0x00 || SHA-384(client_hello || 0x00 ||
   body)``.  The agent checks that the ML-DSA key is the one it pinned, then
   the signature -- this is the post-quantum *authentication* of the server.
3. agent -> server, ``client_finish``: the ML-KEM-768 ciphertext encapsulated
   to the server's ephemeral key, and a confirmation sealed with the new
   agent-to-server key.
4. server -> agent, ``server_finish``: a confirmation sealed with the new
   server-to-agent key.

Both sides derive the keys with HKDF-SHA-384 over the ML-KEM shared secret
concatenated with the X25519 shared secret (hybrid: the keys stay secret as
long as EITHER holds), salted with the SHA-384 of the whole transcript
(``client_hello || 0x00 || body || 0x00 || ciphertext``).  The output is two
AES-256 keys, one per direction.  Every key pair in the exchange is fresh per
connection, so recording a connection and later stealing the server's
ML-DSA key still does not decrypt it (forward secrecy).

DATA FRAMES
-----------
Every message after the handshake is ``{"smpq_data": "<base64>"}`` where the
payload is AES-256-GCM of the original JSON text.  The nonce is four zero
bytes followed by a 64-bit big-endian counter that starts at 0 in each
direction (the confirmations use 0); it is never sent, so a frame that is
replayed, dropped, reordered or injected fails to decrypt and the connection
is closed.  A plain (unencrypted) frame after the handshake is refused the
same way.

WHAT IT DOES NOT DO
-------------------
It authenticates the server to the agent, not the agent to the server: the
server still recognizes the agent by its connection token (inside TLS).  A
middleman who broke classical TLS could therefore read that token and talk to
the server as the agent -- send false inventory -- but could not read or
send anything on the agent's real connection, and could not get a command
run on the host.  Per-agent ML-DSA keys come with signed commands (28.4).
"""

import base64
import functools
import hashlib
import json
import os
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL = "smpq"
VERSION = 1
SUITE = "X25519MLKEM768-MLDSA87-AES256GCM-HKDFSHA384"
SIG_CONTEXT = b"SysManage PQ channel v1 server signature"
KDF_INFO = b"SysManage PQ channel v1 keys"
CLIENT_CONFIRM = b"SysManage PQ channel v1 client finished"
SERVER_CONFIRM = b"SysManage PQ channel v1 server finished"
DATA_KEY = "smpq_data"
_AAD = b"smpq1"
_RANDOM_BYTES = 32
_X25519_BYTES = 32
_MLKEM768_PUBLIC_BYTES = 1184
_MLKEM768_CIPHERTEXT_BYTES = 1088
_MLDSA87_PUBLIC_BYTES = 2592
_MAX_SEQ = 2**64 - 1
# A handshake frame is never larger than this (the server hello is ~11 KB).
MAX_HANDSHAKE_CHARS = 64 * 1024


class ChannelError(Exception):
    """The channel cannot be (or can no longer be) trusted: close the connection."""


def _works(mlkem, mldsa) -> bool:
    """One round trip of each algorithm: True when this pair really runs."""
    try:
        kem = mlkem.MLKEM768PrivateKey.generate()
        secret, ciphertext = kem.public_key().encapsulate()
        if kem.decapsulate(ciphertext) != secret:
            return False
        signer = mldsa.MLDSA87PrivateKey.generate()
        signer.public_key().verify(signer.sign(b"probe"), b"probe")
        return True
    except Exception:  # pylint: disable=broad-except
        return False


def _cryptography_modules():
    """``(mlkem, mldsa)`` from cryptography, or None when it has neither."""
    try:
        # pylint: disable-next=import-outside-toplevel
        from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    except ImportError:
        return None
    return mlkem, mldsa


def _native_modules():
    """``(mlkem, mldsa)`` from the bundled C extension (pq_native.py), or None
    when this package did not build it."""
    try:
        # pylint: disable-next=import-outside-toplevel
        from . import pq_native

        return pq_native.modules()
    except Exception:  # pylint: disable=broad-except
        return None


@functools.lru_cache(maxsize=1)
def _pq_modules():
    """``(mlkem, mldsa)`` that work in this process, or None.

    ``cryptography``'s first: they import even where the OpenSSL beneath has
    no ML-KEM or ML-DSA (OpenSSL 3.0, LibreSSL) and only fail in use, so each
    candidate is exercised once.  Then the C extension the BSD packages build
    (pq_native.py), so no platform goes without the channel.
    """
    for candidate in (_cryptography_modules(), _native_modules()):
        if candidate is not None and _works(*candidate):
            return candidate
    return None


def modules():
    """``(mlkem, mldsa)`` for every ML-KEM / ML-DSA use in this program (the
    channel, the identity statement, signatures), or None.  One place picks
    the implementation, so no caller misses the C fallback."""
    return _pq_modules()


def backend() -> str:
    """Which implementation the channel uses: ``cryptography``, ``native``,
    or ``none`` -- for the agent's log and the tests."""
    modules = _pq_modules()
    if modules is None:
        return "none"
    return "cryptography" if modules == _cryptography_modules() else "native"


def supported() -> bool:
    """Whether this process's crypto library can run the channel."""
    return _pq_modules() is not None


def key_sha256(raw_public_key: bytes) -> str:
    """The pin of an ML-DSA public key: SHA-256 of its raw bytes, lowercase hex."""
    return hashlib.sha256(raw_public_key).hexdigest()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value, expected_len: Optional[int] = None) -> bytes:
    if not isinstance(value, str):
        raise ChannelError("handshake field is not a string")
    try:
        data = base64.b64decode(value.encode("ascii"), validate=True)
    # binascii.Error and UnicodeEncodeError are both ValueErrors.
    except ValueError as error:
        raise ChannelError("handshake field is not base64") from error
    if expected_len is not None and len(data) != expected_len:
        raise ChannelError("handshake field has the wrong length")
    return data


def _parse(text, kind: str) -> dict:
    if not isinstance(text, str) or len(text) > MAX_HANDSHAKE_CHARS:
        raise ChannelError(f"expected a {kind} frame")
    try:
        frame = json.loads(text)
    except ValueError as error:
        raise ChannelError(f"expected a {kind} frame") from error
    if not isinstance(frame, dict) or frame.get(PROTOCOL) != kind:
        raise ChannelError(f"expected a {kind} frame")
    return frame


def _check_version(frame: dict) -> None:
    if frame.get("v") != VERSION or frame.get("suite") != SUITE:
        raise ChannelError("unsupported channel version or suite")


def _signed_data(client_hello: str, body: str) -> bytes:
    digest = hashlib.sha384(
        client_hello.encode("utf-8") + b"\x00" + body.encode("utf-8")
    ).digest()
    return SIG_CONTEXT + b"\x00" + digest


def _derive(
    client_hello: str, body: str, ciphertext: bytes, secrets: bytes
) -> Tuple[bytes, bytes, bytes]:
    """``(transcript_hash, client_to_server_key, server_to_client_key)``."""
    transcript = hashlib.sha384(
        client_hello.encode("utf-8")
        + b"\x00"
        + body.encode("utf-8")
        + b"\x00"
        + ciphertext
    ).digest()
    keys = HKDF(
        algorithm=hashes.SHA384(), length=64, salt=transcript, info=KDF_INFO
    ).derive(secrets)
    return transcript, keys[:32], keys[32:]


class Session:
    """AES-256-GCM in both directions, with implicit per-direction counters."""

    def __init__(self, send_key: bytes, receive_key: bytes):
        self._send = AESGCM(send_key)
        self._receive = AESGCM(receive_key)
        self._send_seq = 0
        self._receive_seq = 0

    @staticmethod
    def _nonce(seq: int) -> bytes:
        if seq > _MAX_SEQ:
            raise ChannelError("channel counter exhausted; reconnect")
        return b"\x00\x00\x00\x00" + seq.to_bytes(8, "big")

    def seal_bytes(self, data: bytes) -> bytes:
        sealed = self._send.encrypt(self._nonce(self._send_seq), data, _AAD)
        self._send_seq += 1
        return sealed

    def open_bytes(self, sealed: bytes) -> bytes:
        try:
            data = self._receive.decrypt(self._nonce(self._receive_seq), sealed, _AAD)
        except InvalidTag as error:
            raise ChannelError(
                "a message failed authentication (altered, replayed, reordered "
                "or injected)"
            ) from error
        self._receive_seq += 1
        return data

    def seal(self, text: str) -> str:
        """One outgoing message (JSON text) as a data frame."""
        return json.dumps({DATA_KEY: _b64e(self.seal_bytes(text.encode("utf-8")))})

    def open(self, frame) -> str:
        """The JSON text inside a received data frame; anything else is refused."""
        if isinstance(frame, bytes):
            raise ChannelError("binary frame on the post-quantum channel")
        try:
            outer = json.loads(frame)
        except ValueError as error:
            raise ChannelError(
                "unencrypted frame on the post-quantum channel"
            ) from error
        if not isinstance(outer, dict) or set(outer) != {DATA_KEY}:
            raise ChannelError("unencrypted frame on the post-quantum channel")
        return self.open_bytes(_b64d(outer[DATA_KEY])).decode("utf-8")


class ClientHandshake:
    """The agent's side.  ``hello()`` -> ``finish(server_hello)`` -> ``complete``."""

    def __init__(self):
        self._x25519 = X25519PrivateKey.generate()
        self.hello_text = json.dumps(
            {
                PROTOCOL: "client_hello",
                "v": VERSION,
                "suite": SUITE,
                "random": _b64e(os.urandom(_RANDOM_BYTES)),
                "x25519": _b64e(
                    self._x25519.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw
                    )
                ),
            }
        )
        self._transcript = b""
        self.session: Optional[Session] = None
        self.server_key_sha256: Optional[str] = None

    def hello(self) -> str:
        return self.hello_text

    def finish(self, server_hello: str, pinned_sha256: Optional[str]) -> str:
        """Verify the server's hello; return the ``client_finish`` frame.

        ``pinned_sha256`` is the server ML-DSA key this agent trusts; None
        accepts any key (first contact) -- the caller pins
        ``server_key_sha256`` afterwards.
        """
        modules = _pq_modules()
        if modules is None:
            raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
        mlkem, mldsa = modules
        frame = _parse(server_hello, "server_hello")
        body_text = frame.get("body")
        if not isinstance(body_text, str):
            raise ChannelError("server hello has no body")
        try:
            body = json.loads(body_text)
        except ValueError as error:
            raise ChannelError("server hello body is not JSON") from error
        if not isinstance(body, dict):
            raise ChannelError("server hello body is not an object")
        _check_version(body)
        raw_key = _b64d(body.get("mldsa"), _MLDSA87_PUBLIC_BYTES)
        found = key_sha256(raw_key)
        if pinned_sha256 and found != pinned_sha256.strip().lower():
            raise ChannelError(
                "the server signed with a post-quantum key this agent has not "
                f"pinned (pinned {pinned_sha256[:16]}..., offered {found[:16]}...)"
            )
        try:
            mldsa.MLDSA87PublicKey.from_public_bytes(raw_key).verify(
                _b64d(frame.get("sig")), _signed_data(self.hello_text, body_text)
            )
        except (InvalidSignature, ValueError) as error:
            raise ChannelError("the server hello signature does not verify") from error
        _b64d(body.get("random"), _RANDOM_BYTES)
        server_x = X25519PublicKey.from_public_bytes(
            _b64d(body.get("x25519"), _X25519_BYTES)
        )
        try:
            kem_secret, ciphertext = mlkem.MLKEM768PublicKey.from_public_bytes(
                _b64d(body.get("mlkem"), _MLKEM768_PUBLIC_BYTES)
            ).encapsulate()
        except ValueError as error:
            raise ChannelError("the server's ML-KEM key is not usable") from error
        x_secret = self._x25519.exchange(server_x)
        self._transcript, c2s, s2c = _derive(
            self.hello_text, body_text, ciphertext, kem_secret + x_secret
        )
        self.session = Session(send_key=c2s, receive_key=s2c)
        self.server_key_sha256 = found
        confirm = self.session.seal_bytes(CLIENT_CONFIRM + self._transcript)
        return json.dumps(
            {
                PROTOCOL: "client_finish",
                "ct": _b64e(ciphertext),
                "confirm": _b64e(confirm),
            }
        )

    def complete(self, server_finish: str) -> Session:
        """Check the server's confirmation; return the ready session."""
        if self.session is None:
            raise ChannelError("finish() was not called")
        frame = _parse(server_finish, "server_finish")
        if self.session.open_bytes(_b64d(frame.get("confirm"))) != (
            SERVER_CONFIRM + self._transcript
        ):
            raise ChannelError("the server's confirmation does not match")
        return self.session


def is_client_hello(text) -> bool:
    """Whether a connection's first frame opens the post-quantum channel."""
    if not isinstance(text, str) or not text.startswith("{"):
        return False
    try:
        frame = json.loads(text)
    except ValueError:
        return False
    return isinstance(frame, dict) and frame.get(PROTOCOL) == "client_hello"


class ServerHandshake:
    """The server's side.  ``reply(client_hello)`` -> ``accept(client_finish)``."""

    def __init__(self, signing_key):
        modules = _pq_modules()
        if modules is None:
            raise ChannelError("this crypto library has no ML-KEM / ML-DSA")
        self._mlkem, _mldsa = modules
        self._signing_key = signing_key
        self._x25519 = X25519PrivateKey.generate()
        self._kem = self._mlkem.MLKEM768PrivateKey.generate()
        self._client_hello = ""
        self._body = ""
        self._client_x: Optional[X25519PublicKey] = None

    def reply(self, client_hello: str) -> str:
        """Check the agent's hello; return the signed ``server_hello``."""
        frame = _parse(client_hello, "client_hello")
        _check_version(frame)
        _b64d(frame.get("random"), _RANDOM_BYTES)
        self._client_x = X25519PublicKey.from_public_bytes(
            _b64d(frame.get("x25519"), _X25519_BYTES)
        )
        self._client_hello = client_hello
        self._body = json.dumps(
            {
                "v": VERSION,
                "suite": SUITE,
                "random": _b64e(os.urandom(_RANDOM_BYTES)),
                "x25519": _b64e(
                    self._x25519.public_key().public_bytes(
                        serialization.Encoding.Raw, serialization.PublicFormat.Raw
                    )
                ),
                "mlkem": _b64e(self._kem.public_key().public_bytes_raw()),
                "mldsa": _b64e(self._signing_key.public_key().public_bytes_raw()),
            }
        )
        signature = self._signing_key.sign(_signed_data(client_hello, self._body))
        return json.dumps(
            {PROTOCOL: "server_hello", "body": self._body, "sig": _b64e(signature)}
        )

    def accept(self, client_finish: str) -> Tuple[str, Session]:
        """Check the agent's finish; return ``(server_finish, session)``."""
        if self._client_x is None:
            raise ChannelError("reply() was not called")
        frame = _parse(client_finish, "client_finish")
        ciphertext = _b64d(frame.get("ct"), _MLKEM768_CIPHERTEXT_BYTES)
        try:
            kem_secret = self._kem.decapsulate(ciphertext)
        except ValueError as error:
            raise ChannelError("the agent's ML-KEM ciphertext is not usable") from error
        x_secret = self._x25519.exchange(self._client_x)
        transcript, c2s, s2c = _derive(
            self._client_hello, self._body, ciphertext, kem_secret + x_secret
        )
        session = Session(send_key=s2c, receive_key=c2s)
        if session.open_bytes(_b64d(frame.get("confirm"))) != (
            CLIENT_CONFIRM + transcript
        ):
            raise ChannelError("the agent's confirmation does not match")
        confirm = session.seal_bytes(SERVER_CONFIRM + transcript)
        return (
            json.dumps({PROTOCOL: "server_finish", "confirm": _b64e(confirm)}),
            session,
        )
