# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ML-KEM-768 / ML-DSA-87 where ``cryptography`` has neither.

WHY
---
``cryptography`` offers ML-KEM and ML-DSA only when the OpenSSL beneath it is
3.5 or newer.  OpenBSD's LibreSSL, and ports or pkgsrc builds on OpenSSL 3.0,
leave them out -- and without them those hosts could never open the
post-quantum channel (pq_channel.py).  No platform is dropped for it: this
module wraps a small C extension (pqnative/_pqnative.c, built from the PQ Code
Package's mlkem-native and mldsa-native) that the BSD packages compile.

THE SHAPE
---------
It copies the few parts of ``cryptography``'s ``mlkem`` and ``mldsa`` modules
the channel uses -- ``generate``, ``from_public_bytes``, ``public_key``,
``public_bytes_raw``, ``private_bytes_raw``, ``from_seed_bytes``,
``encapsulate``, ``decapsulate``, ``sign`` and ``verify`` -- so pq_channel
takes either pair of modules without knowing which it got.  Keys are kept as
cryptography keeps them (the 64-byte ML-KEM seed, the 32-byte ML-DSA seed),
so a key written by one loads in the other.

All randomness comes from ``os.urandom`` and is passed into C: the extension
contains no random number generator of its own.

Shared, byte-identical, by sysmanage-agent (src/security/pq_native.py) and
sysmanage (backend/security/pq_native.py).  Change both or neither.
"""

from __future__ import annotations

import base64
import binascii
import functools
import importlib.machinery
import importlib.util
import os
import pathlib
import types
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature

_HERE = pathlib.Path(__file__).resolve().parent / "pqnative"


@functools.lru_cache(maxsize=1)
def _native():
    """The compiled ``_pqnative`` module, or None when it was not built here."""
    for suffix in importlib.machinery.EXTENSION_SUFFIXES:
        candidate = _HERE / f"_pqnative{suffix}"
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("_pqnative", candidate)
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    return None


class MLKEM768PublicKey:
    """An ML-KEM-768 encapsulation key."""

    def __init__(self, raw: bytes):
        self._raw = bytes(raw)

    @classmethod
    def from_public_bytes(cls, data: bytes) -> "MLKEM768PublicKey":
        """Raises ValueError for a key of the wrong size."""
        if len(data) != 1184:
            raise ValueError("an ML-KEM-768 public key is 1184 bytes")
        return cls(data)

    def public_bytes_raw(self) -> bytes:
        """The 1184-byte key."""
        return self._raw

    def encapsulate(self) -> Tuple[bytes, bytes]:
        """``(shared_secret, ciphertext)``, as cryptography returns them.

        Raises ValueError when the key fails FIPS 203's modulus check."""
        return _native().mlkem768_encaps(self._raw, os.urandom(32))


class MLKEM768PrivateKey:
    """An ML-KEM-768 decapsulation key, held as its 64-byte seed."""

    def __init__(self, seed: bytes):
        self._seed = bytes(seed)
        public, self._secret = _native().mlkem768_keypair(self._seed)
        self._public = MLKEM768PublicKey(public)

    @classmethod
    def generate(cls) -> "MLKEM768PrivateKey":
        """A fresh key."""
        return cls(os.urandom(64))

    @classmethod
    def from_seed_bytes(cls, data: bytes) -> "MLKEM768PrivateKey":
        """The key a 64-byte seed (cryptography's private_bytes_raw) makes."""
        if len(data) != 64:
            raise ValueError("an ML-KEM-768 seed is 64 bytes")
        return cls(data)

    def private_bytes_raw(self) -> bytes:
        """The 64-byte seed, as cryptography gives it."""
        return self._seed

    def public_key(self) -> MLKEM768PublicKey:
        """The matching encapsulation key."""
        return self._public

    def decapsulate(self, ciphertext: bytes) -> bytes:
        """The shared secret.  Raises ValueError for a ciphertext of the wrong
        size; a tampered one yields an unrelated secret (FIPS 203)."""
        return _native().mlkem768_decaps(self._secret, ciphertext)


class MLDSA87PublicKey:
    """An ML-DSA-87 verification key."""

    def __init__(self, raw: bytes):
        self._raw = bytes(raw)

    @classmethod
    def from_public_bytes(cls, data: bytes) -> "MLDSA87PublicKey":
        """Raises ValueError for a key of the wrong size."""
        if len(data) != 2592:
            raise ValueError("an ML-DSA-87 public key is 2592 bytes")
        return cls(data)

    def public_bytes_raw(self) -> bytes:
        """The 2592-byte key."""
        return self._raw

    def verify(self, signature: bytes, data: bytes) -> None:
        """Pure ML-DSA, empty context.  Raises InvalidSignature, like
        cryptography, for anything that does not verify."""
        if not _native().mldsa87_verify(self._raw, bytes(data), bytes(signature)):
            raise InvalidSignature()


class MLDSA87PrivateKey:
    """An ML-DSA-87 signing key, held as its 32-byte seed."""

    def __init__(self, seed: bytes):
        self._seed = bytes(seed)
        public, self._secret = _native().mldsa87_keypair(self._seed)
        self._public = MLDSA87PublicKey(public)

    @classmethod
    def generate(cls) -> "MLDSA87PrivateKey":
        """A fresh key."""
        return cls(os.urandom(32))

    @classmethod
    def from_seed_bytes(cls, data: bytes) -> "MLDSA87PrivateKey":
        """The key a 32-byte seed (cryptography's private_bytes_raw) makes."""
        if len(data) != 32:
            raise ValueError("an ML-DSA-87 seed is 32 bytes")
        return cls(data)

    def private_bytes_raw(self) -> bytes:
        """The 32-byte seed, as cryptography gives it."""
        return self._seed

    def public_key(self) -> MLDSA87PublicKey:
        """The matching verification key."""
        return self._public

    def sign(self, data: bytes) -> bytes:
        """A hedged (randomized) pure ML-DSA signature, empty context."""
        return _native().mldsa87_sign(self._secret, bytes(data), os.urandom(32))


# PKCS#8 for an ML-DSA-87 key in its seed-only form (RFC 9881), the form
# cryptography writes: this fixed DER prefix, then the 32-byte seed.
_MLDSA87_PKCS8_SEED = bytes.fromhex("3034020100300b060960864801650304031304228020")
_PEM_BEGIN = b"-----BEGIN PRIVATE KEY-----"
_PEM_END = b"-----END PRIVATE KEY-----"


def mldsa87_seed_to_pem(seed: bytes) -> bytes:
    """The PKCS#8 PEM cryptography would write for this 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("an ML-DSA-87 seed is 32 bytes")
    body = base64.b64encode(_MLDSA87_PKCS8_SEED + bytes(seed))
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return b"\n".join([_PEM_BEGIN, *lines, _PEM_END]) + b"\n"


def mldsa87_seed_from_pem(pem: bytes) -> bytes:
    """The 32-byte seed in a seed-only ML-DSA-87 PKCS#8 PEM.

    Strict: anything else -- another algorithm, the expanded-key form, an
    encrypted key -- raises ValueError rather than being guessed at."""
    text = bytes(pem).strip()
    if not (text.startswith(_PEM_BEGIN) and text.endswith(_PEM_END)):
        raise ValueError("not an unencrypted PKCS#8 PEM private key")
    try:
        der = base64.b64decode(
            b"".join(text[len(_PEM_BEGIN) : -len(_PEM_END)].split()), validate=True
        )
    except binascii.Error as error:
        raise ValueError("the PEM body is not base64") from error
    if len(der) != len(_MLDSA87_PKCS8_SEED) + 32 or not der.startswith(
        _MLDSA87_PKCS8_SEED
    ):
        raise ValueError("not an ML-DSA-87 private key in its seed form")
    return der[len(_MLDSA87_PKCS8_SEED) :]


mlkem = types.SimpleNamespace(
    MLKEM768PrivateKey=MLKEM768PrivateKey, MLKEM768PublicKey=MLKEM768PublicKey
)
mldsa = types.SimpleNamespace(
    MLDSA87PrivateKey=MLDSA87PrivateKey, MLDSA87PublicKey=MLDSA87PublicKey
)


def modules() -> Optional[Tuple[types.SimpleNamespace, types.SimpleNamespace]]:
    """``(mlkem, mldsa)`` when the extension is built here, else None."""
    return (mlkem, mldsa) if _native() is not None else None
