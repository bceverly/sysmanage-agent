# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Open the volume owner password the server encrypted to this host.

The server reads a Mac's volume owner password from OpenBAO only when it
queues a command that installs macOS, and encrypts it to the public key of
this host's client certificate (sysmanage
backend/security/volume_owner_crypto.py): ECDH with an ephemeral key on the
certificate's curve, HKDF-SHA256, AES-256-GCM.  Only ``client.key`` -- made
on this host, never sent anywhere -- opens it, so the command as stored in
the agent's queue database holds ciphertext.  The password is opened at the
moment it is used, kept in a ``bytearray`` (never a ``str``), and zeroed
afterwards.
"""

import base64
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
ALGORITHM = "ECDH-ES+HKDF-SHA256+A256GCM"
CONTEXT = b"sysmanage volume owner v1"


class CredentialError(Exception):
    """The credential could not be opened; ``code`` says why."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class VolumeOwnerCredential:
    """A volume owner's account name and password.  ``password`` is a
    bytearray; call :meth:`wipe` when done (``with`` does it)."""

    def __init__(self, username: str, password: bytearray):
        self.username = username
        self.password = password

    def wipe(self) -> None:
        # In place: slice assignment overwrites the same buffer.
        self.password[:] = bytes(len(self.password))
        self.password = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.wipe()

    def __repr__(self) -> str:
        return f"VolumeOwnerCredential(username={self.username!r}, password=<redacted>)"


def _load_key(key_path: Optional[str]):
    if key_path is None:
        # pylint: disable-next=import-outside-toplevel
        from src.security.certificate_store import default_store

        key_path = str(default_store().client_key_path)
    try:
        with open(key_path, "rb") as handle:
            key = serialization.load_pem_private_key(handle.read(), password=None)
    except (OSError, ValueError, TypeError) as error:
        raise CredentialError("no_host_key") from error
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise CredentialError("no_host_key")
    return key


def _field(envelope: Dict[str, Any], name: str) -> bytes:
    try:
        return base64.b64decode(str(envelope[name]), validate=True)
    except (KeyError, ValueError) as error:  # binascii.Error is a ValueError
        raise CredentialError("malformed") from error


def _plaintext(envelope: Dict[str, Any], key_path: Optional[str]) -> bytearray:
    if envelope.get("v") != VERSION or envelope.get("alg") != ALGORITHM:
        raise CredentialError("malformed")
    key = _load_key(key_path)
    try:
        epk = serialization.load_der_public_key(_field(envelope, "epk"))
    except ValueError as error:
        raise CredentialError("malformed") from error
    if (
        not isinstance(epk, ec.EllipticCurvePublicKey)
        or epk.curve.name != key.curve.name
    ):
        raise CredentialError("wrong_host_key")
    derived = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=CONTEXT
    ).derive(key.exchange(ec.ECDH(), epk))
    try:
        return bytearray(
            AESGCM(derived).decrypt(
                _field(envelope, "nonce"), _field(envelope, "ciphertext"), CONTEXT
            )
        )
    except InvalidTag as error:
        # Encrypted to another key: the certificate was renewed after the
        # command was queued.
        raise CredentialError("wrong_host_key") from error


def open_credential(
    envelope: Any, key_path: Optional[str] = None
) -> VolumeOwnerCredential:
    """The credential in ``envelope``, or raise ``CredentialError``.

    ``{"unavailable": code}`` (the server held a password but had no key of
    this host to encrypt it to) raises with that code."""
    if not isinstance(envelope, dict):
        raise CredentialError("malformed")
    if envelope.get("unavailable"):
        raise CredentialError(str(envelope["unavailable"]))
    plaintext = _plaintext(envelope, key_path)
    try:
        split = plaintext.index(0)
    except ValueError as error:
        plaintext[:] = bytes(len(plaintext))
        raise CredentialError("malformed") from error
    raw_username = bytes(plaintext[:split])
    credential = VolumeOwnerCredential("", bytearray(plaintext[split + 1 :]))
    plaintext[:] = bytes(len(plaintext))
    try:
        credential.username = raw_username.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        credential.username = ""
    if not credential.username or not credential.password:
        credential.wipe()
        raise CredentialError("malformed")
    return credential
