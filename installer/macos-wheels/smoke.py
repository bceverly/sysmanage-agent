#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Smoke test of the wheels installer/macos-wheels/build.sh built (ROADMAP 28.35).

    smoke.py OPENSSL_VERSION

Run by the pinned x86_64 Python under Rosetta, after the wheels are
installed: each built project is imported and used (hashes with known
answers, a TLS handshake with a certificate cryptography made, bcrypt and
Argon2 hashes, a CBOR round trip through the C extension), and cryptography
must report the static OpenSSL it was built with.  Same file in sysmanage
and sysmanage-agent.
"""

import importlib.util
import platform
import ssl
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


def check(label: str, good: bool) -> None:
    print(f"{'OK  ' if good else 'FAIL'} {label}")
    if not good:
        raise SystemExit(1)


def _certificate(directory: Path):
    """A self-signed P-256 certificate and key made by cryptography."""
    # pylint: disable=import-outside-toplevel
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA384())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _pump(source: ssl.MemoryBIO, sink: ssl.MemoryBIO) -> None:
    data = source.read()
    if data:
        sink.write(data)


def _step(tls: ssl.SSLObject) -> bool:
    """One handshake step; True once this side has finished."""
    try:
        tls.do_handshake()
        return True
    except ssl.SSLWantReadError:
        return False


def tls_handshake() -> str:
    """A TLS 1.3 handshake and echo with the certificate above, entirely in
    memory (two ssl.MemoryBIO pairs): no socket, no network."""
    with tempfile.TemporaryDirectory() as work:
        cert_path, key_path = _certificate(Path(work))
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(cert_path, key_path)
        client_ctx = ssl.create_default_context(cafile=str(cert_path))
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname="localhost")
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    done = (False, False)
    for _ in range(10):
        done = (done[0] or _step(client), done[1])
        _pump(c_out, s_in)
        done = (done[0], done[1] or _step(server))
        _pump(s_out, c_in)
        if all(done):
            break
    check("TLS handshake completes in memory", all(done))
    client.write(b"hello")
    _pump(c_out, s_in)
    server.write(server.read(5))
    _pump(s_out, c_in)
    echoed = client.read(5)
    check("TLS echo over the cryptography-made certificate", echoed == b"hello")
    return client.version()


def smoke_cryptography(openssl: str) -> None:
    # pylint: disable=import-outside-toplevel
    from cryptography.fernet import Fernet
    from cryptography.hazmat.backends.openssl import backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ed25519

    check(
        f"cryptography links OpenSSL {openssl} ({backend.openssl_version_text()})",
        backend.openssl_version_text().startswith(f"OpenSSL {openssl} "),
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"abc")
    check(
        "SHA-256('abc') known answer",
        digest.finalize().hex()
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )
    digest = hashes.Hash(hashes.SHA512())
    digest.update(b"abc")
    check(
        "SHA-512('abc') known answer",
        digest.finalize().hex().startswith("ddaf35a193617aba"),
    )
    token = Fernet(Fernet.generate_key())
    check("Fernet round trip", token.decrypt(token.encrypt(b"x")) == b"x")
    key = ed25519.Ed25519PrivateKey.generate()
    key.public_key().verify(key.sign(b"m"), b"m")
    check("Ed25519 sign and verify", True)
    print(f"     TLS: {tls_handshake()} (interpreter {ssl.OPENSSL_VERSION})")


def smoke_bcrypt() -> None:
    import bcrypt  # pylint: disable=import-outside-toplevel

    hashed = bcrypt.hashpw(b"secret", bcrypt.gensalt(rounds=4))
    check("bcrypt hash and check", bcrypt.checkpw(b"secret", hashed))


def smoke_argon2() -> None:
    # pylint: disable=import-outside-toplevel
    from _argon2_cffi_bindings import ffi, lib

    out = ffi.new("uint8_t[]", 32)
    salt = b"saltsaltsaltsalt"
    # The call argon2-cffi makes (argon2.low_level.hash_secret_raw).
    result = lib.argon2_hash(
        1,
        1024,
        1,
        b"pw",
        2,
        salt,
        len(salt),
        out,
        32,
        ffi.NULL,
        0,
        lib.Argon2_id,
        lib.ARGON2_VERSION_NUMBER,
    )
    check("Argon2id raw hash", result == lib.ARGON2_OK)


def smoke_cbor2() -> None:
    import cbor2  # pylint: disable=import-outside-toplevel

    value = {"a": [1, 2.5, b"x", None]}
    check("cbor2 round trip", cbor2.loads(cbor2.dumps(value)) == value)
    check(
        "cbor2 C extension loaded", importlib.util.find_spec("cbor2._cbor2") is not None
    )


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: smoke.py OPENSSL_VERSION", file=sys.stderr)
        return 2
    check(
        f"running as x86_64 (platform.machine() = {platform.machine()})",
        platform.machine() == "x86_64",
    )
    tests = {
        "cryptography": lambda: smoke_cryptography(args[0]),
        "bcrypt": smoke_bcrypt,
        "_argon2_cffi_bindings": smoke_argon2,
        "cbor2": smoke_cbor2,
    }
    ran = 0
    for module, test in tests.items():
        if importlib.util.find_spec(module) is not None:
            test()
            ran += 1
    check(f"{ran} built project(s) exercised", ran > 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
