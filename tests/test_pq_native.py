# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The C fallback for ML-KEM / ML-DSA (src/security/pq_native.py).

Proves it is interchangeable with cryptography's OpenSSL implementation in
both directions -- same keys from the same seeds, each side's output accepted
by the other -- and that the channel opens with either backend on either end.
Built once per session with the repository's own build script; skipped where
no C compiler or Python headers are available.
"""

# pylint: disable=protected-access,redefined-outer-name

import os
import shutil
import subprocess  # nosec B404
import sys
import sysconfig

import pytest
from cryptography.exceptions import InvalidSignature

from src.security import pq_channel, pq_native

BUILD = pq_native._HERE / "build.py"


def _have_toolchain() -> bool:
    include = sysconfig.get_paths()["include"]
    compiler = os.environ.get("CC") or "cc"
    return (
        sys.platform != "win32"
        and shutil.which(compiler.split()[0]) is not None
        and os.path.isfile(os.path.join(include, "Python.h"))
    )


@pytest.fixture(scope="module")
def native():
    """The extension, built for this interpreter."""
    if not _have_toolchain():
        pytest.skip("no C compiler or Python headers here")
    done = subprocess.run(  # nosec B603
        [sys.executable, "-I", str(BUILD), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    pq_native._native.cache_clear()
    assert pq_native.modules() is not None
    return pq_native


@pytest.fixture
def ossl():
    """cryptography's own modules, where its OpenSSL has them."""
    modules = pq_channel._cryptography_modules()
    if modules is None or not pq_channel._works(*modules):
        pytest.skip("this cryptography has no ML-KEM / ML-DSA")
    return modules


def test_kem_interoperates_both_ways(native, ossl):
    ossl_kem, _ = ossl
    theirs = ossl_kem.MLKEM768PrivateKey.generate()
    ours = native.MLKEM768PrivateKey.from_seed_bytes(theirs.private_bytes_raw())
    raw = theirs.public_key().public_bytes_raw()
    assert ours.public_key().public_bytes_raw() == raw
    secret, ciphertext = native.MLKEM768PublicKey.from_public_bytes(raw).encapsulate()
    assert theirs.decapsulate(ciphertext) == secret
    secret, ciphertext = theirs.public_key().encapsulate()
    assert ours.decapsulate(ciphertext) == secret


def test_dsa_interoperates_both_ways(native, ossl):
    _, ossl_dsa = ossl
    theirs = ossl_dsa.MLDSA87PrivateKey.generate()
    ours = native.MLDSA87PrivateKey.from_seed_bytes(theirs.private_bytes_raw())
    raw = theirs.public_key().public_bytes_raw()
    assert ours.public_key().public_bytes_raw() == raw
    theirs.public_key().verify(ours.sign(b"hello"), b"hello")
    native.MLDSA87PublicKey.from_public_bytes(raw).verify(theirs.sign(b"hi"), b"hi")


def test_bad_signatures_raise_invalid_signature(native):
    key = native.MLDSA87PrivateKey.generate()
    signature = key.sign(b"message")
    public = key.public_key()
    public.verify(signature, b"message")
    for data, sig in (
        (b"messagE", signature),
        (b"message", signature[:-1]),
        (b"message", bytes([signature[0] ^ 1]) + signature[1:]),
    ):
        with pytest.raises(InvalidSignature):
            public.verify(sig, data)


def test_tampered_ciphertext_gives_another_secret(native):
    key = native.MLKEM768PrivateKey.generate()
    secret, ciphertext = key.public_key().encapsulate()
    tampered = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    assert key.decapsulate(tampered) != secret
    with pytest.raises(ValueError):
        key.decapsulate(ciphertext[:-1])


def test_malformed_keys_are_refused(native):
    with pytest.raises(ValueError):
        native.MLKEM768PublicKey.from_public_bytes(b"\0" * 10)
    with pytest.raises(ValueError):
        native.MLKEM768PublicKey(b"\xff" * 1184).encapsulate()  # modulus check
    with pytest.raises(ValueError):
        native.MLDSA87PublicKey.from_public_bytes(b"\0" * 10)
    with pytest.raises(ValueError):
        native.MLDSA87PrivateKey.from_seed_bytes(b"\0" * 31)
    with pytest.raises(ValueError):
        native.MLKEM768PrivateKey.from_seed_bytes(b"\0" * 63)


def _handshake(agent_modules, server_modules, monkeypatch):
    """A full channel handshake, each side on the modules given."""
    _, server_dsa = server_modules
    signing_key = server_dsa.MLDSA87PrivateKey.generate()

    monkeypatch.setattr(pq_channel, "_pq_modules", lambda: agent_modules)
    client = pq_channel.ClientHandshake()
    hello = client.hello()
    monkeypatch.setattr(pq_channel, "_pq_modules", lambda: server_modules)
    server = pq_channel.ServerHandshake(signing_key)
    server_hello = server.reply(hello)
    monkeypatch.setattr(pq_channel, "_pq_modules", lambda: agent_modules)
    pin = pq_channel.key_sha256(signing_key.public_key().public_bytes_raw())
    finish = client.finish(server_hello, pin)
    monkeypatch.setattr(pq_channel, "_pq_modules", lambda: server_modules)
    server_finish, server_session = server.accept(finish)
    client_session = client.complete(server_finish)
    assert server_session.open(client_session.seal("up")) == "up"
    assert client_session.open(server_session.seal("down")) == "down"


@pytest.mark.parametrize(
    "agent_side,server_side",
    [("native", "native"), ("native", "ossl"), ("ossl", "native")],
)
def test_channel_opens_across_backends(
    native, ossl, agent_side, server_side, monkeypatch
):
    pick = {"native": native.modules(), "ossl": ossl}
    _handshake(pick[agent_side], pick[server_side], monkeypatch)


def test_falls_back_to_native_when_cryptography_lacks_them(native, monkeypatch):
    monkeypatch.setattr(pq_channel, "_cryptography_modules", lambda: None)
    pq_channel._pq_modules.cache_clear()
    try:
        assert pq_channel.supported()
        assert pq_channel.backend() == "native"
    finally:
        pq_channel._pq_modules.cache_clear()


def test_none_when_neither_is_available(monkeypatch):
    monkeypatch.setattr(pq_channel, "_cryptography_modules", lambda: None)
    monkeypatch.setattr(pq_channel, "_native_modules", lambda: None)
    pq_channel._pq_modules.cache_clear()
    try:
        assert not pq_channel.supported()
        assert pq_channel.backend() == "none"
    finally:
        pq_channel._pq_modules.cache_clear()


def test_build_reports_a_missing_compiler(tmp_path):
    done = subprocess.run(  # nosec B603
        [sys.executable, "-I", str(BUILD), "--cc", str(tmp_path / "no-such-cc")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 1
    assert "Install a C compiler" in done.stderr


def test_pkcs8_seed_form_matches_cryptography(ossl):
    from cryptography.hazmat.primitives import serialization

    _, ossl_dsa = ossl
    key = ossl_dsa.MLDSA87PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    assert pq_native.mldsa87_seed_from_pem(pem) == key.private_bytes_raw()
    assert pq_native.mldsa87_seed_to_pem(key.private_bytes_raw()) == pem


def test_pkcs8_reader_refuses_other_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    other = ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    good = pq_native.mldsa87_seed_to_pem(b"\1" * 32)
    for bad in (other, b"junk", good.replace(b"MDQ", b"M!Q"), good[:40] + good[44:]):
        with pytest.raises(ValueError):
            pq_native.mldsa87_seed_from_pem(bad)


def test_the_arch_check_passes_here_with_the_x86_64_digest():
    """scripts/pqnative_arch_check.py is what CI runs for aarch64, riscv64,
    ppc64le and s390x (pq-native-arch.yml); here it proves its expected digest is still this
    module's, so a change to the C code fails before those jobs do."""
    if not _have_toolchain():
        pytest.skip("no C compiler or Python headers here")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run(  # nosec B603
        # nosemgrep: dangerous-subprocess-use-tainted-env-args -- CC from the developer's or CI's own environment selects the compiler under test
        [sys.executable, "-I", os.path.join(root, "scripts", "pqnative_arch_check.py"),
         "--cc", os.environ.get("CC") or "cc", os.path.join(root, "src/security/pqnative")],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_arch_check_splits_into_cross_and_prove(tmp_path):
    """pq-native-arch.yml compiles with --cross on x86_64 and runs --prove
    under QEMU; here both halves run on one machine, so a module written by
    --cross must pass --prove, and --python-include must reach the compiler."""
    if not _have_toolchain():
        pytest.skip("no C compiler or Python headers here")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "scripts", "pqnative_arch_check.py")
    module = tmp_path / "out" / "_pqnative.so"
    for args in (
        ["--cc", os.environ.get("CC") or "cc",
         "--python-include", sysconfig.get_paths()["include"],
         "--cross", str(module), os.path.join(root, "src/security/pqnative")],
        ["--prove", str(module)],
    ):  # fmt: skip
        done = subprocess.run(  # nosec B603
            # nosemgrep: dangerous-subprocess-use-tainted-env-args -- CC from the developer's or CI's own environment selects the compiler under test
            [sys.executable, "-I", script] + args,
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert done.returncode == 0, done.stdout + done.stderr
    assert module.is_file()
    assert "known-answer digest" in done.stdout
