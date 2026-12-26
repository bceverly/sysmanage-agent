# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""scripts/release-pq-sign.sh: the ML-DSA-87 signature on each release's
checksum list (ROADMAP 28.18), beside the Sigstore attestation.  Uses test
keys made here, never a real one."""

import base64
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release-pq-sign.sh"


def _openssl_has_mldsa():
    if shutil.which("bash") is None or shutil.which("openssl") is None:
        return False
    out = subprocess.run(
        ["openssl", "list", "-signature-algorithms"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    return "ML-DSA-87" in out.upper()


pytestmark = pytest.mark.skipif(
    not _openssl_has_mldsa(), reason="needs bash and OpenSSL 3.5+ (ML-DSA-87)"
)


_UNPINNED = {}


@pytest.fixture(scope="module", autouse=True)
def _unpinned_copy(tmp_path_factory):
    """The repository pins the real release key beside the script (since
    2026-12-26), so `sign` refuses the test keys made here.  The tests run a
    copy of the script in a directory with no pin; the pin itself is tested
    with a pin of their own (test_a_key_other_than_the_pinned_one_is_refused)."""
    copy = tmp_path_factory.mktemp("unpinned") / SCRIPT.name
    shutil.copy2(SCRIPT, copy)
    _UNPINNED["script"] = copy
    yield
    _UNPINNED.clear()


def _run(*args, script=None, env=None):
    full = {k: v for k, v in os.environ.items() if not k.startswith("RELEASE_PQ_")}
    full.update(env or {})
    script = script or _UNPINNED.get("script", SCRIPT)
    return subprocess.run(
        ["bash", str(script), *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
        env=full,
    )


@pytest.fixture
def keys(tmp_path):
    out = tmp_path / "keys"
    result = _run("keygen", out)
    assert result.returncode == 0, result.stderr
    private = out / "release-pq-signing-key.pem"
    assert oct(private.stat().st_mode & 0o777) == "0o600"
    return private, out / "release-pq-public-key.pem"


@pytest.fixture
def release(tmp_path):
    files = tmp_path / "release-files"
    files.mkdir()
    (files / "agent.deb").write_bytes(b"deb bytes")
    (files / "agent.rpm").write_bytes(b"rpm bytes")
    (files / "agent.deb.sha512").write_text("x  agent.deb\n")
    (files / "agent.deb.sha256").write_text("x  agent.deb\n")
    return files


def test_list_covers_release_files_not_checksums(release):
    out = release / "SHA512SUMS.txt"
    assert _run("list", release, out).returncode == 0
    lines = out.read_text().splitlines()
    names = [line.split("  ", 1)[1] for line in lines]
    assert names == ["agent.deb", "agent.rpm"]
    want = hashlib.sha512(b"deb bytes").hexdigest()
    assert lines[0] == f"{want}  agent.deb"


def test_sign_then_verify_and_tamper_is_refused(release, keys):
    private, public = keys
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    signed = _run("sign", sums, env={"RELEASE_PQ_SIGNING_KEY": private.read_text()})
    assert signed.returncode == 0, signed.stderr
    sig = (release / "SHA512SUMS.txt.pq.sig").read_text().strip()
    assert len(base64.b64decode(sig, validate=True)) == 4627
    assert _run("verify", sums, public).returncode == 0
    sums.write_text(sums.read_text() + "0" * 128 + "  evil.deb\n")
    bad = _run("verify", sums, public)
    assert bad.returncode == 1 and "BAD ML-DSA-87" in bad.stderr


def test_signature_by_another_key_is_refused(release, keys, tmp_path):
    private, _public = keys
    other = tmp_path / "other"
    _run("keygen", other)
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    _run("sign", sums, env={"RELEASE_PQ_SIGNING_KEY": private.read_text()})
    assert _run("verify", sums, other / "release-pq-public-key.pem").returncode == 1


def test_garbled_signature_is_refused(release, keys):
    _private, public = keys
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    (release / "SHA512SUMS.txt.pq.sig").write_text("not base64 !!\n")
    assert _run("verify", sums, public).returncode == 1


def test_classical_only_is_accepted_unless_required(release, keys):
    _private, public = keys
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    ok = _run("verify", sums, public)
    assert ok.returncode == 0 and "classical signature only" in ok.stdout
    assert _run("verify", sums, public, "--require").returncode == 1


def test_no_key_warns_or_fails_when_required(release):
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    warned = _run("sign", sums)
    assert warned.returncode == 0 and "::warning::" in warned.stdout
    assert not (release / "SHA512SUMS.txt.pq.sig").exists()
    assert _run("sign", sums, env={"RELEASE_PQ_SIGN_REQUIRED": "1"}).returncode == 1


def test_a_key_other_than_the_pinned_one_is_refused(release, keys, tmp_path):
    """Once the public key is pinned beside the script, a release cannot sign
    with a key nobody trusts."""
    private, public = keys
    copy = tmp_path / "bin"
    copy.mkdir()
    shutil.copy(SCRIPT, copy / "release-pq-sign.sh")
    other = tmp_path / "other"
    _run("keygen", other)
    shutil.copy(other / "release-pq-public-key.pem", copy / "release-pq-public-key.pem")
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    env = {"RELEASE_PQ_SIGNING_KEY": private.read_text()}
    refused = _run("sign", sums, script=copy / "release-pq-sign.sh", env=env)
    assert refused.returncode == 1 and "pinned" in refused.stderr
    shutil.copy(public, copy / "release-pq-public-key.pem")
    assert (
        _run("sign", sums, script=copy / "release-pq-sign.sh", env=env).returncode == 0
    )


def test_a_non_mldsa_key_is_refused(release, tmp_path):
    key = tmp_path / "ed.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True
    )
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    result = _run("sign", sums, env={"RELEASE_PQ_SIGNING_KEY": key.read_text()})
    assert result.returncode == 1 and "ML-DSA-87" in result.stderr


def test_python_verifies_what_openssl_signed(release, keys):
    """The same format as an engine bundle's MANIFEST.pq.sig: cryptography's
    ML-DSA-87 verify over the file's bytes accepts it."""
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    private, public = keys
    sums = release / "SHA512SUMS.txt"
    _run("list", release, sums)
    _run("sign", sums, env={"RELEASE_PQ_SIGNING_KEY": private.read_text()})
    key = serialization.load_pem_public_key(public.read_bytes())
    assert isinstance(key, mldsa.MLDSA87PublicKey)
    sig = base64.b64decode((release / "SHA512SUMS.txt.pq.sig").read_text().strip())
    key.verify(sig, sums.read_bytes())


def test_the_pinned_release_key_is_an_ml_dsa_87_public_key():
    """The key the repository pins is a public key (never a private one) of
    the right algorithm."""
    pinned = ROOT / "scripts" / "release-pq-public-key.pem"
    text = pinned.read_text(encoding="ascii")
    assert "PRIVATE" not in text
    shown = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(pinned), "-noout", "-text"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert shown.returncode == 0, shown.stderr
    assert shown.stdout.startswith("ML-DSA-87 Public-Key")
