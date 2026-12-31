# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The release checks what it pulls back from R2 before re-signing it
(ROADMAP 28.39): scripts/verify_pulled_repo.py, with a throwaway GnuPG key
and the real gpgv.  The same file in sysmanage-agent and sysmanage (copied
by scripts/sync_repo_tooling.py with the script)."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "build-and-release.yml"
_SPEC = importlib.util.spec_from_file_location(
    "verify_pulled_repo", ROOT / "scripts" / "verify_pulled_repo.py"
)
vpr = importlib.util.module_from_spec(_SPEC)
sys.modules["verify_pulled_repo"] = vpr
_SPEC.loader.exec_module(vpr)

needs_gpg = pytest.mark.skipif(
    not (shutil.which("gpg") and shutil.which("gpgv")), reason="needs gpg and gpgv"
)


def _gpg(home: Path, *args: str, data: bytes | None = None) -> bytes:
    env = dict(os.environ, GNUPGHOME=str(home))
    return subprocess.run(
        [
            "gpg",
            "--batch",
            "--quiet",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            *args,
        ],
        input=data,
        env=env,
        capture_output=True,
        check=True,
    ).stdout


def _key(tmp_path: Path, name: str) -> tuple[Path, Path]:
    """A throwaway signing key: (its GNUPGHOME, its public keyring)."""
    home = tmp_path / f"gnupg-{name}"
    home.mkdir(mode=0o700)
    _gpg(
        home,
        "--quick-gen-key",
        f"{name} test <{name}@example.invalid>",
        "ed25519",
        "sign",
        "never",
    )
    keyring = tmp_path / f"{name}.gpg"
    keyring.write_bytes(_gpg(home, "--export"))
    return home, keyring


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _publish(root: Path, home: Path, debs: dict) -> None:
    """A pool plus a signed index for it, as build-apt-repo.sh leaves it."""
    stanzas = []
    for rel, data in debs.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        stanzas.append(
            f"Package: x\nFilename: {rel}\nSize: {len(data)}\nSHA256: {_sha(data)}\n"
        )
    suite = root / "dists" / "stable"
    packages = suite / "main" / "binary-amd64" / "Packages"
    packages.parent.mkdir(parents=True, exist_ok=True)
    packages.write_text("\n".join(stanzas), encoding="utf-8")
    body = packages.read_bytes()
    release = (
        "Origin: SysManage\nSuite: stable\nSHA256:\n"
        f" {_sha(body)} {len(body)} main/binary-amd64/Packages\n"
    )
    (suite / "InRelease").write_bytes(_gpg(home, "--clearsign", data=release.encode()))


@pytest.fixture(name="signer")
def fixture_signer(tmp_path):
    return _key(tmp_path, "release")


@pytest.fixture(name="repo")
def fixture_repo(tmp_path, signer):
    root = tmp_path / "repo" / "agent" / "deb"
    _publish(
        root,
        signer[0],
        {
            "pool/main/s/sysmanage-agent/sysmanage-agent_1.0_all.deb": b"deb one",
            "pool/main/s/sysmanage-agent/sysmanage-agent_1.1_all.deb": b"deb two",
        },
    )
    return root


@needs_gpg
def test_a_pool_that_matches_its_signed_index_passes(repo, signer):
    assert not vpr.check_deb(repo, signer[1])
    assert len(list((repo / "pool").rglob("*.deb"))) == 2


@needs_gpg
def test_a_package_planted_in_the_pool_is_left_out(repo, signer, capsys):
    planted = repo / "pool" / "main" / "e" / "evil" / "evil_1.0_all.deb"
    planted.parent.mkdir(parents=True)
    planted.write_bytes(b"backdoor")
    assert vpr.check_deb(repo, signer[1]) == ["pool/main/e/evil/evil_1.0_all.deb"]
    assert not planted.exists()
    assert "no signed index lists it" in capsys.readouterr().out


@needs_gpg
def test_a_replaced_package_is_left_out(repo, signer):
    deb = (
        repo / "pool" / "main" / "s" / "sysmanage-agent" / "sysmanage-agent_1.0_all.deb"
    )
    deb.write_bytes(b"deb one, backdoored")
    assert vpr.check_deb(repo, signer[1]) == [deb.relative_to(repo).as_posix()]
    assert not deb.exists()


@needs_gpg
def test_an_index_changed_after_signing_stops_the_release(repo, signer):
    packages = repo / "dists" / "stable" / "main" / "binary-amd64" / "Packages"
    packages.write_text(
        packages.read_text() + "\nPackage: evil\nFilename: pool/e.deb\nSHA256: 00\n"
    )
    with pytest.raises(SystemExit, match="does not match the signed Release"):
        vpr.check_deb(repo, signer[1])


@needs_gpg
def test_an_index_signed_by_another_key_stops_the_release(repo, tmp_path):
    _, other = _key(tmp_path, "other")
    with pytest.raises(SystemExit, match="not signed by the release key"):
        vpr.check_deb(repo, other)


@needs_gpg
def test_a_missing_index_with_packages_stops_the_release(repo, signer):
    (repo / "dists" / "stable" / "InRelease").unlink()
    with pytest.raises(SystemExit, match="missing or not signed"):
        vpr.check_deb(repo, signer[1])


def test_an_empty_pool_needs_no_index(tmp_path):
    assert not vpr.check_deb(tmp_path / "deb", tmp_path / "none.gpg")


def test_release_and_packages_parsers():
    release = "Origin: x\nMD5Sum:\n aa 1 main/binary-amd64/Packages\nSHA256:\n bb 2 main/binary-amd64/Packages\n"
    assert vpr.release_sha256(release) == {"main/binary-amd64/Packages": "bb"}
    packages = "Package: a\nFilename: pool/a.deb\nSHA256: CC\n\nPackage: b\nDescription: x\n y\n"
    assert vpr.packages_sha256(packages) == {"pool/a.deb": "cc"}


def _fake_rpmkeys(monkeypatch, verdicts: dict):
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        if "--import" in argv:
            return subprocess.CompletedProcess(argv, 0, "", "")
        name = Path(argv[-1]).name
        ok, out = verdicts[name]
        return subprocess.CompletedProcess(argv, 0 if ok else 1, out, "")

    monkeypatch.setattr(vpr.subprocess, "run", run)
    return calls


def test_pulled_rpms_without_the_release_signature_are_left_out(tmp_path, monkeypatch):
    root = tmp_path / "rpm"
    for name in ("good.rpm", "unsigned.rpm", "otherkey.rpm"):
        (root / "el9" / "x86_64").mkdir(parents=True, exist_ok=True)
        (root / "el9" / "x86_64" / name).write_bytes(b"rpm")
    calls = _fake_rpmkeys(
        monkeypatch,
        {
            "good.rpm": (
                True,
                "Header V4 EdDSA/SHA512 Signature, key ID 1: OK\nHeader SHA256 digest: OK\n",
            ),
            "unsigned.rpm": (
                False,
                "Header SHA256 digest: OK\nPayload SHA256 digest: OK\n",
            ),
            "otherkey.rpm": (
                False,
                "Header V4 RSA/SHA256 Signature, key ID 2: NOKEY\n",
            ),
        },
    )
    refused = vpr.check_rpm(root, tmp_path / "pub.asc")
    assert sorted(refused) == ["el9/x86_64/otherkey.rpm", "el9/x86_64/unsigned.rpm"]
    assert (root / "el9" / "x86_64" / "good.rpm").exists()
    assert not (root / "el9" / "x86_64" / "unsigned.rpm").exists()
    assert any("_pkgverify_level signature" in a for a in calls[1])


def test_the_releases_check_the_pull_before_signing():
    text = WORKFLOW.read_text(encoding="utf-8")
    pull = re.search(r's3sync "s3://\$\{R2_BUCKET\}/(agent|server)/deb/"', text)
    assert pull
    check_deb = text.index('verify_pulled_repo.py" deb')
    build_index = text.index('/scripts/build-apt-repo.sh" repo/')
    assert pull.start() < check_deb < build_index
    rpm_pull = re.search(r's3sync "s3://\$\{R2_BUCKET\}/(agent|server)/rpm/"', text)
    if rpm_pull:
        check_rpm = text.index('verify_pulled_repo.py" rpm')
        assert rpm_pull.start() < check_rpm < text.index("rpmsign --resign")
