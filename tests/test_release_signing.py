# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release's own package signatures (ROADMAP 28.6, 2026-12-22):
scripts/release_signing.py re-signs Alpine packages and writes signed FreeBSD
pkg catalogs, scripts/sign-release-packages.sh runs it (and signify) in the
release job, scripts/sign-rpm-repodata.sh signs repomd.xml.  Lab-proven the
same day: apk-tools 2.14 and 3.0 (Alpine 3.22-3.25) accept a re-signed package
only with the key installed and refuse a tampered one; pkg 2.8.4 (FreeBSD
14.3) accepts the signed catalog, refuses another key's and a tampered one;
dnf (Rocky 9, repo_gpgcheck=1) refuses a tampered or unsigned repomd.xml."""

# pylint: disable=protected-access

import gzip
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load():
    spec = importlib.util.spec_from_file_location(
        "release_signing", SCRIPTS / "release_signing.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rs = _load()
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="bash scripts")


@pytest.fixture(scope="module", name="key")
def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _pem(key, path):
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())  # fmt: skip
    )
    return str(path)


def _apk(pkgdesc=b"test"):
    """An apk v2 package as abuild writes it: signature, control, data."""
    pkginfo = (
        b"pkgname = demo\npkgver = 1.0-r0\npkgdesc = " + pkgdesc + b"\narch = noarch\n"
    )
    sign = gzip.compress(rs._tar([(".SIGN.RSA.throwaway.rsa.pub", b"sig")], cut=True))
    control = gzip.compress(rs._tar([(".PKGINFO", pkginfo)], cut=True))
    data = gzip.compress(rs._tar([("usr/share/demo", b"hello")]))
    return sign + control + data


def test_a_resigned_apk_verifies_with_the_release_key_over_its_control_stream(key):
    # One package: gzip stamps the current second into each header, so two
    # builds straddling a second differ (a CI flake on 2026-12-23).
    original = _apk()
    signed = rs.resign_apk(original, key, "sysmanage-release")
    members = rs.gzip_members(signed)
    assert len(members) == 3
    assert rs._names(members[0]) == [".SIGN.RSA256.sysmanage-release.rsa.pub"]
    # control and data are untouched: only the first stream changed
    assert members[1:] == rs.gzip_members(original)[1:]
    rs.verify_apk(signed, rs.public_pem(key), "sysmanage-release")


def test_a_changed_control_stream_or_another_key_fails_verification(key):
    signed = rs.resign_apk(_apk(), key, "sysmanage-release")
    members = rs.gzip_members(signed)
    tampered = members[0] + rs.gzip_members(_apk(b"evil"))[1] + members[2]
    with pytest.raises(InvalidSignature):
        rs.verify_apk(tampered, rs.public_pem(key), "sysmanage-release")
    other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    with pytest.raises(InvalidSignature):
        rs.verify_apk(signed, rs.public_pem(other), "sysmanage-release")


def test_only_a_signed_apk_v2_package_is_resigned(key):
    with pytest.raises(ValueError):
        rs.resign_apk(gzip.compress(b"not a package"), key, "x")
    members = rs.gzip_members(_apk())
    with pytest.raises(ValueError):  # no signature stream first
        rs.resign_apk(b"".join(members[1:]) + members[2], key, "x")


def test_apk_sign_rewrites_each_file_in_place(tmp_path, key):
    path = tmp_path / "demo-alpine325.apk"
    path.write_bytes(_apk())
    rs.apk_sign(key, "sysmanage-release", [str(path)])
    rs.verify_apk(path.read_bytes(), rs.public_pem(key), "sysmanage-release")
    assert not (tmp_path / "demo-alpine325.apk.tmp").exists()


@pytest.mark.parametrize(
    "manifest, filename, abi",
    [
        ({"arch": "FreeBSD:15:amd64"}, "x-freebsd15.pkg", "FreeBSD:15:amd64"),
        ({"arch": "FreeBSD:*:amd64"}, "x-1.0-freebsd14.pkg", "FreeBSD:14:amd64"),
        (
            {"abi": "FreeBSD:*:aarch64"},
            "x-1.0-freebsd15-aarch64.pkg",
            "FreeBSD:15:aarch64",
        ),
        ({"arch": "FreeBSD:*:amd64"}, "x-1.0.pkg", None),  # the legacy copy
        ({"arch": "Darwin:24:arm64"}, "x-freebsd14.pkg", None),
        ({}, "x-freebsd14.pkg", None),
    ],
)
def test_each_package_goes_to_its_abi_repository(manifest, filename, abi):
    assert rs.abi_of(manifest, filename) == abi


def _freebsd_pkg(path, arch="FreeBSD:*:amd64"):
    """A FreeBSD package as our builds make it: zstd tar, a compact manifest
    without desc or deps, then the full one."""
    compact = {"name": "sysmanage-agent", "origin": "sysutils/sysmanage-agent",
               "version": "1.0", "comment": "agent", "arch": arch, "prefix": "/usr/local",
               "maintainer": "m@example.invalid", "www": "https://example.invalid",
               "flatsize": 10}  # fmt: skip
    full = dict(compact, desc="the agent", deps={"sudo": {"origin": "security/sudo",
                "version": "1.9"}}, files={"/usr/local/bin/x": "1$abc"},
                scripts={"post-install": "true"})  # fmt: skip
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, body in (("+COMPACT_MANIFEST", compact), ("+MANIFEST", full)):
            data = json.dumps(body).encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        info = tarfile.TarInfo("/usr/local/bin/x")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    subprocess.run(["zstd", "-q", "-o", str(path)], input=raw.getvalue(), check=True)


@POSIX_ONLY  # the ABI folder names hold ":"
@pytest.mark.skipif(shutil.which("zstd") is None, reason="needs zstd")
def test_the_freebsd_catalog_is_signed_as_pkg_checks_it(tmp_path, key):
    source = tmp_path / "sysmanage-agent-1.0-freebsd14.pkg"
    _freebsd_pkg(source)
    (tmp_path / "sysmanage-agent-1.0-macos.pkg").write_bytes(b"xar!")
    out = tmp_path / "repo"
    stored = rs.pkg_repo(
        key, str(out), [str(source), str(tmp_path / "sysmanage-agent-1.0-macos.pkg")]
    )
    assert stored == {"FreeBSD:14:amd64": ["All/sysmanage-agent-1.0.pkg"]}
    folder = out / "FreeBSD:14:amd64"
    assert sorted(os.listdir(folder)) == [
        "All",
        "data.pkg",
        "meta",
        "meta.conf",
        "packagesite.pkg",
    ]
    with tarfile.open(
        fileobj=io.BytesIO(gzip.decompress((folder / "packagesite.pkg").read_bytes()))
    ) as tar:
        signature = tar.extractfile("signature").read()
        catalog = tar.extractfile("packagesite.yaml").read()
    # pkg signs the hex SHA-256 of the catalog, and the signature ends in NUL
    assert signature.endswith(b"\0")
    key.public_key().verify(signature[:-1], hashlib.sha256(catalog).hexdigest().encode(),
                            padding.PKCS1v15(), hashes.SHA256())  # fmt: skip
    entry = json.loads(catalog)
    # desc is a NOT NULL catalog column and deps must reach pkg; file lists
    # and scripts stay out, as pkg repo leaves them out
    assert entry["desc"] == "the agent" and "sudo" in entry["deps"]
    assert "files" not in entry and "scripts" not in entry
    assert entry["path"] == entry["repopath"] == "All/sysmanage-agent-1.0.pkg"
    assert entry["sum"] == rs.pkg_sum(str(folder / "All/sysmanage-agent-1.0.pkg"))
    assert entry["pkgsize"] == source.stat().st_size


def test_the_command_line_writes_the_public_key(tmp_path, key):
    pem = _pem(key, tmp_path / "k.pem")
    assert rs.main(["public", pem, str(tmp_path / "k.pub")]) == 0
    assert (tmp_path / "k.pub").read_bytes() == rs.public_pem(key)
    assert rs.main(["nonsense", pem, "x"]) == 2
    assert rs.main(["apk-sign"]) == 2


def _run(script, *args, env=None):
    full = {k: v for k, v in os.environ.items() if not k.endswith("_KEY")}
    full.update(env or {})
    return subprocess.run(["bash", str(SCRIPTS / script), *map(str, args)],
                          env=full, capture_output=True, text=True, check=False)  # fmt: skip


@POSIX_ONLY
def test_a_release_without_a_signing_key_refuses_to_publish(tmp_path):
    files = tmp_path / "rf"
    files.mkdir()
    (files / "demo-alpine325.apk").write_bytes(_apk())
    done = _run("sign-release-packages.sh", files, tmp_path / "out",
                env={"RELEASE_SIGN_REQUIRED": "1"})  # fmt: skip
    assert done.returncode == 1
    assert "ALPINE_SIGNING_KEY is not set" in done.stdout
    # outside a release (a local run): a warning, the package left as built
    done = _run("sign-release-packages.sh", files, tmp_path / "out")
    assert done.returncode == 0 and "::warning::ALPINE_SIGNING_KEY" in done.stdout


@POSIX_ONLY
def test_the_release_script_signs_apks_and_rewrites_their_checksums(tmp_path, key):
    files = tmp_path / "rf"
    files.mkdir()
    apk = files / "demo-alpine325.apk"
    apk.write_bytes(_apk())
    (files / "demo-alpine325.apk.sha256").write_text("stale  demo-alpine325.apk\n")
    pem = _pem(key, tmp_path / "k.pem")
    done = _run("sign-release-packages.sh", files, tmp_path / "out",
                env={"RELEASE_SIGN_REQUIRED": "1",
                     "ALPINE_SIGNING_KEY": Path(pem).read_text(encoding="ascii")})  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    rs.verify_apk(apk.read_bytes(), rs.public_pem(key), "sysmanage-release")
    digest = hashlib.sha256(apk.read_bytes()).hexdigest()
    assert (files / "demo-alpine325.apk.sha256").read_text().split()[0] == digest
    assert (
        tmp_path / "out/alpine/sysmanage-release.rsa.pub"
    ).read_bytes() == rs.public_pem(key)


@POSIX_ONLY
def test_repomd_signing_refuses_a_release_without_a_key_and_drops_stale_signatures(
    tmp_path,
):
    repodata = tmp_path / "rpm/el9/x86_64/repodata"
    repodata.mkdir(parents=True)
    (repodata / "repomd.xml").write_text("<repomd/>")
    (repodata / "repomd.xml.asc").write_text("stale")
    done = _run(
        "sign-rpm-repodata.sh", tmp_path / "rpm", env={"APT_SIGN_REQUIRED": "1"}
    )
    assert done.returncode == 1
    done = _run("sign-rpm-repodata.sh", tmp_path / "rpm")
    assert done.returncode == 0
    # a signature over an older repomd.xml would read as tampering
    assert not (repodata / "repomd.xml.asc").exists()


@POSIX_ONLY
@pytest.mark.skipif(shutil.which("gpg") is None, reason="needs gpg")
def test_repomd_xml_gets_a_detached_signature_that_verifies(tmp_path):
    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    env = {"GNUPGHOME": str(home)}
    subprocess.run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key",
                    "Test <t@example.invalid>", "rsa2048", "sign", "never"],
                   env={**os.environ, **env}, check=True, capture_output=True)  # fmt: skip
    repodata = tmp_path / "rpm/el9/x86_64/repodata"
    repodata.mkdir(parents=True)
    (repodata / "repomd.xml").write_text("<repomd/>")
    done = _run("sign-rpm-repodata.sh", tmp_path / "rpm",
                env={**env, "APT_SIGNING_KEY_ID": "t@example.invalid", "APT_SIGN_REQUIRED": "1"})  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    assert "signed 1 repomd.xml" in done.stdout
    (repodata / "repomd.xml").write_text("<repomd>changed</repomd>")
    check = subprocess.run(["gpg", "--batch", "--verify", str(repodata / "repomd.xml.asc"),
                            str(repodata / "repomd.xml")], env={**os.environ, **env},
                           capture_output=True, check=False)  # fmt: skip
    assert check.returncode != 0
