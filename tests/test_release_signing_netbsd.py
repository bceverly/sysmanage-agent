# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""NetBSD package signatures (ROADMAP 28.6, 2026-12-31): release_signing.py
wraps each sysmanage NetBSD package in pkg_install's X.509 format (what
pkg_admin x509-sign-package writes), deterministically, and the agent's
self-upgrade reads such a package and has pkg_add require the signature when
the host trusts /etc/sysmanage-pkg.crt.  Checked locally against
pkg_install's own verification code (lib/pkcs7.c easy_pkcs7_verify and
lib/pkg_signature.c parse_hash_file, compiled against OpenSSL 3.5)."""

# pylint: disable=protected-access

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from src.sysmanage_agent.operations import agent_self_upgrade as up

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="bash scripts")


def _real_openssl() -> bool:
    """pkg_add's check needs OpenSSL; OpenBSD's LibreSSL refuses the
    self-signed certificate (see release_signing._require_real_openssl)."""
    if shutil.which("openssl") is None:
        return False
    done = subprocess.run(["openssl", "version"], capture_output=True, check=False)
    return done.stdout.startswith(b"OpenSSL")


NEEDS_OPENSSL = pytest.mark.skipif(
    not _real_openssl(), reason="needs OpenSSL (not LibreSSL), as pkg_add does"
)


def _load():
    spec = importlib.util.spec_from_file_location(
        "release_signing", SCRIPTS / "release_signing.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rs = _load()


@pytest.fixture(scope="module", name="key")
def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def _pem(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _package(name="sysmanage-agent-3.16.1.80", opsys="NetBSD", payload=b"x" * 200000):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member, data in (
            ("+CONTENTS", f"@name {name}\n@cwd /usr/pkg\nbin/x\n".encode()),
            ("+BUILD_INFO", f"OPSYS={opsys}\nMACHINE_ARCH=x86_64\n".encode()),
            ("bin/x", payload),
        ):
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_the_certificate_is_what_pkg_install_accepts_and_the_same_each_time(key):
    pem = rs.netbsd_certificate(key)
    assert pem == rs.netbsd_certificate(key)
    cert = x509.load_pem_x509_certificate(pem)
    assert (
        cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    )
    usages = set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    # lib/pkcs7.c: exactly code signing + e-mail protection, never a CA
    assert usages == {
        ExtendedKeyUsageOID.CODE_SIGNING,
        ExtendedKeyUsageOID.EMAIL_PROTECTION,
    }


def test_the_hash_file_is_pkg_install_version_1():
    data = os.urandom(70000)
    text = rs.netbsd_hash_file(data, "sysmanage-agent-1").decode()
    lines = text.splitlines()
    assert lines[:7] == ["pkgsrc signature", "", "version: 1", "pkgname: sysmanage-agent-1",
                         "algorithm: SHA512", "block size: 65536", "file size: 70000"]  # fmt: skip
    assert len(lines) == 8 + 2 + 1 and text.endswith("end pkgsrc signature\n")


def test_a_package_of_whole_blocks_gets_a_block_size_pkg_add_can_check():
    # pkg_add reads the last block as size % block size (0 here)
    assert b"block size: 65535\n" in rs.netbsd_hash_file(b"\0" * 131072, "p")


@NEEDS_OPENSSL
def test_signing_is_deterministic_and_verifies(key, tmp_path):
    cert = rs.netbsd_certificate(key)
    (tmp_path / "c.crt").write_bytes(cert)
    data = _package()
    signed = rs.netbsd_sign(data, key, cert, "sysmanage-agent-3.16.1.80.tgz")
    assert signed == rs.netbsd_sign(data, key, cert, "sysmanage-agent-3.16.1.80.tgz")
    # a re-run over the signed file signs the package inside: same bytes
    assert signed == rs.netbsd_sign(signed, key, cert, "sysmanage-agent-3.16.1.80.tgz")
    names = [name for name, _ in rs.ar_members(signed)]
    assert names == ["+PKG_HASH", "+PKG_SIGNATURE", "sysmanage-agent-3.16.1.80.tgz"]
    assert rs.ar_members(signed)[2][1] == data
    rs.netbsd_verify(signed, str(tmp_path / "c.crt"))


@NEEDS_OPENSSL
def test_another_key_and_tampering_are_refused(key, tmp_path):
    cert = rs.netbsd_certificate(key)
    signed = rs.netbsd_sign(_package(), key, cert, "sysmanage-agent-3.16.1.80.tgz")
    other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    (tmp_path / "other.crt").write_bytes(rs.netbsd_certificate(other))
    with pytest.raises(ValueError, match="does not verify"):
        rs.netbsd_verify(signed, str(tmp_path / "other.crt"))
    (tmp_path / "c.crt").write_bytes(cert)
    tampered = bytearray(signed)
    tampered[-50] ^= 1
    with pytest.raises(ValueError, match="PKG_HASH"):
        rs.netbsd_verify(bytes(tampered), str(tmp_path / "c.crt"))


def test_only_sysmanage_netbsd_packages_are_signed(key):
    with pytest.raises(ValueError, match="not a NetBSD package"):
        rs.netbsd_sign(
            _package(opsys="OpenBSD"), key, rs.netbsd_certificate(key), "a.tgz"
        )
    assert rs.netbsd_package_name(b"not a package") is None


@NEEDS_OPENSSL
def test_files_are_signed_in_place_and_others_skipped(key, tmp_path):
    agent = tmp_path / "sysmanage-agent-3.16.1.80-netbsd11.tgz"
    server = tmp_path / "sysmanage-3.16.1.80-netbsd.tgz"
    openbsd = tmp_path / "sysmanage-3.16.1.80-openbsd80.tgz"
    agent.write_bytes(_package())
    server.write_bytes(_package("sysmanage-3.16.1.80"))
    # built once: gzip stamps the current second, so a second build can differ
    openbsd_package = _package("sysmanage-3.16.1.80p0", opsys="OpenBSD")
    openbsd.write_bytes(openbsd_package)
    count = rs.netbsd_sign_files(key, str(tmp_path / "c.crt"), [str(agent), str(server),
                                                                 str(openbsd)])  # fmt: skip
    assert count == 2
    assert agent.read_bytes().startswith(b"!<arch>\n")
    assert server.read_bytes().startswith(b"!<arch>\n")
    assert openbsd.read_bytes() == openbsd_package


@POSIX_ONLY
def test_libressl_stops_the_check_with_the_reason(key, tmp_path, monkeypatch):
    fake = tmp_path / "bin" / "openssl"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\necho 'LibreSSL 4.4.0'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    cert = rs.netbsd_certificate(key)
    signed = rs.netbsd_sign(_package(), key, cert, "sysmanage-agent-3.16.1.80.tgz")
    (tmp_path / "c.crt").write_bytes(cert)
    with pytest.raises(RuntimeError, match="needs OpenSSL.*LibreSSL 4.4.0"):
        rs.netbsd_verify(signed, str(tmp_path / "c.crt"))


@NEEDS_OPENSSL
def test_the_companion_packages_are_signed_with_the_same_certificate(key, tmp_path):
    # the release's NetBSD companions (2026-12-31): sysmanage-nginx (NetBSD
    # 10 VM build and the riscv64 cross build) and the cross-built stand-ins
    companions = {
        "sysmanage-nginx-3.16.1.80-netbsd.tgz": "sysmanage-nginx-3.16.1.80",
        "sysmanage-nginx-3.16.1.80-netbsd11-riscv64.tgz": "sysmanage-nginx-3.16.1.80",
        "sysmanage-sudo-1.9.17p2-netbsd11-riscv64.tgz": "sysmanage-sudo-1.9.17p2",
        "sysmanage-postgresql18-server-18.7-netbsd11-riscv64.tgz":
            "sysmanage-postgresql18-server-18.7",
    }  # fmt: skip
    for file, name in companions.items():
        (tmp_path / file).write_bytes(_package(name))
    count = rs.netbsd_sign_files(
        key, str(tmp_path / "c.crt"), [str(tmp_path / f) for f in companions]
    )
    assert count == len(companions)
    for file in companions:
        rs.netbsd_verify((tmp_path / file).read_bytes(), str(tmp_path / "c.crt"))


@NEEDS_OPENSSL
def test_a_file_named_like_ours_with_someone_elses_package_is_skipped(key, tmp_path):
    # the file name passes, the @name inside does not: never signed
    foreign = tmp_path / "sysmanage-nginx-1.0-netbsd.tgz"
    foreign.write_bytes(_package("nginx-1.29.0"))
    other = tmp_path / "sysmanage-signtest-0.0.1.tgz"
    other.write_bytes(_package("sysmanage-signtest-0.0.1"))
    assert rs.netbsd_sign_files(key, str(tmp_path / "c.crt"), [str(foreign),
                                                               str(other)]) == 0  # fmt: skip
    assert foreign.read_bytes() == _package("nginx-1.29.0")
    assert other.read_bytes() == _package("sysmanage-signtest-0.0.1")


def _run(*args, env=None):
    full = {k: v for k, v in os.environ.items() if not k.endswith("_KEY")}
    full.update(env or {})
    return subprocess.run(["bash", str(SCRIPTS / "sign-release-packages.sh"), *map(str, args)],
                          env=full, capture_output=True, text=True, check=False)  # fmt: skip


@POSIX_ONLY
@NEEDS_OPENSSL
def test_the_release_script_signs_netbsd_packages_and_rewrites_checksums(key, tmp_path):
    files = tmp_path / "rf"
    files.mkdir()
    pkg = files / "sysmanage-agent-3.16.1.80.tgz"
    pkg.write_bytes(_package())
    (files / "sysmanage-agent-3.16.1.80.tgz.sha256").write_text("stale  x\n")
    done = _run(files, tmp_path / "out", env={"RELEASE_SIGN_REQUIRED": "1",
                                              "NETBSD_PKG_SIGNING_KEY": _pem(key)})  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    crt = tmp_path / "out/netbsd/sysmanage-pkg.crt"
    rs.netbsd_verify(pkg.read_bytes(), str(crt))
    digest = __import__("hashlib").sha256(pkg.read_bytes()).hexdigest()
    assert (files / "sysmanage-agent-3.16.1.80.tgz.sha256").read_text().split()[
        0
    ] == digest


@POSIX_ONLY
def test_a_missing_netbsd_key_warns_until_it_is_required(tmp_path):
    files = tmp_path / "rf"
    files.mkdir()
    (files / "sysmanage-agent-3.16.1.80.tgz").write_bytes(_package())
    # not part of RELEASE_SIGN_REQUIRED: older agents cannot read the format
    done = _run(files, tmp_path / "out", env={"RELEASE_SIGN_REQUIRED": "1"})
    assert done.returncode == 0 and "NETBSD_PKG_SIGNING_KEY is not set" in done.stdout
    done = _run(files, tmp_path / "out", env={"NETBSD_SIGN_REQUIRED": "1"})
    assert done.returncode == 1 and "::error::NETBSD_PKG_SIGNING_KEY" in done.stdout


# --- the agent's side ---------------------------------------------------------


def test_the_self_upgrade_reads_a_signed_package(key, tmp_path):
    published = tmp_path / "sysmanage-agent-3.16.1.80.tgz"
    published.write_bytes(
        rs.netbsd_sign(_package(), key, rs.netbsd_certificate(key), str(published))
    )
    assert up.as_declared(str(published)) == str(published)


def test_pkg_add_requires_the_signature_when_the_host_trusts_the_certificate(
    tmp_path, monkeypatch
):
    cert = tmp_path / "sysmanage-pkg.crt"
    host = tmp_path / "etc-pkg_install.conf"
    host.write_text("PKG_PATH=https://cdn.example/pkgs\nVERIFIED_INSTALLATION=never\n")
    work = tmp_path / "w"
    work.mkdir()
    package = str(work / "sysmanage-agent-1.tgz")
    monkeypatch.setattr(up, "NETBSD_PKG_CERT", str(cert))
    monkeypatch.setattr(up, "_PKG_INSTALL_CONF", str(host))
    monkeypatch.setattr(up.os, "geteuid", lambda: 0, raising=False)
    # no certificate: as before (the sha256 and the server's checksum)
    assert up.install_steps("netbsd", package)[0] == [
        "/usr/sbin/pkg_add",
        "-u",
        package,
    ]
    cert.write_text("x")
    conf = str(work / "pkg_install.conf")
    assert up.install_steps("netbsd", package)[0] == [
        "/usr/sbin/pkg_add", "-C", conf, "-u", package]  # fmt: skip
    # the host's own settings kept, its signature settings replaced
    assert Path(conf).read_text(encoding="utf-8").splitlines() == [
        "PKG_PATH=https://cdn.example/pkgs", "VERIFIED_INSTALLATION=always",
        f"CERTIFICATE_ANCHOR_PKGS={cert}"]  # fmt: skip


def test_a_host_without_a_pkg_install_conf_gets_only_the_signature_settings(tmp_path):
    conf = up.netbsd_verify_conf(str(tmp_path), str(tmp_path / "missing.conf"))
    assert Path(conf).read_text(encoding="utf-8") == (
        "VERIFIED_INSTALLATION=always\nCERTIFICATE_ANCHOR_PKGS=/etc/sysmanage-pkg.crt\n"
    )


def test_the_certificate_path_is_the_one_the_docs_name():
    assert up.NETBSD_PKG_CERT == "/etc/sysmanage-pkg.crt"
