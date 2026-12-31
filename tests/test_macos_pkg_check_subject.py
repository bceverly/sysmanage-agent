# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""sign-linux.sh check: the installer certificate subject as Apple writes it.

3.16.1.54's release refused its own correctly signed package before
notarizing: Apple's certificates lead with UID=<team> (a throwaway test
certificate starts at CN=), and the name holds a comma.
"""

import os
import subprocess  # nosec B404  # runs our own script with a stub tool
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the Linux-side macOS build"
)

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "installer" / "macos-linux" / "sign-linux.sh"
TEAM = "M2M9W5M6KG"
APPLE = (
    f"UID={TEAM}, CN=Developer ID Installer: BCE Associates, Inc. ({TEAM}), "
    f'OU={TEAM}, O="BCE Associates, Inc.", C=US'
)


def _check(tmp_path, subject):
    stub = tmp_path / "bin"
    stub.mkdir()
    info = tmp_path / "info.txt"
    info.write_text(
        "      checksum_verifies: true\n"
        "      signature:\n"
        "        certificates:\n"
        f"        - subject: '{subject}'\n"
        "      rsa_signature_verifies: true\n"
        "      cms_signature_verifies: true\n"
        "      time_stamp_token: present\n",
        encoding="utf-8",
    )
    tool = stub / "rcodesign"
    tool.write_text(f'#!/bin/sh\ncat "{info}"\n', encoding="utf-8")
    tool.chmod(0o755)
    pkg = tmp_path / "x.pkg"
    pkg.write_bytes(b"not a real package")
    env = dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}", APPLE_TEAM_ID=TEAM)
    return subprocess.run(  # nosec B603  # our own script
        ["bash", str(SCRIPT), "check", str(pkg)],
        capture_output=True, text=True, check=False, timeout=60, env=env,
    )  # fmt: skip


def test_apples_subject_with_uid_first_and_a_comma_passes(tmp_path):
    done = _check(tmp_path, APPLE)
    # The signature check passes; the fake package then fails to extract.
    assert "carries no Developer ID Installer signature" not in done.stderr


def test_another_team_is_refused(tmp_path):
    other = APPLE.replace(f"({TEAM}), OU={TEAM}", "(EVILTEAM00), OU=EVILTEAM00")
    done = _check(tmp_path, other)
    assert done.returncode != 0
    assert "carries no Developer ID Installer signature" in done.stderr


def test_an_application_certificate_is_refused(tmp_path):
    done = _check(tmp_path, APPLE.replace("Installer", "Application"))
    assert "carries no Developer ID Installer signature" in done.stderr


def test_a_refusal_names_the_signer_it_found(tmp_path):
    # 3.16.1.64/3.16.1.67 refused their packages and said nothing more: was
    # it the .p12 or the Team ID?  Now the log shows the signer's subject.
    wrong = APPLE.replace("Installer", "Application")
    done = _check(tmp_path, wrong)
    assert "expected Team ID is 10 characters" in done.stderr
    assert "Developer ID Application: BCE Associates" in done.stderr


def test_the_server_pkg_payload_carries_the_web_ui():
    # 3.16.1.64's Linux build: rsync could not make frontend/dist (no
    # frontend/ parent), said so, and the recipe went on to an empty web UI.
    recipe = (REPO / "Makefile").read_text(encoding="utf-8")
    if "frontend/dist/" not in recipe:
        pytest.skip("this package has no web UI (the agent's shared copy)")
    recipe = recipe.split("\ninstaller-macos:", 1)[1].split("\n\n", 1)[0]
    made = recipe.index('mkdir -p "$$PAYLOAD_DIR/usr/local/lib/sysmanage/frontend"')
    copied = recipe.index('frontend/dist/ "$$PAYLOAD_DIR')
    assert made < copied
    for line in recipe.splitlines():
        if line.strip().startswith("rsync -a"):
            assert "|| exit 1" in line, line
    assert 'frontend/dist/index.html" ]' in recipe


def test_signing_uses_only_the_keys_own_certificate(tmp_path):
    # A Keychain .p12 also carries the Developer ID G2 CA, and rcodesign then
    # signed with the CA certificate (v3.16.1.64/.67, 2026-12-29).
    def ssl(*args):
        subprocess.run(  # nosec B603 B607  # openssl on fixed arguments
            ["openssl", *args], cwd=tmp_path, check=True, capture_output=True, timeout=60
        )  # fmt: skip

    for name in ("ca", "leaf"):
        ssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", f"{name}.key", "-out", f"{name}.crt", "-subj", f"/CN={name}")  # fmt: skip
    (tmp_path / "pw").write_text("x", encoding="utf-8")
    ssl("pkcs12", "-export", "-inkey", "leaf.key", "-in", "leaf.crt",
        "-certfile", "ca.crt", "-passout", "pass:x", "-out", "full.p12")  # fmt: skip
    secret = tmp_path / "secret"
    secret.mkdir()
    script = (
        f'source <(sed -n "/^die()/p;/^p12() {{/,/^}}/p;/^leaf_only_p12() {{/,/^}}/p;'
        f'/^password_file() {{/,/^}}/p" "{SCRIPT}"); SECRET_DIR="{secret}"; p12 installer'
    )
    env = dict(
        os.environ,
        MACPKG_INSTALLER_P12=str(tmp_path / "full.p12"),
        MACPKG_P12_PASSWORD_FILE=str(tmp_path / "pw"),
    )
    done = subprocess.run(  # nosec B603 B607  # our own script's functions
        ["bash", "-c", script], capture_output=True, text=True, check=True, timeout=60, env=env
    )  # fmt: skip
    out = subprocess.run(  # nosec B603 B607  # openssl on our own output
        ["openssl", "pkcs12", "-in", done.stdout.strip(), "-passin", "pass:x", "-nokeys"],
        capture_output=True, text=True, check=True, timeout=60,
    )  # fmt: skip
    assert out.stdout.count("BEGIN CERTIFICATE") == 1
    assert "CN=leaf" in out.stdout or "CN = leaf" in out.stdout
