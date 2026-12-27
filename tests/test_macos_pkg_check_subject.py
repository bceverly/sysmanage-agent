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
