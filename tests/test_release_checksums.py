# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""scripts/release-checksums.sh: a SHA-512 beside every release file and
every repository package (ROADMAP 28.28, "SHA-512 across the board")."""

import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release-checksums.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None, reason="the release jobs run it with bash"
)


def _run(*args):
    return subprocess.run(
        ["bash", str(SCRIPT), *map(str, args)],
        capture_output=True,
        text=True,
        check=False,
    )


def _line(path, bits):
    digest = hashlib.new(f"sha{bits}", path.read_bytes()).hexdigest()
    return f"{digest}  {path.name}\n"


def test_every_release_file_gets_a_sha512_and_a_fresh_sha256(tmp_path):
    deb = tmp_path / "agent.deb"
    deb.write_bytes(b"signed bytes")
    (tmp_path / "agent.deb.sha256").write_text("stale  agent.deb\n")
    notes = tmp_path / "sbom.json"
    notes.write_text("{}")
    result = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "agent.deb.sha512").read_text() == _line(deb, 512)
    assert (tmp_path / "agent.deb.sha256").read_text() == _line(deb, 256)
    assert (tmp_path / "sbom.json.sha512").read_text() == _line(notes, 512)
    # A checksum file never gets its own checksum, and none is invented.
    assert not (tmp_path / "agent.deb.sha256.sha512").exists()
    assert not (tmp_path / "sbom.json.sha256").exists()


def test_the_repository_tree_is_rehashed_where_a_sha256_exists(tmp_path):
    pkgdir = tmp_path / "rpm" / "el9" / "x86_64"
    pkgdir.mkdir(parents=True)
    rpm = pkgdir / "sysmanage-agent.rpm"
    rpm.write_bytes(b"before signing")
    (pkgdir / "sysmanage-agent.rpm.sha256").write_text(_line(rpm, 256))
    rpm.write_bytes(b"after rpmsign")
    (pkgdir / "repomd.xml").write_text("<repomd/>")
    result = _run("--beside-sha256", tmp_path)
    assert result.returncode == 0, result.stderr
    assert (pkgdir / "sysmanage-agent.rpm.sha256").read_text() == _line(rpm, 256)
    assert (pkgdir / "sysmanage-agent.rpm.sha512").read_text() == _line(rpm, 512)
    assert not (pkgdir / "repomd.xml.sha512").exists()


def test_a_missing_directory_fails(tmp_path):
    assert _run(tmp_path / "nope").returncode == 1
    assert _run().returncode == 2


def test_both_release_jobs_run_it():
    workflow = (ROOT / ".github" / "workflows" / "build-and-release.yml").read_text(
        encoding="utf-8"
    )
    assert "bash scripts/release-checksums.sh release-files" in workflow
    assert 'release-checksums.sh" --beside-sha256 repo' in workflow
    assert workflow.index("bash scripts/release-checksums.sh release-files") < (
        workflow.index("scripts/sign-release-packages.sh release-files")
    )
