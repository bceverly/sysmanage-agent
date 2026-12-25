# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's Python inside the macOS .pkg (ROADMAP 28.17).

``install-python-macos.sh --stage DIR`` puts the pinned build of both
architectures (sha256 checked) in the payload, where scripts/macos-sign.sh
signs it as org.sysmanage.agent.python; at install time the helper moves the
one for this Mac to /opt/sysmanage-agent/python and uses it whatever else the
Mac has, so the interpreter a Full Disk Access grant names keeps its
identifier and Team ID across upgrades.  Run here with fake archives (their
sha256 written into a copy of the script) and a stub ``uname``.
"""

import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "installer" / "macos-python" / "install-python-macos.sh"
TRIPLES = {"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="the helper is a POSIX shell script run on macOS",
)


def _pins():
    text = SCRIPT.read_text(encoding="utf-8")
    tag = re.search(r'^PBS_TAG="(\d+)"', text, re.MULTILINE).group(1)
    python = re.search(r'^PBS_PYTHON="([\d.]+)"', text, re.MULTILINE).group(1)
    return text, tag, python


def _archive(path, marker):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        body = f"#!/bin/sh\necho {marker}\n".encode()
        info = tarfile.TarInfo("python/bin/python3.12")
        info.size, info.mode = len(body), 0o755
        tar.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo("python/bin/python3")
        link.type, link.linkname = tarfile.SYMTYPE, "python3.12"
        tar.addfile(link)
    path.write_bytes(buffer.getvalue())
    return hashlib.sha256(buffer.getvalue()).hexdigest()


@pytest.fixture(name="env")
def fixture_env(tmp_path):
    text, tag, python = _pins()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    for triple in TRIPLES.values():
        name = f"cpython-{python}+{tag}-{triple}-install_only_stripped.tar.gz"
        digest = _archive(bundle / name, triple)
        # The copy pins the fake archive's digest in place of the real one.
        text = re.sub(
            rf'(TRIPLE="{triple}"\n\s+SHA256=)"[0-9a-f]{{64}}"', rf'\1"{digest}"', text
        )
    script = tmp_path / "install-python-macos.sh"
    script.write_text(text, encoding="utf-8")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "uname").write_text(
        '#!/bin/sh\necho "${STUB_MACHINE:-arm64}"\n', encoding="utf-8"
    )
    (stubs / "uname").chmod(0o755)
    # No system Python qualifies: each python3* on PATH always says no.
    for name in ("python3", "python3.14", "python3.13", "python3.12", "python3.11"):
        (stubs / name).write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (stubs / name).chmod(0o755)

    def run(*args, **extra):
        env = {
            "PATH": f"{stubs}{os.pathsep}/usr/bin:/bin",
            "SYSMANAGE_PYTHON_BUNDLE": str(bundle),
            "SYSMANAGE_PYTHON_URL": "https://127.0.0.1:9/none",
            **extra,
        }
        return subprocess.run(  # nosec B603  # our own script
            ["sh", str(script), *args], env=env, capture_output=True, text=True,
            check=False, timeout=60,
        )  # fmt: skip

    return run, tmp_path, bundle


def test_stage_unpacks_both_architectures(env):
    run, tmp, _ = env
    dist = tmp / "payload" / "python-dist"
    result = run("--stage", str(dist))
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    for triple in TRIPLES.values():
        assert (dist / triple / "python" / "bin" / "python3.12").is_file()
        assert (dist / triple / "python" / "bin" / "python3").is_symlink()
        stamp = (dist / triple / "python" / ".sysmanage-agent-python").read_text()
        assert triple in stamp


def test_stage_refuses_an_archive_that_is_not_the_pinned_one(env):
    run, tmp, bundle = env
    victim = next(bundle.glob("*x86_64-apple-darwin*"))
    victim.write_bytes(victim.read_bytes() + b"tampered")
    result = run("--stage", str(tmp / "dist"))
    assert result.returncode == 1
    assert "refusing to install it" in result.stderr


@pytest.mark.parametrize("machine", ["arm64", "x86_64"])
def test_install_takes_the_packaged_build_for_this_mac(env, machine):
    run, tmp, _ = env
    dist = tmp / "python-dist"
    assert run("--stage", str(dist)).returncode == 0
    prefix = tmp / "opt" / "python"
    prefix.mkdir(parents=True)
    (prefix / "old-build").write_text("x")
    result = run(
        "--prefix", str(prefix), SYSMANAGE_PYTHON_DIST=str(dist), STUB_MACHINE=machine
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{prefix}/bin/python3\n"
    assert not (prefix / "old-build").exists()
    assert not dist.exists()
    assert TRIPLES[machine] in (prefix / ".sysmanage-agent-python").read_text()
    out = subprocess.run([str(prefix / "bin" / "python3")], capture_output=True,  # nosec B603
                         text=True, check=False)  # fmt: skip
    assert out.stdout.strip() == TRIPLES[machine]


def test_without_a_packaged_build_the_bundle_archive_is_used(env):
    run, tmp, _ = env
    prefix = tmp / "opt" / "python"
    result = run("--prefix", str(prefix), SYSMANAGE_PYTHON_DIST=str(tmp / "none"))
    assert result.returncode == 0, result.stderr
    assert result.stdout == f"{prefix}/bin/python3\n"
