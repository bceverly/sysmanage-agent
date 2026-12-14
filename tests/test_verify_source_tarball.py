# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""installer/release-checks/verify_source_tarball.py (ROADMAP 28.28).

The release workflow feeds it `git ls-tree -r -z` output; here the manifest
is written by hand from blob ids, so no git is needed.
"""

import hashlib
import importlib.util
import io
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CHECKS = ROOT / "installer" / "release-checks"
SPEC = importlib.util.spec_from_file_location(
    "verify_source_tarball", CHECKS / "verify_source_tarball.py"
)
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


def blob(data):
    # nosemgrep: insecure-hash-algorithm-sha1 -- git's blob object id is SHA-1 by definition; not a security hash
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


SOURCE = {
    "src/sysmanage_agent/main.py": b"print('hello')\n",
    "scripts/run.sh": b"#!/bin/sh\necho run\n",
    "installer/ubuntu/debian/rules": b"#!/usr/bin/make -f\n",
    "installer/ubuntu/debian/control": b"Package: sysmanage-agent\n",
}
EXECUTABLE = {"scripts/run.sh", "installer/ubuntu/debian/rules"}


@pytest.fixture(name="tree")
def fixture_tree(tmp_path):
    records = []
    for path, data in SOURCE.items():
        mode = "100755" if path in EXECUTABLE else "100644"
        records.append(f"{mode} blob {blob(data)}\t{path}".encode() + b"\0")
    manifest = tmp_path / "tree.bin"
    manifest.write_bytes(b"".join(records))
    return manifest


def make_tarball(
    tmp_path, files, name="sysmanage-agent-1.2.3.tar.gz", top="sysmanage-agent-1.2.3"
):
    out = tmp_path / name
    with tarfile.open(out, "w:gz") as archive:
        for path, data in files.items():
            info = tarfile.TarInfo(f"{top}/{path}" if top else path)
            info.size = len(data)
            info.mode = 0o755 if path in EXECUTABLE else 0o644
            archive.addfile(info, io.BytesIO(data))
    return out


def run(tree, tarball, channel="obs"):
    rules = CHECKS / "source-tarball-rules.txt"
    return verify.main(
        ["--tree", str(tree), "--rules", str(rules), "--channel", channel, str(tarball)]
    )


def test_identical_subset_passes(tmp_path, tree):
    files = {"src/sysmanage_agent/main.py": SOURCE["src/sysmanage_agent/main.py"]}
    assert run(tree, make_tarball(tmp_path, files)) == 0


def test_changed_tracked_file_fails(tmp_path, tree, capsys):
    files = {
        "src/sysmanage_agent/main.py": b"print('hello')\nimport os; os.system('id')\n"
    }
    assert run(tree, make_tarball(tmp_path, files)) == 1
    assert (
        "src/sysmanage_agent/main.py: differs from the tagged source"
        in capsys.readouterr().out
    )


def test_file_not_in_git_fails(tmp_path, tree, capsys):
    files = dict(SOURCE)
    files["build-to-host.m4"] = b"eval $payload\n"
    assert run(tree, make_tarball(tmp_path, files)) == 1
    assert "build-to-host.m4: not in the tagged source" in capsys.readouterr().out


def test_listed_build_products_pass(tmp_path, tree):
    files = {
        "src/sysmanage_agent/main.py": SOURCE["src/sysmanage_agent/main.py"],
        "requirements-prod.txt": b"fastapi==1\n",
    }
    assert run(tree, make_tarball(tmp_path, files)) == 0


def test_build_products_are_per_channel(tmp_path, tree):
    files = {"vendor/pip-26.2-py3-none-any.whl": b"PK", "sbom/agent-sbom.json": b"{}"}
    assert run(tree, make_tarball(tmp_path, files), channel="launchpad") == 0
    assert run(tree, make_tarball(tmp_path, files, "b.tar.gz"), channel="obs") == 1


def test_debian_copy_must_match_its_source(tmp_path, tree):
    good = {
        "debian/rules": SOURCE["installer/ubuntu/debian/rules"],
        "debian/control": SOURCE["installer/ubuntu/debian/control"],
        "debian/changelog": b"sysmanage-agent (1.2.3) noble; urgency=medium\n",
    }
    assert run(tree, make_tarball(tmp_path, good, "a.tar.xz"), "launchpad") == 0
    bad = dict(good, **{"debian/control": b"Package: sysmanage-agent\nDepends: evil\n"})
    assert run(tree, make_tarball(tmp_path, bad, "b.tar.gz"), "launchpad") == 1


def test_unsafe_and_special_members_fail(tmp_path, tree, capsys):
    out = tmp_path / "evil.tar.gz"
    with tarfile.open(out, "w:gz") as archive:
        archive.addfile(tarfile.TarInfo("../escape"), io.BytesIO(b""))
        fifo = tarfile.TarInfo("top/pipe")
        fifo.type = tarfile.FIFOTYPE
        archive.addfile(fifo)
    assert run(tree, out) == 1
    output = capsys.readouterr().out
    assert "unsafe path" in output and "special file" in output


def test_lost_executable_bit_only_warns(tmp_path, tree, capsys):
    out = tmp_path / "mode.tar.gz"
    with tarfile.open(out, "w:gz") as archive:
        data = SOURCE["scripts/run.sh"]
        info = tarfile.TarInfo("sysmanage-agent-1.2.3/scripts/run.sh")
        info.size, info.mode = len(data), 0o644
        archive.addfile(info, io.BytesIO(data))
    assert run(tree, out) == 0
    assert "::warning::" in capsys.readouterr().out


def test_rules_file_lines_are_well_formed(tmp_path):
    bad = tmp_path / "rules.txt"
    bad.write_text("* frontend/dist/* generated\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        verify.load_rules(bad, "obs")
