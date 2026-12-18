# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""In-process quarantine takes only an absolute, normalized path outside the
system and the agent's own files, follows no symlink, requires the scan's
hash and checks it on the bytes it actually copies (ROADMAP 28.2)."""

# pylint: disable=protected-access

import hashlib
import os
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import malware_quarantine as mq
from src.sysmanage_agent.collection import quarantine_paths as qp

FID = "0f0e0d0c-0b0a-4908-8706-050403020100"
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
BODY = b"not really malware"
SHA = hashlib.sha256(BODY).hexdigest()


def _file(tmp_path, name="x.bin"):
    path = tmp_path / "www" / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(BODY)
    return path


def _code(path, sha=SHA, root=None, finding=FID):
    with pytest.raises(mq.QuarantineError) as err:
        mq.quarantine(finding, str(path), sha, root=root)
    return err.value.code


@pytest.mark.parametrize("sha", [None, "", "abc", "z" * 64])
def test_the_scan_hash_is_required(tmp_path, sha):
    path = _file(tmp_path)
    assert _code(path, sha, tmp_path / "q") == "missing_sha256"
    assert path.exists()


@POSIX
@pytest.mark.parametrize(
    "bad", ["www/x.bin", "/tmp/../etc/passwd", "/tmp//x", "/tmp/./x", "/", ""]
)
def test_relative_and_unnormalized_paths_are_refused(tmp_path, bad):
    assert _code(bad, root=tmp_path / "q") == "bad_path"


@POSIX
@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/usr/bin/env",
        "/bin/sh",
        "/sbin/init",
        "/lib/x",
        "/lib64/ld.so",
        "/boot/vmlinuz",
        "/System/Library/x",
        "/opt/sysmanage-agent/main.py",
        "/var/lib/sysmanage-agent/agent.db",
    ],
)
def test_system_and_agent_paths_are_refused(tmp_path, path):
    assert _code(path, root=tmp_path / "q") == "denied_path"


def test_the_agents_own_code_is_refused(tmp_path):
    assert _code(Path(qp.__file__).resolve(), root=tmp_path / "q") == "denied_path"


@POSIX
def test_deny_list_edges():
    assert qp.denied("/usr/home/alice/x") is False  # FreeBSD home
    assert qp.denied("/usrx/y") is False
    assert qp.denied("/home/alice/x") is False
    assert qp.denied("/libexec/x") is True
    assert qp.denied("/etc") is True


@POSIX
def test_a_symlinked_directory_is_not_followed(tmp_path):
    path = _file(tmp_path)
    link = tmp_path / "linkdir"
    link.symlink_to(path.parent)
    assert _code(link / path.name, root=tmp_path / "q") == "symlink"
    assert path.exists()


@POSIX
def test_a_symlink_as_the_file_is_not_followed(tmp_path):
    path = _file(tmp_path)
    link = tmp_path / "www" / "link"
    link.symlink_to(path)
    assert _code(link, root=tmp_path / "q") == "not_regular_file"
    assert path.exists() and link.is_symlink()


@POSIX
def test_a_hard_linked_file_is_refused(tmp_path):
    path = _file(tmp_path)
    os.link(path, tmp_path / "www" / "other")
    assert _code(path, root=tmp_path / "q") == "hard_linked"


@POSIX
def test_a_file_replaced_after_the_copy_is_left_alone(tmp_path):
    path = _file(tmp_path)
    root = tmp_path / "q"
    real_copy = mq._store_copy

    def copy_then_swap(*args):
        sha = real_copy(*args)
        swapped = path.with_name("new")
        swapped.write_bytes(b"other")
        os.replace(swapped, path)
        return sha

    with patch.object(mq, "_store_copy", copy_then_swap):
        assert _code(path, root=root) == "file_changed"
    assert path.read_bytes() == b"other"
    assert not (root / f"{FID}.bin").exists()
    assert not (root / f"{FID}.json").exists()


@POSIX
def test_the_hash_is_of_the_bytes_copied(tmp_path):
    path = _file(tmp_path)
    root = tmp_path / "q"
    assert _code(path, sha=hashlib.sha256(b"else").hexdigest(), root=root) == (
        "file_changed"
    )
    assert path.exists()
    assert not list(root.iterdir())  # no copy left behind


@POSIX
def test_a_good_request_still_quarantines(tmp_path):
    path = _file(tmp_path)
    root = tmp_path / "q"
    manifest = mq.quarantine(FID, str(path), SHA.upper(), root=root)
    assert not path.exists()
    assert manifest["original_path"] == str(path) and manifest["sha256"] == SHA
    mq.restore(FID, root=root)
    assert path.read_bytes() == BODY


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths")
def test_windows_paths():
    with pytest.raises(qp.PathRefused):
        qp.check_path("\\\\server\\share\\x")
    with pytest.raises(qp.PathRefused):
        qp.check_path("C:/Users/x")
    assert qp.denied("C:\\Windows\\System32\\x.dll")
    assert qp.denied("c:\\program files\\sysmanage agent\\x")
    assert not qp.denied("C:\\Users\\alice\\x.exe")
