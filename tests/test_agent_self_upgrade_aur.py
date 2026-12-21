# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Arch self-upgrade: built from the AUR snapshot (2026-12-01), whose files
must match the SHA-256s the release publishes in the agent repository (28.6,
2026-12-20).  Split from test_agent_self_upgrade.py."""

import hashlib
import io
import json
import os
import subprocess
import tarfile
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges
from src.sysmanage_agent.operations import agent_self_upgrade as up
from src.sysmanage_agent.operations import agent_upgrade_runner as runner


@pytest.fixture(autouse=True)
def _sudo_is_installed():
    """The packaged Arch agent has sudo; the runner checks for it on PATH,
    which a Windows CI host does not have."""
    with patch.object(agent_privileges, "_sudo_installed", return_value=True):
        yield


# --- Arch: built from the AUR (2026-12-01) ------------------------------------------

AUR_INFO = json.dumps(
    {"results": [{"Name": "sysmanage-agent", "Version": "3.15.0.29-1"}]}
)


def _snapshot(extra=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, body in [
            ("sysmanage-agent/PKGBUILD", b"pkgname=sysmanage-agent\n")
        ] + (extra or []):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


PKGBUILD_BODY = b"pkgname=sysmanage-agent\n"
AUR_SUMS_URL = up.DEFAULT_REPOSITORY + "/aur/3.15.0.29/SHA256SUMS"


def _sums(files=None):
    files = files or {"PKGBUILD": PKGBUILD_BODY}
    return "".join(
        f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in files.items()
    ).encode()


def _aur(snapshot, sums=None):
    def fetch(url, _limit):
        if url == up.AUR_INFO:
            return AUR_INFO.encode()
        if url == AUR_SUMS_URL:
            return _sums() if sums is None else sums
        assert url == up.AUR_SNAPSHOT
        return snapshot

    return fetch


def test_arch_builds_as_itself_then_installs_and_restarts(tmp_path):
    popen = Mock()
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.os, "geteuid", return_value=969, create=True
    ):
        out = up.upgrade_from_aur("3.15.0.28-1", fetch=_aur(_snapshot()), popen=popen)
    assert out["started"] and out["version"] == "3.15.0.29-1"
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    folder = str(tmp_path / "sysmanage-agent")
    assert plan["cwd"] == folder
    assert plan["steps"][0][0] == "makepkg"  # never as root: makepkg refuses
    assert plan["steps"][1][:4] == ["sudo", "-n", "/usr/bin/pacman", "-U"]
    assert plan["steps"][1][-1] == "glob:" + os.path.join(
        folder, "sysmanage-agent-*.pkg.tar.*"
    )
    assert plan["steps"][2] == ["sudo", "-n", "/usr/bin/systemctl", "restart",
                                "sysmanage-agent"]  # fmt: skip


def test_arch_compares_pkgrel_and_refuses_root(tmp_path):
    with patch.object(up.os, "geteuid", return_value=969, create=True):
        current = up.upgrade_from_aur("3.15.0.29-1", fetch=_aur(_snapshot()))
    assert current == {"started": False, "version": "3.15.0.29-1"}
    with patch.object(up.os, "geteuid", return_value=0, create=True):
        with pytest.raises(up.UpgradeError, match="root"):
            up.upgrade_from_aur("3.15.0.28-1", fetch=_aur(_snapshot()))


def _arch_upgrade(tmp_path, snapshot, sums=None, params=None):
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.os, "geteuid", return_value=969, create=True
    ):
        return up.upgrade_from_aur(
            "3.15.0.28-1", params, fetch=_aur(snapshot, sums), popen=Mock()
        )


def test_arch_checks_the_snapshot_against_the_published_checksums(tmp_path):
    # 28.6 (2026-12-20): the AUR snapshot came with no checksum at all.
    install = b"post_install() { :; }\n"
    files = {"PKGBUILD": PKGBUILD_BODY, "sysmanage-agent.install": install}
    snapshot = _snapshot(
        [
            ("sysmanage-agent/sysmanage-agent.install", install),
            ("sysmanage-agent/.SRCINFO", b"pkgbase = sysmanage-agent\n"),
        ]
    )
    out = _arch_upgrade(tmp_path, snapshot, _sums(files))
    assert out["started"] is True


@pytest.mark.parametrize(
    "extra, sums, reason",
    [
        ([], _sums({"PKGBUILD": b"pkgname=other\n"}), "does not match"),
        ([("sysmanage-agent/evil.install", b"x")], None, "unexpected"),
        ([], _sums({"PKGBUILD": PKGBUILD_BODY, "x.install": b"x"}), "missing"),
        ([], b"not a checksum list\n", "unreadable"),
        ([], _sums({"other": b"x"}), "do not list PKGBUILD"),
        ([], _sums() + _sums(), "unreadable"),
    ],
)
def test_arch_refuses_a_snapshot_the_release_did_not_publish(
    tmp_path, extra, sums, reason
):
    with pytest.raises(up.UpgradeError, match=reason):
        _arch_upgrade(tmp_path, _snapshot(extra), sums)
    assert not (tmp_path / "plan.json").exists()


def test_arch_checksums_come_from_the_hosts_own_mirror(tmp_path):
    seen = []
    mirror = "https://mirror.example.com/agent"

    def fetch(url, _limit):
        seen.append(url)
        if url == up.AUR_INFO:
            return AUR_INFO.encode()
        if url == mirror + "/aur/3.15.0.29/SHA256SUMS":
            return _sums()
        return _snapshot()

    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.os, "geteuid", return_value=969, create=True
    ):
        out = up.upgrade_from_aur(
            "3.15.0.28-1", {"repository_url": mirror}, fetch=fetch, popen=Mock()
        )
    assert out["started"] and mirror + "/aur/3.15.0.29/SHA256SUMS" in seen
    with pytest.raises(up.UpgradeError, match="repository URL"):
        up.upgrade_from_aur(
            "3.15.0.28-1", {"repository_url": "http://plain.example.com"}, fetch=fetch
        )


def _linked_snapshot(name, kind, linkname):
    """A snapshot with one link member besides its PKGBUILD."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        body = b"pkgname=sysmanage-agent\n"
        info = tarfile.TarInfo("sysmanage-agent/PKGBUILD")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo(name)
        link.type, link.linkname = kind, linkname
        tar.addfile(link)
    return buffer.getvalue()


@pytest.mark.parametrize("with_data_filter", [True, False])
@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot([("../../etc/evil", b"x")]),
        _snapshot([("sysmanage-agent/../../evil", b"x")]),
        _snapshot([("/etc/evil", b"x")]),
        _snapshot([("sysmanage-agent/\\..\\..\\evil", b"x")]),
        _linked_snapshot("sysmanage-agent/up", tarfile.SYMTYPE, "../../etc"),
        _linked_snapshot("sysmanage-agent/up", tarfile.SYMTYPE, "/etc/passwd"),
        _linked_snapshot("sysmanage-agent/hard", tarfile.LNKTYPE, "/etc/passwd"),
        _linked_snapshot("sysmanage-agent/fifo", tarfile.FIFOTYPE, ""),
    ],
    ids=["dotdot", "inner-dotdot", "absolute", "backslashes", "symlink-up",
         "symlink-absolute", "hardlink", "fifo"],  # fmt: skip
)
def test_a_snapshot_cannot_write_outside_its_folder(
    tmp_path, monkeypatch, snapshot, with_data_filter
):
    if not with_data_filter:
        monkeypatch.delattr(up.tarfile, "data_filter", raising=False)
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(snapshot)
    into = tmp_path / "a" / "b" / "w"
    into.mkdir(parents=True)
    with pytest.raises(up.UpgradeError, match="unexpected entry"):
        up._unpack(str(archive), str(into))  # pylint: disable=protected-access
    assert sorted(p.name for p in tmp_path.rglob("*")) == ["a", "b", "s.tar.gz", "w"]


@pytest.mark.parametrize("with_data_filter", [True, False])
def test_a_good_snapshot_unpacks_with_or_without_the_data_filter(
    tmp_path, monkeypatch, with_data_filter
):
    if not with_data_filter:
        monkeypatch.delattr(up.tarfile, "data_filter", raising=False)
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(_snapshot([("sysmanage-agent/sub/file.install", b"y")]))
    folder = up._unpack(  # pylint: disable=protected-access
        str(archive), str(tmp_path / "w")
    )
    assert folder == os.path.join(os.path.realpath(tmp_path / "w"), "sysmanage-agent")
    assert (tmp_path / "w/sysmanage-agent/sub/file.install").read_bytes() == b"y"
    assert (tmp_path / "w/sysmanage-agent/PKGBUILD").is_file()


def test_a_snapshot_with_too_many_or_too_large_entries_is_refused(
    tmp_path, monkeypatch
):
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(
        _snapshot([("sysmanage-agent/a", b"1"), ("sysmanage-agent/b", b"2")])
    )
    monkeypatch.setattr(up, "_UNPACK_MAX_MEMBERS", 2)
    with pytest.raises(up.UpgradeError, match="too many"):
        up._unpack(str(archive), str(tmp_path))  # pylint: disable=protected-access
    monkeypatch.setattr(up, "_UNPACK_MAX_MEMBERS", 10)
    monkeypatch.setattr(up, "_UNPACK_MAX_BYTES", 10)
    with pytest.raises(up.UpgradeError, match="too large"):
        up._unpack(str(archive), str(tmp_path))  # pylint: disable=protected-access
    assert not (tmp_path / "sysmanage-agent").exists()  # nothing written


def test_the_runner_finds_the_built_package_and_works_in_its_folder(tmp_path):
    (tmp_path / "sysmanage-agent-3.15.0.29-1-any.pkg.tar.zst").write_bytes(b"x")
    seen = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs.get("cwd")))
        return subprocess.CompletedProcess(argv, 0, "", "")

    steps = [["pacman", "-U", "glob:" + str(tmp_path / "sysmanage-agent-*.pkg.tar.*")]]
    assert runner.run_steps(steps, run, io.StringIO(), cwd=str(tmp_path)) == 0
    assert seen == [(["pacman", "-U",
                      str(tmp_path / "sysmanage-agent-3.15.0.29-1-any.pkg.tar.zst")],
                     str(tmp_path))]  # fmt: skip
    nothing = [["pacman", "-U", "glob:" + str(tmp_path / "none-*")]]
    assert runner.run_steps(nothing, run, io.StringIO()) == 1  # no build, no install
