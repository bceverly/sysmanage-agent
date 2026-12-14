# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The storage host's append-only audit (24.1 / 24.5): baseline, filesystem
and layout, each from fake readings -- nothing touches the host.  There is
no NFS server or export to audit any more (28.10)."""

# pylint: disable=protected-access

import os
import stat
import sys
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import storage_audit as a
from src.sysmanage_agent.backup import storage_fs

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")
REPO = "/srv/backups/restate/t14-1"


def _codes(found):
    return {f["code"]: f["level"] for f in found}


@pytest.fixture
def account(monkeypatch):
    monkeypatch.setattr(a.pwd, "getpwnam", lambda n: SimpleNamespace(pw_uid=1002))
    monkeypatch.setattr(a.grp, "getgrnam", lambda n: SimpleNamespace(gr_gid=1003))


def test_a_missing_service_account_is_an_error(monkeypatch):
    def missing(_name):
        raise KeyError(_name)

    monkeypatch.setattr(a.pwd, "getpwnam", missing)
    assert _codes(a.baseline("restate")) == {"service_account": "error"}


def test_the_baseline_is_the_service_account_alone(account):
    assert _codes(a.baseline("restate")) == {"service_account": "ok"}


def test_layout_needs_sticky_root_directories_and_root_owned_packs(
    account, tmp_path, monkeypatch
):
    repo = tmp_path / "r"
    (repo / "packs").mkdir(parents=True)
    (repo / "snapshots").mkdir()
    (repo / "packs" / "p1.tar.gz").write_text("x")
    (repo / "packs" / ".p2.tar.gz.tmp").write_text("x")  # unfinished: ignored
    real = os.lstat

    def as_protected(path):
        st = real(path)
        if os.path.isdir(path):
            return SimpleNamespace(st_uid=0, st_gid=1003, st_mode=stat.S_IFDIR | 0o1770)
        return SimpleNamespace(st_uid=0, st_gid=1003, st_mode=stat.S_IFREG | 0o440,
                               st_size=st.st_size)  # fmt: skip

    assert _codes(a.layout_findings(str(repo), "restate", lstat=as_protected)) == {
        "append_only_layout": "ok"
    }
    found = a.layout_findings(str(repo), "restate")  # really owned by the test user
    assert found[0]["level"] == "warning"
    assert found[0]["params"]["unprotected_files"] == 1


FREEBSD_ACL = """# file: /srv/backups/restate/t14/packs
# owner: root
# group: restate
            owner@:-----d--------:-d-----:allow
            owner@:-----d--------:f------:allow
            group@:----D---------:-------:deny
            owner@:rwxp--aARWcCos:-------:allow
            group@:rwxp--a-R-c--s:-------:allow
         everyone@:------a-R-c--s:-------:allow
"""


def test_an_nfsv4_acl_counts_as_append_only_where_sticky_cannot_be_used(
    account, tmp_path
):
    # restate 2.1.0.2 on ZFS/FreeBSD: 0770 + "group@ may not delete_child"
    repo = tmp_path / "r"
    (repo / "packs").mkdir(parents=True)

    def dirs(mode):
        return lambda path: SimpleNamespace(st_uid=0, st_gid=1003,
                                            st_mode=stat.S_IFDIR | mode)  # fmt: skip

    def with_acl(_path):
        return True

    def without(_path):
        return False

    assert _codes(a.layout_findings(str(repo), "restate", lstat=dirs(0o770),
                                    acl=with_acl)) == {"append_only_layout": "ok"}  # fmt: skip
    found = a.layout_findings(str(repo), "restate", lstat=dirs(0o770), acl=without)
    assert found[0]["level"] == "warning"  # plain 0770: a host could delete


def test_the_acl_reader_finds_the_group_delete_deny():
    assert a.acl_denies_delete("/x", run=lambda argv: FREEBSD_ACL)
    plain = "\n".join(l for l in FREEBSD_ACL.splitlines() if ":deny" not in l)
    assert not a.acl_denies_delete("/x", run=lambda argv: plain)
    assert not a.acl_denies_delete("/x", run=lambda argv: None)


def _flags(top=0, files=0):
    """``attrs`` for layout_findings: the repository directory's inode
    flags, and every other path's."""
    return lambda path: top if os.path.basename(path) == "r" else files


def test_linux_append_only_flag_counts_as_append_only(account, tmp_path):
    # Linux: 0770 everywhere, chattr +a on the repository, finished packs
    # chattr +i -- never sticky (fs.protected_regular=2 clients refuse it)
    repo = tmp_path / "r"
    (repo / "packs").mkdir(parents=True)
    (repo / "snapshots").mkdir()
    (repo / "packs" / "p1.tar.gz").write_text("x")

    def protected(path):
        if os.path.isdir(path):
            return SimpleNamespace(st_uid=0, st_gid=1003, st_mode=stat.S_IFDIR | 0o770)
        return SimpleNamespace(st_uid=0, st_gid=1003, st_mode=stat.S_IFREG | 0o440)

    def no_acl(_path):
        return False

    append, immutable = storage_fs.ATTR_APPEND, storage_fs.ATTR_IMMUTABLE
    ok = a.layout_findings(str(repo), "restate", lstat=protected, acl=no_acl,
                           attrs=_flags(append, immutable))  # fmt: skip
    assert _codes(ok) == {"append_only_layout": "ok"}
    # without the flag on the repository, 0770 lets a host remove anything
    bare = a.layout_findings(str(repo), "restate", lstat=protected, acl=no_acl,
                             attrs=_flags(0, immutable))  # fmt: skip
    assert bare[0]["params"]["directories"] == [".", "packs", "snapshots"]
    # under the flag, a finished pack that is not immutable can be removed
    loose = a.layout_findings(str(repo), "restate", lstat=protected, acl=no_acl,
                              attrs=_flags(append, 0))  # fmt: skip
    assert loose[0]["params"] == {"directories": [], "unprotected_files": 1}


def test_inode_flags_are_read_without_opening_the_path(tmp_path):
    # statx(2): None off Linux, else an int (whatever this filesystem reports)
    found = storage_fs.file_attributes(str(tmp_path))
    assert found is None or isinstance(found, int)
    assert storage_fs.file_attributes(str(tmp_path / "missing")) is None


NFS_CODES = {"nfs_server", "nfs_v4", "nfs_v4_only", "nfs_local_locks", "nfs_v4_root"}
EXPORT_CODES = {"export_shared", "export_own", "export_restricted", "export_mapping"}


@pytest.fixture
def quiet(account, monkeypatch, tmp_path):
    """Everything but the baseline and the repository's presence is quiet."""
    monkeypatch.setattr(a, "filesystem_findings",
                        lambda repo, read: [a._finding("own_filesystem", a.OK)])  # fmt: skip
    monkeypatch.setattr(a, "layout_findings", lambda *x, **k: [])
    monkeypatch.setattr(a, "space_findings", lambda *x, **k: [])
    return tmp_path


@pytest.mark.parametrize("made", [True, False])
def test_a_repository_has_no_nfs_or_export_findings(quiet, made):
    # every host reaches its repository through restate-proxy (28.10): the
    # storage host's NFS server is none of the audit's business
    repository = str(quiet / ("h-1" if made else "missing"))
    if made:
        os.mkdir(repository)
    found = _codes(a.audit(repository, account="restate", read_text=lambda p: ""))
    assert not (NFS_CODES | EXPORT_CODES) & set(found)
    assert found["service_account"] == "ok"
    assert found["repository_made"] == ("ok" if made else "error")
    assert ("own_filesystem" in found) is made
