# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's backup storage ops (installer/common/agent-helper-backup,
server ROADMAP 28.24): a repository's peek and pre-flight sweep (no find), its
owner change and protection inside the server's signed prepare (no chown or
chmod), and a cloud backup directory given to the calling user -- each
confined to a storage path the rules (or the agent's own rule) allow."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os
import stat

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import server, touch  # noqa: F401
from tests.agent_helper_backup_support import env  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def _repo(env, name="web01", make=True):
    path = env.srv / name
    if make:
        path.mkdir()
    return path


# ------------------------------------------------------------------ peek


def test_a_missing_repository_is_said_so(env):
    answer = env.call({"op": "storage_peek", "repository": str(_repo(env, make=False))})
    assert answer == {"ok": True, "exists": False, "empty": True}


def test_an_empty_repository_is_empty(env):
    answer = env.call({"op": "storage_peek", "repository": str(_repo(env))})
    assert answer["exists"] and answer["empty"]


def test_a_repository_holding_files_is_not_empty_and_names_none(env):
    repo = _repo(env)
    touch(repo / "secret-name")
    answer = env.call({"op": "storage_peek", "repository": str(repo)})
    assert answer == {"ok": True, "exists": True, "empty": False}


@pytest.mark.parametrize("path, code", [
    ("/etc/shadow", "not_under_root"), ("/etc/sudoers.d", "not_under_root"),
    ("/srv", "not_under_root"), ("relative", "bad_path"), ("/srv/x/../y", "bad_path"),
])  # fmt: skip
def test_a_path_outside_the_storage_roots_is_refused(env, path, code):
    assert env.refused({"op": "storage_peek", "repository": path}) == code


def test_a_badly_named_repository_is_refused(env):
    path = str(env.srv / "-rf")
    assert env.refused({"op": "storage_peek", "repository": path}) == "bad_name"


def test_a_zfs_mount_point_outside_the_system_trees_is_a_storage_path(env, monkeypatch):
    pool = env.base / "tank"
    pool.mkdir()
    (pool / "web01").mkdir()
    env.stub.listing["filesystem"] = f"{pool}\n"
    monkeypatch.setitem(env.part, "SYSTEM_TREES", ("/etc", "/usr"))
    answer = env.call({"op": "storage_peek", "repository": str(pool / "web01")})
    assert answer["exists"]


def test_a_zfs_mount_point_in_a_system_tree_is_not(env, monkeypatch):
    pool = env.base / "tank"
    pool.mkdir()
    env.stub.listing["filesystem"] = f"{pool}\n"
    monkeypatch.setitem(env.part, "SYSTEM_TREES", (str(env.base),))
    assert env.refused({"op": "storage_peek", "repository": str(pool / "r")}) == (
        "not_under_root"
    )


def test_the_rules_roots_replace_the_built_in_ones(env):
    other = env.base / "data"
    other.mkdir()
    env.rules["backup_storage"]["roots"] = [str(other)]
    assert env.call({"op": "storage_peek", "repository": str(other / "r")})["ok"]
    assert env.refused({"op": "storage_peek", "repository": str(env.srv / "r")}) == (
        "not_under_root"
    )


def test_a_storage_path_linked_out_of_the_roots_is_refused(env):
    os.symlink("/etc", env.srv / "link")
    assert env.refused(
        {"op": "storage_peek", "repository": str(env.srv / "link" / "r")}
    ) == ("not_under_root")


def test_a_repository_that_is_a_symlink_is_refused(env):
    elsewhere = env.tmp / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), env.srv / "web01")
    assert env.refused(
        {"op": "storage_peek", "repository": str(env.srv / "web01")}
    ) == ("symlink")


def test_a_storage_path_others_may_write_is_refused(env):
    # nosemgrep: insecure-file-permissions -- deliberately world-writable temp dir: the test proves the helper refuses it; codeql[py/overly-permissive-file] a world-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(env.srv, 0o777)
    try:
        code = env.refused({"op": "storage_peek", "repository": str(_repo(env))})
    finally:
        # nosemgrep: insecure-file-permissions -- restores the temp dir's normal 0755 after the refusal test; codeql[py/overly-permissive-file] restores the temp dir's normal 0755
        os.chmod(env.srv, 0o755)
    assert code == "untrusted_directory"


def test_a_storage_path_the_caller_owns_is_refused(env, monkeypatch):
    if os.getuid() == 0:
        pytest.skip("the caller is root here")
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("SUDO_GID", str(os.getgid()))
    assert env.refused({"op": "storage_peek", "repository": str(_repo(env))}) == (
        "untrusted_directory"
    )


# ----------------------------------------------------------------- sweep


def test_the_sweep_removes_only_empty_preflight_files(env):
    repo = _repo(env)
    empty = touch(repo / ".sysmanage-preflight-abc", "")
    full = touch(repo / ".sysmanage-preflight-full", "data")
    other = touch(repo / "restate-repository", "")
    (repo / ".sysmanage-preflight-dir").mkdir()
    target = touch(env.tmp / "target", "")
    os.symlink(target, repo / ".sysmanage-preflight-link")
    answer = env.call({"op": "storage_sweep", "repository": str(repo)})
    assert answer == {"ok": True, "removed": 1}
    assert not os.path.exists(empty)
    assert all(
        os.path.lexists(p)
        for p in (
            full,
            other,
            repo / ".sysmanage-preflight-link",
            repo / ".sysmanage-preflight-dir",
            target,
        )
    )


def test_a_sweep_of_a_missing_repository_removes_nothing(env):
    answer = env.call(
        {"op": "storage_sweep", "repository": str(_repo(env, make=False))}
    )
    assert answer == {"ok": True, "removed": 0}


def test_a_sweep_outside_the_roots_is_refused(env):
    assert env.refused({"op": "storage_sweep", "repository": "/etc/cron.d"}) == (
        "not_under_root"
    )


# --------------------------------------------------- signed: init owner


def _initialized(env):
    repo = _repo(env)
    touch(repo / "restate-repository", "")
    touch(repo / "lock", "")
    (repo / "readers").mkdir()
    touch(repo / "packs" / "00" / "p1", "pack")
    (repo / "snapshots").mkdir()
    touch(repo / "unrelated", "")
    return repo


def test_what_init_made_goes_to_the_account(env):
    repo = _initialized(env)
    assert env.call(env.prepare("storage_init_owner", repo))["ok"]
    for name in ("restate-repository", "lock", "readers", "packs", "packs/00",
                 "packs/00/p1", "snapshots"):  # fmt: skip
        assert env.owned(repo / name) == (4242, 4343), name
    assert env.owned(repo / "unrelated") is None
    assert env.owned(repo) is None  # the directory itself: storage_protect's


def test_a_symlink_in_the_repository_is_changed_itself(env):
    repo = _initialized(env)
    target = touch(env.tmp / "shadow", "x")
    os.symlink(target, repo / "packs" / "link")
    env.call(env.prepare("storage_init_owner", repo))
    assert env.owned(target) is None
    assert env.owned(repo / "packs" / "link") == (4242, 4343)


def test_a_hard_linked_file_is_refused(env):
    repo = _initialized(env)
    outside = touch(env.tmp / "outside", "x")
    os.link(outside, repo / "packs" / "hard")
    assert env.refused(env.prepare("storage_init_owner", repo)) == "hard_linked"
    assert env.owned(outside) is None


def test_an_unsigned_owner_change_is_refused(env):
    repo = _initialized(env)
    assert env.refused({"op": "storage_init_owner", "repository": str(repo),
                        "account": "restate"}) == "unsigned"  # fmt: skip


@pytest.mark.parametrize("parameters, command_type", [
    ({"action": "capture"}, "backup_run"), ({}, "backup_configure"),
])  # fmt: skip
def test_another_command_cannot_change_an_owner(env, parameters, command_type):
    repo = _initialized(env)
    request = env.prepare("storage_init_owner", repo, parameters=parameters,
                          command_type=command_type)  # fmt: skip
    assert env.refused(request) == "wrong_command"


def test_a_signed_owner_change_runs_once(env):
    repo = _initialized(env)
    request = env.prepare("storage_init_owner", repo)
    env.call(request)
    assert env.refused(request) == "replayed"


@pytest.mark.parametrize("parameters", [{"repository": "/srv/other"},
                                        {"service_account": "backup"}])  # fmt: skip
def test_what_the_server_names_must_be_the_request(env, parameters):
    repo = _initialized(env)
    request = env.prepare("storage_init_owner", repo, parameters=parameters)
    assert env.refused(request) == "mismatch"


def test_what_the_server_names_may_match(env):
    repo = _initialized(env)
    request = env.prepare("storage_init_owner", repo, parameters={
        "repository": str(repo), "service_account": "restate"})  # fmt: skip
    assert env.call(request)["ok"]


def test_an_owner_change_of_a_missing_repository_is_refused(env):
    repo = _repo(env, make=False)
    assert env.refused(env.prepare("storage_init_owner", repo)) == "not_found"


@pytest.mark.parametrize("account, code", [("rooty", "bad_account"),
                                           ("nobody9", "no_such_account")])  # fmt: skip
def test_an_owner_change_needs_an_account_that_is_not_root(env, account, code):
    repo = _initialized(env)
    assert env.refused(env.prepare("storage_init_owner", repo, account)) == code


# ------------------------------------------------------- signed: protect


def test_protect_on_linux_clears_owns_opens_then_flags(env, monkeypatch):
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "linux"}))
    repo = _repo(env)
    # nosemgrep: insecure-file-permissions -- owner-only temp repository, the mode storage_protect starts from
    os.chmod(repo, 0o700)
    assert env.call(env.prepare("storage_protect", repo))["ok"]
    assert env.stub.calls == [["/fake/chattr", "-a", str(repo)],
                              ["/fake/chattr", "+a", str(repo)]]  # fmt: skip
    assert env.owned(repo) == (os.getuid(), 4343)  # root:<account> in production
    assert _mode(repo) == 0o770


def test_protect_on_freebsd_sets_the_acl(env, monkeypatch):
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "freebsd14"}))
    repo = _repo(env)
    env.call(env.prepare("storage_protect", repo))
    assert env.stub.calls == [["/fake/setfacl", "-a", "0", ace, str(repo)]
                              for ace in env.part["APPEND_ONLY_ACL"]]  # fmt: skip
    assert _mode(repo) == 0o770


def test_protect_elsewhere_is_unsupported(env, monkeypatch):
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "netbsd10"}))
    assert env.refused(env.prepare("storage_protect", _repo(env))) == "unsupported"


def test_protect_is_signed_and_confined(env, monkeypatch):
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "linux"}))
    assert env.refused({"op": "storage_protect", "repository": str(_repo(env)),
                        "account": "restate"}) == "unsigned"  # fmt: skip
    assert env.refused(env.prepare("storage_protect", "/etc")) == "not_under_root"
    assert env.refused(env.prepare("storage_protect", _repo(env, "r2"), "rooty")) == (
        "bad_account"
    )
    assert not [c for c in env.stub.calls if c[0] == "/fake/chattr"]


def test_a_failed_flag_is_an_error(env, monkeypatch):
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "linux"}))
    env.stub.exit = 1
    with pytest.raises(OSError):
        env.call(env.prepare("storage_protect", _repo(env)))


# ---------------------------------------------------------- cloud backup


@pytest.fixture
def caller(monkeypatch):
    if os.getuid() == 0:
        pytest.skip("the caller is root here")
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    monkeypatch.setenv("SUDO_GID", str(os.getgid()))
    return os.getuid(), os.getgid()


def test_the_cloud_root_is_made_the_callers(env, caller):
    path = env.srv / "cloud-photos"
    assert env.call({"op": "cloud_account_file", "path": str(path)})["path"] == str(
        path
    )
    assert _mode(path) == 0o750 and env.owned(path) == caller


def test_an_accounts_place_is_made_the_callers(env, caller):
    root = env.srv / "cloud-photos"
    root.mkdir(mode=0o700)
    path = root / "icloud-0123abcd"
    env.call({"op": "cloud_account_file", "path": str(path)})
    assert _mode(path) == 0o750 and env.owned(path) == caller


def test_doas_names_its_caller(env, caller, monkeypatch):
    for name in ("SUDO_UID", "SUDO_GID"):
        monkeypatch.delenv(name)
    monkeypatch.setenv("DOAS_USER", "restate")
    path = env.srv / "cloud-photos"
    env.call({"op": "cloud_account_file", "path": str(path)})
    assert env.owned(path) == (4242, 4343)
    del caller


@pytest.mark.parametrize("make", [
    lambda e: e.srv / "photos", lambda e: e.srv / "cloud-photos" / "icloud-xyz",
    lambda e: e.srv / "other" / "icloud-0123abcd", lambda e: e.srv,
])  # fmt: skip
def test_another_cloud_name_is_refused(env, caller, make):
    del caller
    assert env.refused({"op": "cloud_account_file", "path": str(make(env))}) in (
        "wrong_family", "not_under_root")  # fmt: skip


def test_a_cloud_root_outside_the_storage_roots_is_refused(env, caller):
    del caller
    assert env.refused({"op": "cloud_account_file", "path": "/etc/cloud-photos"}) == (
        "not_under_root"
    )


def test_a_cloud_place_that_is_a_symlink_is_refused(env, caller):
    del caller
    target = env.tmp / "elsewhere"
    target.mkdir(mode=0o700)
    os.symlink(str(target), env.srv / "cloud-photos")
    assert env.refused({"op": "cloud_account_file",
                        "path": str(env.srv / "cloud-photos")}) == "symlink"  # fmt: skip
    assert env.owned(target) is None


def test_no_caller_no_cloud_place(env):
    assert env.refused({"op": "cloud_account_file",
                        "path": str(env.srv / "cloud-photos")}) == "no_caller"  # fmt: skip


def test_root_is_never_the_caller(env, monkeypatch):
    monkeypatch.setenv("SUDO_UID", "0")
    monkeypatch.setenv("SUDO_GID", "0")
    assert env.refused({"op": "cloud_account_file",
                        "path": str(env.srv / "cloud-photos")}) == "no_caller"  # fmt: skip


def test_one_signed_prepare_owns_then_protects(env, monkeypatch):
    # The agent sends the same signed prepare to both steps of one prepare.
    monkeypatch.setitem(env.part, "sys", type("S", (), {"platform": "linux"}))
    repo = _initialized(env)
    request = env.prepare("storage_init_owner", repo)
    assert env.call(request)["ok"]
    assert env.call({**request, "op": "storage_protect"})["ok"]
    assert env.refused({**request, "op": "storage_protect"}) == "replayed"
