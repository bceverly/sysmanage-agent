# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's quarantine (installer/common/agent-helper): the copy goes
into a store only root can open and comes back with its owner, mode and time;
symlinks, hard links, swapped files and protected paths are refused."""

# pylint: disable=unused-import  # _helper is a pytest fixture

import hashlib
import os
import stat

import pytest

from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")

ID = "0123abcd-0000-1111-2222-333344445555"
# Joined at run time: written whole, this file (and its .pyc) is itself a
# malware finding on every host holding a copy of the repository.
BODY = b"".join(
    (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*")
)
SHA = hashlib.sha256(BODY).hexdigest()


@pytest.fixture(name="env")
def _env(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    home = tmp_path / "home"
    home.mkdir()
    target = home / "evil.bin"
    target.write_bytes(BODY)
    target.chmod(0o750)
    os.utime(target, (1_700_000_000, 1_700_000_000))
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    rules = {"quarantine": {"enabled": True, "store": str(tmp_path / "store")}}
    return helper, rules, str(state), target


def _quarantine(env, **extra):
    helper, rules, state, target = env
    request = {"finding_id": ID, "path": str(target), "sha256": SHA, **extra}
    return helper.op_quarantine(rules, state, request)


def test_a_file_is_moved_into_a_root_only_store_and_put_back_exactly(env):
    helper, rules, state, target = env
    answer = _quarantine(env)
    manifest = answer["quarantine"]
    assert answer["ok"] and not target.exists()
    store = rules["quarantine"]["store"]
    assert oct(os.stat(store).st_mode & 0o777) == "0o700"
    stored = os.path.join(store, f"{ID}.bin")
    assert os.stat(stored).st_mode & 0o777 == 0o400
    assert manifest["original_path"] == str(target) and manifest["mode"] == 0o750
    back = helper.op_restore(rules, state, {"finding_id": ID})
    assert back["ok"] and target.read_bytes() == BODY
    info = target.stat()
    assert info.st_mode & 0o777 == 0o750 and int(info.st_mtime) == 1_700_000_000
    assert info.st_uid == manifest["uid"] and not os.path.exists(stored)


def test_a_repeat_request_confirms_the_first(env):
    first = _quarantine(env)
    assert _quarantine(env)["quarantine"] == first["quarantine"]


def test_a_second_quarantine_of_a_reappeared_file_is_refused(env):
    _quarantine(env)
    env[3].write_bytes(BODY)
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env)
    assert caught.value.code == "already_quarantined"


def test_a_changed_file_is_left_alone(env):
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, sha256="0" * 64)
    assert caught.value.code == "file_changed" and env[3].exists()
    store = env[1]["quarantine"]["store"]
    assert not [p for p in os.listdir(store) if p.startswith(ID)]


def test_a_symlink_is_never_followed_at_the_end(env, tmp_path):
    link = tmp_path / "home" / "link"
    link.symlink_to(env[3])
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, path=str(link))
    assert caught.value.code == "symlink" and env[3].exists()


def test_a_symlinked_directory_the_user_controls_is_refused(env, tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    (shared / "jump").symlink_to(tmp_path / "home")
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, path=str(shared / "jump" / "evil.bin"))
    assert caught.value.code == "symlink"


def test_a_hard_linked_file_is_refused(env, tmp_path):
    os.link(env[3], tmp_path / "home" / "other-name")
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env)
    assert caught.value.code == "hard_linked"


def test_not_a_regular_file(env, tmp_path):
    os.mkfifo(tmp_path / "home" / "pipe")
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, path=str(tmp_path / "home" / "pipe"))
    assert caught.value.code == "not_regular_file"


def test_too_large(env):
    helper, rules, state, target = env
    rules["quarantine"]["max_bytes"] = 4
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": ID, "path": str(target), "sha256": SHA}
        )
    assert caught.value.code == "too_large"


@pytest.mark.parametrize(
    "path, code",
    [
        ("relative/file", "bad_path"),
        ("/tmp/../etc/passwd", "bad_path"),
        ("/", "bad_path"),
        ("/proc/self/environ", "denied_path"),
        ("/no/such/dir/file", "parent_missing"),
    ],
)
def test_bad_and_protected_paths(env, path, code):
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, path=path)
    assert caught.value.code == code


def test_a_missing_file(env, tmp_path):
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, path=str(tmp_path / "home" / "gone"))
    assert caught.value.code == "not_found"


def test_the_store_itself_cannot_be_quarantined(env):
    helper, rules, state, _target = env
    _quarantine(env)
    stored = os.path.join(rules["quarantine"]["store"], f"{ID}.json")
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": "ffff0000", "path": stored, "sha256": SHA}
        )
    assert caught.value.code == "denied_path"


# 28.2: "$" also matched before a final newline.
@pytest.mark.parametrize("finding", ["", "../x", "x" * 5, 12, "a" * 8 + "\n"])
def test_finding_ids_are_checked(env, finding):
    with pytest.raises(env[0].Refused) as caught:
        _quarantine(env, finding_id=finding)
    assert caught.value.code == "invalid_id"


def test_quarantine_off_in_the_rules(env):
    helper, _rules, state, target = env
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            {}, state, {"finding_id": ID, "path": str(target), "sha256": SHA}
        )
    assert caught.value.code == "op_disabled"


def test_a_store_anyone_else_can_open_is_refused(env):
    helper, rules, _state, _target = env
    os.makedirs(rules["quarantine"]["store"], mode=0o755)
    # nosemgrep: insecure-file-permissions -- temp quarantine store given 0755: the test proves the helper refuses a store others can read; codeql[py/overly-permissive-file] a readable store on purpose: the test proves the helper refuses it
    os.chmod(rules["quarantine"]["store"], 0o755)
    with pytest.raises(helper.Refused) as caught:
        _quarantine(env)
    assert caught.value.code == "bad_store"


def test_restore_refusals(env, tmp_path):
    helper, rules, state, target = env
    with pytest.raises(helper.Refused) as caught:
        helper.op_restore(rules, state, {"finding_id": ID})
    assert caught.value.code == "no_record"
    _quarantine(env)
    target.write_bytes(b"something new")
    with pytest.raises(helper.Refused) as caught:
        helper.op_restore(rules, state, {"finding_id": ID})
    assert caught.value.code == "path_occupied"
    target.unlink()
    os.rename(tmp_path / "home", tmp_path / "moved")
    with pytest.raises(helper.Refused) as caught:
        helper.op_restore(rules, state, {"finding_id": ID})
    assert caught.value.code == "parent_missing"


def test_restore_refuses_a_directory_that_changed_hands(env, monkeypatch):
    helper, rules, state, _target = env
    _quarantine(env)
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        # Every directory reads as another owner's (FreeBSD has an empty,
        # unmounted /proc, so /proc/self/fd could not tell; CI, 2026-12-15).
        if stat.S_ISDIR(info.st_mode):
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink,
                                   99999, info.st_gid, info.st_size, 0, 0, 0))  # fmt: skip
        return info

    store = helper.Store(rules, state)
    monkeypatch.setattr(helper, "Store", lambda r, s: store)
    monkeypatch.setattr(helper.os, "fstat", fstat)
    with pytest.raises(helper.Refused) as caught:
        helper.op_restore(rules, state, {"finding_id": ID})
    assert caught.value.code == "parent_owner_changed"


def test_a_tampered_stored_copy_is_not_restored(env):
    helper, rules, state, target = env
    _quarantine(env)
    stored = os.path.join(rules["quarantine"]["store"], f"{ID}.bin")
    os.chmod(stored, 0o600)
    with open(stored, "ab") as handle:
        handle.write(b"tampered")
    with pytest.raises(helper.Refused) as caught:
        helper.op_restore(rules, state, {"finding_id": ID})
    assert caught.value.code == "file_changed" and not target.exists()


def test_a_root_owned_symlink_in_a_root_owned_directory_is_followed(helper):
    """FreeBSD's /home -> usr/home: the walk follows a link only root could
    have made, in a directory only root can change."""
    if not os.path.islink("/bin") or os.lstat("/bin").st_uid != 0:
        pytest.skip("no root-owned /bin symlink here")
    fd, name, path = helper.open_parent("/bin/sh")
    os.close(fd)
    assert name == "sh" and path == os.path.join(
        "/", os.readlink("/bin").lstrip("/"), "sh"
    )


@pytest.mark.parametrize("sha", [None, "", "abc", "Z" * 64, "a" * 64 + "\n"])
def test_the_scan_hash_is_required(env, sha):
    """28.2: without the scan's hash the helper cannot know the file at the
    path is the one the operator decided about."""
    request = {"sha256": sha} if sha is not None else {}
    helper, rules, state, target = env
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": ID, "path": str(target), **request}
        )
    assert caught.value.code == "missing_sha256" and target.exists()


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
        "/var/db/sysmanage-agent/agent.db",
    ],
)
def test_system_and_agent_paths_are_denied_whatever_the_rules_say(env, path):
    """28.2: the built-in list is a floor; the rules' deny_prefixes add to it."""
    helper, rules, state, _target = env
    rules["quarantine"]["deny_prefixes"] = ["/srv/protected"]
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": ID, "path": path, "sha256": SHA}
        )
    assert caught.value.code == "denied_path"


def test_the_deny_list_edges(env, tmp_path):
    helper, rules, state, _target = env
    rules["quarantine"]["deny_prefixes"] = ["/srv/protected"]
    store = helper.Store(rules, state)
    try:
        assert store.denied("/srv/protected/x")
        assert not store.denied("/usr/home/alice/x")  # FreeBSD's homes
        assert not store.denied("/usrx/y") and not store.denied("/home/alice/x")
        assert store.denied("/libexec/x") and store.denied(state)
    finally:
        os.close(store.fd)
