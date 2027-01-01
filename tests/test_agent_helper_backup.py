# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's backup files (installer/common/agent-helper-backup,
server ROADMAP 28.24): a file of a family the agent installs, written from
the request's content with the family's mode; restate-proxy's drop-in and
key owner; the BSD key directory -- and each way a path, a family, an
account or a planted link is refused.  Storage and cloud directories:
test_agent_helper_backup_storage.py."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os
import stat

import pytest

from src.security import pq_channel
from src.sysmanage_agent.backup import proxy_service
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import PID, RUN, server, touch  # noqa: F401
from tests.agent_helper_backup_support import env, family  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def _put(env, path, content="text\n"):
    return env.call({"op": "file_put", "path": str(path), "content": content})


# --------------------------------------------------------------- file_put


@pytest.mark.parametrize("index, name, mode", [
    (0, f"{PID}.capture.conf", 0o644), (1, f"{PID}.asc", 0o644),
    (1, f"{PID}.trusted.asc", 0o644), (1, f"{PID}.trusted.pq.pub", 0o644),
    (2, f"{PID}.netmounts.rules", 0o644),
    (2, f"{PID}.self.rules", 0o644), (3, f"{PID}.token", 0o600),
    (3, f"{PID}.replica.{RUN}.token", 0o600), (4, f"{PID}.offsite.{RUN}.pem", 0o644),
    (5, "xfer-host.conf", 0o644), (6, "proxy.conf", 0o644), (6, "proxy.crt", 0o644),
    (7, "proxy.key", 0o600), (8, f"{RUN}-0.key", 0o600), (9, f"{RUN}-1.key", 0o600),
])  # fmt: skip
def test_a_file_of_a_family_is_written_with_its_mode(env, index, name, mode):
    path = os.path.join(family(env, index), name)
    answer = _put(env, path, "secret\n")
    assert answer == {"ok": True, "path": path}
    with open(path, encoding="utf-8") as handle:
        assert handle.read() == "secret\n"
    assert _mode(path) == mode
    assert env.owned(path) == (os.getuid(), os.getgid())  # root's, in production


@pytest.mark.parametrize("kind, name, mode", [
    ("clone", "token", 0o600), ("clone", "first-boot.sh", 0o600),
    ("clone", "clones.csv", 0o644), ("clone", "proxy-ca.pem", 0o644),
    ("transfer", "signer.asc", 0o644), ("transfer", "token", 0o600),
])  # fmt: skip
def test_a_run_file_makes_its_directories(env, kind, name, mode):
    path = os.path.join(env.part["RESTATE"], kind, RUN, name)
    _put(env, path)
    assert _mode(path) == mode
    assert _mode(os.path.dirname(path)) == 0o755
    assert _mode(os.path.dirname(os.path.dirname(path))) == 0o755


def test_a_file_there_already_is_replaced(env):
    path = touch(os.path.join(family(env, 0), f"{PID}.capture.conf"), "old")
    # nosemgrep: insecure-file-permissions -- deliberately loose mode on a temp file: the test proves the helper replaces it; codeql[py/overly-permissive-file] a loose mode on purpose: the test proves the helper replaces it
    os.chmod(path, 0o666)
    _put(env, path, "new")
    with open(path, encoding="utf-8") as handle:
        assert handle.read() == "new"
    assert _mode(path) == 0o644
    assert not [n for n in os.listdir(family(env, 0)) if n.startswith(".")]


@pytest.mark.parametrize("make", [
    lambda e: os.path.join(family(e, 0), "passwd"),
    lambda e: os.path.join(family(e, 0), f"{PID}.capture.conf.bak"),
    lambda e: os.path.join(family(e, 1), f"{PID}.conf"),
    lambda e: os.path.join(e.part["RESTATE"], "shadow"),
    lambda e: os.path.join(e.part["RESTATE"], "clone", RUN, "other"),
    lambda e: os.path.join(e.part["RESTATE"], "clone", "not-a-uuid", "token"),
    lambda e: "/etc/shadow",
])  # fmt: skip
def test_a_file_of_no_family_is_refused(env, make):
    path = make(env)
    assert (
        env.refused({"op": "file_put", "path": path, "content": "x"}) == "wrong_family"
    )
    assert not os.path.exists(path) or path == "/etc/shadow"


@pytest.mark.parametrize("path", ["relative/x", "/a/../etc/shadow", "/", "//etc/x",
                                  "/a/b/", None, 7])  # fmt: skip
def test_a_path_out_of_shape_is_refused(env, path):
    assert env.refused({"op": "file_put", "path": path, "content": "x"}) == "bad_path"


@pytest.mark.parametrize("content, code", [(None, "bad_content"), (b"x", "bad_content"),
                                           (["x"], "bad_content")])  # fmt: skip
def test_the_content_is_text(env, content, code):
    path = os.path.join(family(env, 0), f"{PID}.capture.conf")
    assert env.refused({"op": "file_put", "path": path, "content": content}) == code


def test_a_file_too_large_is_refused(env, monkeypatch):
    env.part["MAX_FILE"] = 4
    path = os.path.join(family(env, 0), f"{PID}.capture.conf")
    assert (
        env.refused({"op": "file_put", "path": path, "content": "12345"}) == "too_large"
    )
    assert not os.path.exists(path)


def test_a_planted_symlink_above_the_file_is_not_followed(env):
    # The agent's own directory, linked where a family lives: the walk
    # refuses a symlink in a directory others can write.
    jobs = family(env, 0)
    os.rename(jobs, jobs + ".real")
    elsewhere = env.tmp / "agent-owned"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), jobs)
    # nosemgrep: insecure-file-permissions -- deliberately world-writable temp dir: the test proves the helper refuses it; codeql[py/overly-permissive-file] a world-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(os.path.dirname(jobs), 0o777)
    try:
        code = env.refused({"op": "file_put", "content": "x",
                            "path": os.path.join(jobs, f"{PID}.capture.conf")})  # fmt: skip
    finally:
        # nosemgrep: insecure-file-permissions -- restores the temp dir's normal 0755 after the refusal test; codeql[py/overly-permissive-file] restores the temp dir's normal 0755
        os.chmod(os.path.dirname(jobs), 0o755)
    assert code in ("symlink", "wrong_family")
    assert not os.listdir(elsewhere)


def test_a_symlink_at_the_name_is_replaced_not_followed(env):
    target = touch(env.tmp / "target", "keep")
    path = os.path.join(family(env, 0), f"{PID}.capture.conf")
    os.symlink(target, path)
    _put(env, path, "new")
    assert not os.path.islink(path)
    with open(target, encoding="utf-8") as handle:
        assert handle.read() == "keep"


def test_a_directory_at_the_name_is_refused(env):
    path = os.path.join(family(env, 0), f"{PID}.capture.conf")
    os.mkdir(path)
    assert env.refused({"op": "file_put", "path": path, "content": "x"}) == "not_a_file"


def test_a_directory_others_may_write_is_refused(env):
    jobs = family(env, 0)
    # nosemgrep: insecure-file-permissions -- deliberately group-writable temp dir: the test proves the helper refuses it; codeql[py/overly-permissive-file] a group-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(jobs, 0o775)
    path = os.path.join(jobs, f"{PID}.capture.conf")
    assert env.refused({"op": "file_put", "path": path, "content": "x"}) == (
        "untrusted_directory"
    )
    assert not os.path.exists(path)


def test_no_directory_is_made_above_the_bases(env):
    # /etc/restate is made when missing, but never the directory above it.
    env.part["RESTATE"] = str(env.base / "missing" / "etc-restate")
    env.part["FAMILIES"] = (
        (env.part["RESTATE"] + "/jobs.d",) + env.part["FAMILIES"][0][1:],
    )
    env.part["MAKE_BASES"] = (env.part["RESTATE"],)
    path = os.path.join(env.part["RESTATE"], "jobs.d", f"{PID}.capture.conf")
    assert (
        env.refused({"op": "file_put", "path": path, "content": "x"})
        == "parent_missing"
    )
    assert not os.path.exists(env.base / "missing")


# ----------------------------------------------- restate-proxy's drop-in, key


def test_the_drop_in_is_the_agents_own_text(env):
    answer = env.call({"op": "proxy_unit_user", "account": "restate"})
    path = env.part["DROP_IN"]
    assert answer["path"] == path and _mode(path) == 0o644
    with open(path, encoding="utf-8") as handle:
        assert handle.read() == proxy_service.drop_in("restate")


@pytest.mark.parametrize("account, code", [
    ("rooty", "bad_account"), ("halfroot", "bad_account"), ("nobody9", "no_such_account"),
    ("Restate", "bad_account"), ("x\nExecStart=/bin/sh", "bad_account"), (None, "bad_account"),
    # 28.2: "$" matched before a final newline (the name then went to getpwnam).
    ("restate\n", "bad_account"),
])  # fmt: skip
def test_the_drop_in_needs_an_account_that_is_not_root(env, account, code):
    assert env.refused({"op": "proxy_unit_user", "account": account}) == code
    assert not os.path.exists(env.part["DROP_IN"])


def test_the_proxy_key_goes_to_the_account(env):
    key = touch(env.part["PROXY_KEY"], "key")
    assert env.call({"op": "proxy_key_owner", "account": "restate"})["changed"]
    assert env.owned(key) == (4242, 4343)


def test_no_proxy_key_is_nothing_to_do(env):
    os.makedirs(env.part["RESTATE"], exist_ok=True)
    assert env.call({"op": "proxy_key_owner", "account": "restate"}) == {
        "ok": True, "changed": False}  # fmt: skip


def test_a_proxy_key_that_is_a_symlink_is_refused(env):
    target = touch(env.tmp / "shadow", "x")
    os.makedirs(env.part["RESTATE"], exist_ok=True)
    os.symlink(target, env.part["PROXY_KEY"])
    assert env.refused({"op": "proxy_key_owner", "account": "restate"}) == "not_a_file"
    assert env.owned(target) is None


def test_the_proxy_key_never_goes_to_root(env):
    touch(env.part["PROXY_KEY"], "key")
    assert env.refused({"op": "proxy_key_owner", "account": "rooty"}) == "bad_account"


# ------------------------------------------------------------ key directory


def test_the_key_directory_is_made_root_0755(env):
    os.rmdir(env.part["KEY_DIR"])
    assert env.call({"op": "key_dir_mode"})["ok"]
    assert _mode(env.part["KEY_DIR"]) == 0o755


def test_the_key_directory_is_opened_up_after_its_mount(env):
    # nosemgrep: insecure-file-permissions -- owner-only temp dir: the test proves the helper opens it up after the mount
    os.chmod(env.part["KEY_DIR"], 0o700)
    env.call({"op": "key_dir_mode"})
    assert _mode(env.part["KEY_DIR"]) == 0o755


def test_a_key_directory_that_is_a_symlink_is_refused(env):
    elsewhere = env.tmp / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    os.rmdir(env.part["KEY_DIR"])
    os.symlink(str(elsewhere), env.part["KEY_DIR"])
    assert env.refused({"op": "key_dir_mode"}) == "symlink"
    assert _mode(elsewhere) == 0o700


# ----------------------------------------------------------------- rules


def test_a_missing_section_says_what_to_add(env):
    del env.rules["backup_files"]
    with pytest.raises(env.helper.Refused) as caught:
        env.call({"op": "key_dir_mode"})
    assert caught.value.code == "rules_section_missing"
    assert caught.value.extra["example"] == {"backup_files": {"enabled": True}}


def test_a_section_turned_off_is_refused(env):
    env.rules["backup_files"]["enabled"] = False
    assert env.refused({"op": "key_dir_mode"}) == "op_disabled"


def test_every_op_is_routed_to_this_part(env):
    assert set(env.helper.BACKUP_OPS) == set(env.part["OPS"])
    assert all(env.helper.PARTS[op] == "backup" for op in env.part["OPS"])
