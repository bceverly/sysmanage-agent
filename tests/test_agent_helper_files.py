# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's file removals (installer/common/agent-helper-files,
server ROADMAP 28.24): the files the agent installs (by directory and name),
a run's directory, a repository list file the server's signed command
names, a signed plan's rm -- and each way a path, a family, a signature or a
replay is refused.  Also the refusal that names a rules section an upgrade
did not add."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import (  # noqa: F401
    PID,
    RUN,
    env,
    server,
    touch,
)

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)


def _family(env, index):
    return env.part["FAMILIES"][index][0]


# ------------------------------------------------------------ file_remove


@pytest.mark.parametrize("index, name", [
    (0, f"{PID}.capture.conf"), (1, f"{PID}.asc"), (1, f"{PID}.trusted.asc"),
    (1, f"{PID}.trusted.pq.pub"), (2, f"{PID}.rules"), (2, f"{PID}.netmounts.rules"), (3, f"{PID}.previous.token"),
    (3, f"{PID}.replica.{RUN}.token"), (4, f"{PID}.offsite.{RUN}.pem"),
    (5, "xfer-host.conf"), (6, f"{RUN}-0.key"), (8, "db.lck"),
])  # fmt: skip
def test_a_file_of_a_family_goes(env, index, name):
    path = touch(os.path.join(_family(env, index), name))
    answer = env.call({"op": "file_remove", "path": path})
    assert answer["ok"] and answer["removed"] and not os.path.exists(path)


def test_a_run_directorys_file_goes(env):
    path = touch(os.path.join(env.part["RESTATE"], "clone", RUN, "first-boot.sh"))
    assert env.call({"op": "file_remove", "path": path})["removed"]


@pytest.mark.parametrize("make", [
    lambda e: os.path.join(_family(e, 0), "passwd"),
    lambda e: os.path.join(_family(e, 0), f"{PID}.capture.conf.bak"),
    lambda e: os.path.join(_family(e, 1), f"{PID}.conf"),
    lambda e: os.path.join(_family(e, 1), f"{PID}.pq.pub"),
    lambda e: os.path.join(_family(e, 1), f"{PID}.trusted.pq.pub.bak"),
    lambda e: os.path.join(str(e.base), f"{PID}.capture.conf"),
    lambda e: os.path.join(e.part["RESTATE"], "clone", RUN, "other"),
    lambda e: os.path.join(e.part["RESTATE"], "clone", "not-a-uuid", "token"),
])  # fmt: skip
def test_a_file_of_no_family_is_refused(env, make):
    path = touch(make(env))
    assert env.refused({"op": "file_remove", "path": path}) == "wrong_family"
    assert os.path.exists(path)


@pytest.mark.parametrize("path", ["relative/x", "/a/../etc/shadow", "/", "//etc/x",
                                  "/a/b/", None, 7])  # fmt: skip
def test_a_path_out_of_shape_is_refused(env, path):
    assert env.refused({"op": "file_remove", "path": path}) == "bad_path"


def test_a_planted_symlink_above_the_file_is_not_followed(env):
    # The agent's own directory, linked to where a family lives: the walk
    # refuses a symlink the account owns in a directory it can write.
    victim = touch(os.path.join(_family(env, 0), f"{PID}.capture.conf"))
    os.makedirs(env.tmp / "mine", mode=0o777)
    # nosemgrep: insecure-file-permissions -- deliberately world-writable temp dir: the test proves a planted symlink there is refused; codeql[py/overly-permissive-file] a world-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(env.tmp / "mine", 0o777)
    os.symlink(_family(env, 0), env.tmp / "mine" / "jobs.d")
    path = str(env.tmp / "mine" / "jobs.d" / f"{PID}.capture.conf")
    assert env.refused({"op": "file_remove", "path": path}) in (
        "symlink",
        "wrong_family",
    )
    assert os.path.exists(victim)


def test_a_symlink_named_like_a_family_file_goes_but_not_its_target(env):
    target = touch(env.tmp / "precious")
    link = os.path.join(_family(env, 0), f"{PID}.capture.conf")
    os.symlink(target, link)
    assert env.call({"op": "file_remove", "path": link})["removed"]
    assert os.path.exists(target) and not os.path.lexists(link)


def test_a_directory_is_never_a_file(env):
    path = os.path.join(_family(env, 0), f"{PID}.capture.conf")
    os.mkdir(path)
    assert env.refused({"op": "file_remove", "path": path}) == "not_a_file"


def test_a_missing_file_is_done_already(env):
    path = os.path.join(_family(env, 0), f"{PID}.capture.conf")
    assert env.call({"op": "file_remove", "path": path}) == {
        "ok": True,
        "removed": False,
    }


# --------------------------------------------------------- run_dir_remove


def test_a_run_directory_goes_whole(env):
    base = os.path.join(env.part["RESTATE"], "transfer", RUN)
    touch(os.path.join(base, "token"))
    touch(os.path.join(base, "deep", "x"))
    os.symlink("/etc", os.path.join(base, "link"))
    answer = env.call({"op": "run_dir_remove", "kind": "transfer", "run_id": RUN})
    assert answer["removed"] and not os.path.exists(base)
    assert os.path.isdir("/etc")


@pytest.mark.parametrize("kind, run_id, code", [
    ("other", RUN, "bad_kind"), ("clone", "../../etc", "bad_name"),
    ("clone", RUN.upper(), "bad_name"), ("clone", None, "bad_name"),
])  # fmt: skip
def test_a_run_directory_out_of_shape_is_refused(env, kind, run_id, code):
    assert env.refused({"op": "run_dir_remove", "kind": kind, "run_id": run_id}) == code


def test_a_run_directory_that_is_a_symlink_is_refused(env):
    os.makedirs(os.path.join(env.part["RESTATE"], "clone"), exist_ok=True)
    keep = env.tmp / "keep"
    keep.mkdir()
    os.symlink(keep, os.path.join(env.part["RESTATE"], "clone", RUN))
    code = env.refused({"op": "run_dir_remove", "kind": "clone", "run_id": RUN})
    assert code == "not_a_directory" and keep.exists()


# ------------------------------------------------------- repo_file_remove


def _repo_request(env, path, repositories=None, **fields):
    repositories = repositories if repositories is not None else [{"file_path": path}]
    return env.signed("repo_file_remove", {"repositories": repositories},
                      "delete_third_party_repositories", path=path, **fields)  # fmt: skip


def test_a_signed_repository_file_goes(env):
    path = touch(env.repos / "epel.repo")
    assert env.call(_repo_request(env, path))["removed"]
    assert not os.path.exists(path)


def test_a_wrapped_repository_command_is_unwrapped(env):
    path = touch(env.repos / "epel.repo")
    inner = {"command_type": "delete_third_party_repositories",
             "parameters": {"repositories": [{"file_path": path}]}}  # fmt: skip
    request = env.signed("repo_file_remove", inner, "generic_command", path=path)
    assert env.call(request)["removed"]


def test_an_unsigned_repository_removal_is_refused(env):
    path = touch(env.repos / "epel.repo")
    assert env.refused({"op": "repo_file_remove", "path": path}) == "unsigned"
    assert os.path.exists(path)


def test_a_repository_file_the_server_did_not_name_is_refused(env):
    path = touch(env.repos / "epel.repo")
    other = str(env.repos / "other.repo")
    assert env.refused(_repo_request(env, path, [{"file_path": other}])) == "not_signed"
    assert os.path.exists(path)


@pytest.mark.parametrize("make", [
    lambda e: touch(e.base / "elsewhere" / "x.repo"),
    lambda e: touch(e.repos / "x.sh"),
    lambda e: touch(e.repos / ".hidden.repo"),
])  # fmt: skip
def test_a_file_outside_the_sources_directories_is_refused(env, make):
    path = make(env)
    assert env.refused(_repo_request(env, path)) == "wrong_family"
    assert os.path.exists(path)


def test_a_repository_removal_runs_once(env):
    path = touch(env.repos / "epel.repo")
    request = _repo_request(env, path)
    env.call(request)
    touch(path)
    assert env.refused(request) == "replayed"
    assert os.path.exists(path)


def test_another_command_cannot_remove_a_repository_file(env):
    path = touch(env.repos / "epel.repo")
    request = env.signed("repo_file_remove", {"repositories": [{"file_path": path}]},
                         "apply_deployment_plan", path=path)  # fmt: skip
    assert env.refused(request) == "wrong_command"


def test_a_freebsd_repository_is_named_by_its_name(env, monkeypatch):
    freebsd = env.base / "pkg-repos"
    freebsd.mkdir()
    env.part["FREEBSD_REPOS"] = str(freebsd)
    env.rules["repository_files"]["directories"] = [str(freebsd)]
    path = touch(freebsd / "mirror.conf")
    assert env.call(_repo_request(env, path, [{"name": "mirror"}]))["removed"]
    del monkeypatch


# ------------------------------------------------------------ plan_remove


def _plan(env, argv, sudo=True, extra=()):
    commands = [{"argv": argv, "sudo": sudo}, *extra]
    return env.signed("plan_remove", {"plan": {"commands": commands}},
                      "apply_deployment_plan", argv=argv)  # fmt: skip


def test_a_signed_plans_rm_runs(env):
    path = touch(env.base / "vm" / "disk.qcow2")
    answer = env.call(_plan(env, ["rm", "-f", path]))
    assert answer["ok"] and answer["exit_code"] == 0 and not os.path.exists(path)


def test_a_leading_sudo_counts_as_root(env):
    path = touch(env.base / "vm" / "seed.iso")
    assert env.call(_plan(env, ["sudo", "rm", "-f", path], sudo=False))["ok"]
    assert not os.path.exists(path)


def test_a_recursive_rm_removes_a_tree_without_following_links(env):
    tree = env.base / "vm" / "seed"
    touch(tree / "a" / "b")
    os.symlink(env.tmp, tree / "out")
    assert env.call(_plan(env, ["rm", "-rf", str(tree)]))["ok"]
    assert not tree.exists() and env.tmp.exists()


def test_a_directory_without_r_fails_and_stays(env):
    tree = env.base / "vm" / "seed"
    tree.mkdir(parents=True)
    answer = env.call(_plan(env, ["rm", "-f", str(tree)]))
    assert not answer["ok"] and "is a directory" in answer["stderr"] and tree.exists()


def test_an_unsigned_plan_rm_is_refused(env):
    path = touch(env.base / "x")
    assert env.refused({"op": "plan_remove", "argv": ["rm", "-f", path]}) == "unsigned"


@pytest.mark.parametrize("signed, asked", [
    (["rm", "-f", "/srv/a/b"], ["rm", "-f", "/srv/a/c"]),
    (["rm", "-f", "/srv/a/b"], ["rm", "-rf", "/srv/a/b"]),
])  # fmt: skip
def test_only_the_rm_the_plan_signed_runs(env, signed, asked):
    request = _plan(env, signed)
    request["argv"] = asked
    assert env.refused(request) == "not_signed"


def test_a_plan_step_not_run_as_root_is_not_the_helpers(env):
    path = touch(env.base / "x" / "y")
    assert env.refused(_plan(env, ["rm", "-f", path], sudo=False)) == "not_signed"
    assert os.path.exists(path)


@pytest.mark.parametrize("argv, code", [
    (["rm", "--no-preserve-root", "-rf", "/srv/a/b"], "bad_option"),
    (["rm", "-i", "/srv/a/b"], "bad_option"),
    (["shred", "-u", "/srv/a/b"], "bad_option"),
    (["rm", "-f", "relative/path"], "bad_path"),
    (["rm", "-f", "/srv/a/../../etc/shadow"], "bad_path"),
    (["rm", "-rf", "/"], "bad_path"),
    (["rm", "-rf", "/etc"], "denied_path"),
    (["rm", "-f", "/proc/1/environ"], "denied_path"),
    (["rm", "-f"], "bad_path"),
])  # fmt: skip
def test_an_rm_out_of_shape_is_refused(env, argv, code):
    assert env.refused(_plan(env, argv)) == code


def test_the_rules_deny_prefixes_hold(env):
    path = touch(env.base / "deny" / "x")
    assert env.refused(_plan(env, ["rm", "-f", path])) == "denied_path"
    assert os.path.exists(path)


def test_a_shell_word_is_a_literal_path(env):
    keep = touch(env.base / "keep")
    odd = str(env.base / "x; rm -rf ") + str(env.base)
    assert env.call(_plan(env, ["rm", "-f", odd]))["ok"]
    assert os.path.exists(keep)


def test_a_plan_rm_runs_once_per_copy_in_the_plan(env):
    path = touch(env.base / "x" / "y")
    argv = ["rm", "-f", path]
    request = _plan(env, argv, extra=[{"argv": argv, "sudo": True}])
    env.call(request)
    env.call(request)
    assert env.refused(request) == "replayed"


def test_a_planted_symlink_above_a_plan_path_is_refused(env):
    victim = touch(env.base / "victim" / "file")
    open_dir = env.tmp / "open"
    open_dir.mkdir()
    # nosemgrep: insecure-file-permissions -- deliberately world-writable temp dir: the test proves a planted symlink there is refused; codeql[py/overly-permissive-file] a world-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(open_dir, 0o777)
    os.symlink(env.base / "victim", open_dir / "link")
    answer_or_code = None
    try:
        answer_or_code = env.call(
            _plan(env, ["rm", "-f", str(open_dir / "link" / "file")])
        )
    except env.helper.Refused as refused:
        answer_or_code = refused.code
    assert answer_or_code == "symlink" or os.path.exists(victim)
    assert os.path.exists(victim)


# --------------------------------------------------- missing rule sections


@pytest.mark.parametrize("section, request_", [
    ("agent_files", {"op": "file_remove", "path": "/etc/restate/keys/x.asc"}),
    ("swap", {"op": "swap_remove", "kind": "zvol", "pool": "rpool"}),
    ("backup_storage", {"op": "offsite_prune", "dataset": "t/b",
                        "snapshot": "sysmanage-offsite-20261214T101500Z"}),
])  # fmt: skip
def test_a_missing_section_says_what_to_add_and_where(env, section, request_):
    del env.rules[section]
    with pytest.raises(env.helper.Refused) as caught:
        env.call(request_)
    refused = caught.value
    assert refused.code == "rules_section_missing"
    assert refused.extra["section"] == section
    assert refused.extra["rules_file"] == str(env.tmp / "rules.json")
    assert refused.extra["example"][section]["enabled"] is True
    assert section in refused.detail and "rules.json" in refused.detail


def test_a_section_turned_off_is_still_refused(env):
    env.rules["agent_files"]["enabled"] = False
    assert env.refused({"op": "file_remove", "path": "/x/y"}) == "op_disabled"


def test_main_answers_the_missing_section_fields(env, monkeypatch, capsys):
    del env.rules["swap"]
    path = env.tmp / "rules.json"
    path.write_text(json.dumps(env.rules), encoding="utf-8")
    path.chmod(0o644)
    real = env.helper.handle_request
    monkeypatch.setattr(env.helper, "handle_request",
                        lambda request: real(request, str(path), str(env.tmp / "state")))  # fmt: skip
    monkeypatch.setattr(env.helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(env.helper, "host_namespace", lambda argv, data=b"": None)
    request = json.dumps({"op": "swap_remove", "kind": "zvol", "pool": "rpool"})
    monkeypatch.setattr(env.helper.sys, "stdin",
                        type("S", (), {"buffer": __import__("io").BytesIO(request.encode())}))  # fmt: skip
    assert env.helper.main(["request"]) == 64
    answer = json.loads(capsys.readouterr().out)
    assert answer["code"] == "rules_section_missing" and answer["section"] == "swap"
    assert answer["example"] == {"swap": {"enabled": True}}


@pytest.mark.parametrize("argv", [
    ["rm", "-f", "/etc/sysmanage-agent.yaml"],
    ["rm", "-rf", "/etc/sysmanage-agent"],
    ["rm", "-f", "/var/lib/sysmanage-agent/agent.db"],
    ["rm", "-rf", "/var/lib"],
    ["rm", "-rf", "/usr/local/etc"],
])  # fmt: skip
def test_a_plans_rm_never_removes_the_agents_own_files(env, argv):
    """28.2: the agent's settings, keys and state, or a tree holding them."""
    assert env.refused(_plan(env, argv)) == "denied_path"
