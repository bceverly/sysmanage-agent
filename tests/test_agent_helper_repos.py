# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's whole-repository ops (installer/common/agent-helper-repos):
every argv is built from checked fields and the server's signed command --
never from a string the agent's account could turn into an option -- and each
way a path, an identity, a signature or a replay is refused.  restate, zfs,
btrfs and systemctl are a recording stub; nothing runs."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os
import time
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.security import pq_channel, signed_command
from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)

HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"
RUN = "5f0c2b1e-8d4a-4c3b-9e2f-1a2b3c4d5e6f"
RID = "0123456789abcdef0123456789abcdef"
NAME = "web1.example.com-02dc027d"


@pytest.fixture(scope="module")
def server():
    ed_key = Ed25519PrivateKey.generate()
    mldsa_key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    ed_pub = ed_key.public_key().public_bytes_raw()
    ml_pub = mldsa_key.public_key().public_bytes_raw()
    kid = signed_command.key_id(ed_pub, ml_pub)
    public = signed_command.CommandKey(kid, ed_pub, ml_pub, int(time.time()) - 10)
    identity = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    document = signed_command.announcement([public], identity, int(time.time()))
    pin = pq_channel.key_sha256(identity.public_key().public_bytes_raw())
    return {"signing": (ed_key, mldsa_key, kid), "document": document, "pin": pin}


def sign(server, parameters, command_type="backup_run"):
    envelope = {
        "message_type": "command",
        "message_id": "m-1",
        "data": {"command_type": command_type, "parameters": parameters},
    }
    now = int(time.time())
    envelope["signature"] = signed_command.sign(
        envelope, HOST, server["signing"], now, now + 3600
    )
    return json.loads(json.dumps(envelope))


class Stub:
    """restate / zfs / btrfs / systemctl: argv recorded, answers scripted."""

    def __init__(self):
        self.calls = []
        self.zfs = ""
        self.restate = [(0, json.dumps({"id": RID, "bytes": 1}), "")]

    def __call__(self, argv, seconds):
        del seconds
        self.calls.append(list(argv))
        if argv[1:3] == ["list", "-H"]:
            return {"exit_code": 0, "stdout": self.zfs, "stderr": ""}
        if argv[0].endswith("/restate"):
            code, out, err = (
                self.restate.pop(0) if len(self.restate) > 1 else self.restate[0]
            )
            return {"exit_code": code, "stdout": out, "stderr": err}
        return {"exit_code": 0, "stdout": "", "stderr": ""}


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    """A storage root with one repository, the helper's rules and state, and
    its repos part with the stub in place of every program."""
    root = tmp_path / "store"
    (root / NAME).mkdir(parents=True)
    grants = tmp_path / "grants"
    grants.mkdir()
    part = helper.load_part("repos")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "repos" else real(name))  # fmt: skip
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/fake/" + names[0]
    )
    stub = Stub()
    part["run"] = stub
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "repositories": {"enabled": True, "roots": [], "grants_dir": str(grants)}}  # fmt: skip
    ns = SimpleNamespace(helper=helper, server=server, part=part, stub=stub,
                         root=str(root), repo=str(root / NAME), grants=grants,
                         rules=rules, tmp=tmp_path)  # fmt: skip

    def call(request):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(ns.rules), encoding="utf-8")
        path.chmod(0o644)
        return helper.handle_request(request, str(path), str(tmp_path / "state"))

    ns.call = call
    return ns


def destroy_params(env, **over):
    params = {"run_id": RUN, "action": "destroy_repository", "repository": env.repo,
              "repo_id": RID, "target_path": env.root, "policy_id": None,
              "even_protected": False}  # fmt: skip
    params.update(over)
    return params


def request(env, op, params=None, **fields):
    params = destroy_params(env) if params is None else params
    payload = {"op": op, "repository": env.repo, "repo_id": RID,
               "envelope": sign(env.server, params),
               "announcement": env.server["document"]}  # fmt: skip
    payload.update(fields)
    return payload


def refused(env, payload):
    with pytest.raises(env.helper.Refused) as caught:
        env.call(payload)
    return caught.value.code


# ----------------------------------------------------------------- removal


def test_a_signed_removal_builds_its_own_argv(env):
    answer = env.call(request(env, "repo_destroy"))
    assert answer["ok"] and answer["kind"] == "plain" and answer["exit_code"] == 0
    assert env.stub.calls[-1] == ["/fake/restate", "--json", "destroy", env.repo,
                                  "--confirm", RID]  # fmt: skip


def test_even_protected_only_on_the_servers_word(env):
    env.call(request(env, "repo_destroy", even_protected=True))
    assert "--even-protected" not in env.stub.calls[-1]
    env.call(request(env, "repo_destroy", destroy_params(env, even_protected=True)))
    assert env.stub.calls[-1] == ["/fake/restate", "--json", "--even-protected",
                                  "destroy", env.repo, "--confirm", RID]  # fmt: skip


def test_a_dry_run_is_one_and_never_counted(env):
    payload = request(env, "repo_destroy", dry_run=True)
    env.call(payload)
    env.call(payload)
    assert env.stub.calls[-1][:3] == ["/fake/restate", "--json", "--dry-run"]


def test_an_unsigned_removal_is_refused(env):
    payload = request(env, "repo_destroy")
    del payload["envelope"]
    assert refused(env, payload) == "unsigned"
    assert not env.stub.calls


def test_a_tampered_command_is_refused(env):
    payload = request(env, "repo_destroy")
    payload["envelope"]["data"]["parameters"]["even_protected"] = True
    assert refused(env, payload) == "bad_signature"
    assert not env.stub.calls


def test_a_removal_is_run_once_per_command(env):
    payload = request(env, "repo_destroy")
    env.call(payload)
    assert refused(env, payload) == "replayed"
    assert sum(c[0] == "/fake/restate" for c in env.stub.calls) == 1


@pytest.mark.parametrize("field, value", [("repository", "/srv/other/x"),
                                          ("repo_id", "f" * 32)])  # fmt: skip
def test_the_request_must_name_what_the_server_named(env, field, value):
    assert refused(env, request(env, "repo_destroy", **{field: value})) == "mismatch"


@pytest.mark.parametrize("repo_id", ["ABCDEF0123456789ABCDEF0123456789", "0123", None,
                                     "--result=/etc/x", RID + "0"])  # fmt: skip
def test_a_bad_identity_is_refused(env, repo_id):
    payload = request(env, "repo_destroy", destroy_params(env, repo_id=repo_id),
                      repo_id=repo_id)  # fmt: skip
    assert refused(env, payload) == "bad_id"


@pytest.mark.parametrize("make_repo, code", [
    (lambda e: "--result=/etc/x", "bad_path"),
    (lambda e: e.root + "/--result=/etc/x", "not_under_root"),
    (lambda e: e.root + "/--even-protected", "bad_name"),
    (lambda e: e.root + "/.hidden", "bad_name"),
    (lambda e: e.root + "/../etc", "bad_path"),
    (lambda e: e.root + "/a/b", "not_under_root"),
    (lambda e: "/etc/" + NAME, "not_under_root"),
    (lambda e: e.root + "/" + NAME + "/", "bad_path"),
    (lambda e: e.root, "not_under_root"),
])  # fmt: skip
def test_a_repository_out_of_place_or_shape_is_refused(env, make_repo, code):
    repo = make_repo(env)
    payload = request(env, "repo_destroy", destroy_params(env, repository=repo),
                      repository=repo)  # fmt: skip
    assert refused(env, payload) == code
    assert not env.stub.calls


def test_a_symlinked_repository_is_refused(env):
    link = os.path.join(env.root, "evil-02dc027d")
    os.symlink("/etc", link)
    payload = request(env, "repo_destroy", destroy_params(env, repository=link),
                      repository=link)  # fmt: skip
    assert refused(env, payload) == "symlink"


def test_a_root_outside_the_configured_roots_is_refused(env):
    env.rules["repositories"]["roots"] = [str(env.tmp / "elsewhere")]
    assert refused(env, request(env, "repo_destroy")) == "not_under_root"
    # ... including through a symlink that resolves outside them.
    allowed = env.tmp / "allowed"
    allowed.mkdir()
    os.symlink(env.root, allowed / "store")
    env.rules["repositories"]["roots"] = [str(allowed)]
    root = str(allowed / "store")
    repo = root + "/" + NAME
    payload = request(env, "repo_destroy",
                      destroy_params(env, repository=repo, target_path=root),
                      repository=repo)  # fmt: skip
    assert refused(env, payload) == "not_under_root"


def test_inside_a_configured_root_it_goes(env):
    env.rules["repositories"]["roots"] = [str(env.tmp)]
    assert env.call(request(env, "repo_destroy"))["ok"]


@pytest.mark.parametrize("params, command_type", [
    ({"run_id": RUN, "action": "list_repositories", "path": "/srv"}, "backup_run"),
    ({"run_id": RUN, "action": "capture"}, "backup_run"),
    ({"action": "destroy_repository"}, "reboot_system"),
])  # fmt: skip
def test_only_a_signed_removal_removes(env, params, command_type):
    payload = request(env, "repo_destroy")
    payload["envelope"] = sign(env.server, params, command_type)
    assert refused(env, payload) == "wrong_command"


def test_a_wrapped_command_is_unwrapped(env):
    inner = {"command_type": "backup_run", "parameters": destroy_params(env)}
    payload = request(env, "repo_destroy")
    payload["envelope"] = sign(env.server, inner, "generic_command")
    assert env.call(payload)["ok"]


def test_a_cut_off_removal_is_finished_at_restates_own_name(env):
    env.call(request(env, "repo_destroy", staged=True))
    staged = os.path.join(env.root, ".restate-destroying-" + RID)
    assert env.stub.calls[-1] == ["/fake/restate", "--json", "destroy", staged,
                                  "--confirm", RID]  # fmt: skip


def test_the_section_off_refuses(env):
    env.rules["repositories"]["enabled"] = False
    assert refused(env, request(env, "repo_destroy")) == "op_disabled"
    # Absent (an upgrade kept an edited rules file): still refused, and the
    # refusal says which section to add (28.24).
    del env.rules["repositories"]
    assert refused(env, {"op": "proxy_reload"}) == "rules_section_missing"


# --------------------------------------------------------------------- ZFS


def test_a_zfs_dataset_is_checked_then_destroyed_exactly(env):
    env.stub.zfs = f"tank/backups\t{env.root}\ntank/backups/{NAME}\t{env.repo}\n"
    answer = env.call(request(env, "repo_destroy"))
    assert answer["kind"] == "zfs" and answer["zfs_exit"] == 0
    assert env.stub.calls[1] == ["/fake/restate", "--json", "--dry-run", "destroy",
                                 env.repo, "--confirm", RID]  # fmt: skip
    assert env.stub.calls[2] == ["/fake/zfs", "destroy", "-r", f"tank/backups/{NAME}"]


def test_a_busy_zfs_repository_is_left_alone(env):
    env.stub.zfs = f"tank/backups\t{env.root}\ntank/backups/{NAME}\t{env.repo}\n"
    env.stub.restate = [(5, "", "busy")]
    answer = env.call(request(env, "repo_destroy"))
    assert answer["exit_code"] == 5
    assert not any(c[1:2] == ["destroy"] for c in env.stub.calls)


@pytest.mark.parametrize("listing", [
    "tank/other/{name}\t{repo}\ntank/backups\t{root}\n",
    "tank/backups/{name}\t{repo}\n",
    "tank/backups\t{root}\ntank/backups/elsewhere\t{repo}\n",
])  # fmt: skip
def test_a_dataset_not_the_roots_own_child_is_refused(env, listing):
    env.stub.zfs = listing.format(name=NAME, repo=env.repo, root=env.root)
    assert refused(env, request(env, "repo_destroy")) == "dataset_mismatch"


# ------------------------------------------------------------------- btrfs


def _staged(env):
    path = os.path.join(env.root, ".restate-destroying-" + RID)
    os.mkdir(path)
    return path


def test_an_emptied_subvolume_is_deleted(env):
    path = _staged(env)
    env.part["is_subvolume"] = lambda p: p == path
    assert env.call(request(env, "repo_btrfs_cleanup"))["ok"]
    assert env.stub.calls == [["/fake/btrfs", "subvolume", "delete", path]]


def test_a_subvolume_cleanup_is_refused_unless_empty_staged_subvolume(env):
    path = _staged(env)
    env.part["is_subvolume"] = lambda p: False
    assert refused(env, request(env, "repo_btrfs_cleanup")) == "not_subvolume"
    env.part["is_subvolume"] = lambda p: True
    with open(os.path.join(path, "pack"), "w", encoding="utf-8") as handle:
        handle.write("x")
    assert refused(env, request(env, "repo_btrfs_cleanup")) == "not_empty"
    os.unlink(os.path.join(path, "pack"))
    os.rmdir(path)
    assert refused(env, request(env, "repo_btrfs_cleanup")) == "not_found"
    os.symlink("/etc", path)
    assert refused(env, request(env, "repo_btrfs_cleanup")) == "symlink"
    assert not env.stub.calls


def test_a_subvolume_cleanup_needs_the_signed_removal(env):
    payload = request(env, "repo_btrfs_cleanup")
    del payload["envelope"]
    assert refused(env, payload) == "unsigned"


# ------------------------------------------------------------------ grants


def test_only_the_repositorys_grants_are_removed(env):
    (env.grants / "web1.conf").write_text(f"repository = {env.repo}\n")
    (env.grants / "web2.conf").write_text(f"repository = {env.root}/web2\n")
    (env.grants / "notes.txt").write_text(f"repository = {env.repo}\n")
    os.symlink(env.grants / "web1.conf", env.grants / "link.conf")
    answer = env.call(request(env, "repo_grants_remove"))
    assert answer["removed"] == [str(env.grants / "web1.conf")]
    assert sorted(os.listdir(env.grants)) == ["link.conf", "notes.txt", "web2.conf"]


def test_grant_removal_needs_the_signed_removal(env):
    payload = request(env, "repo_grants_remove", repository=env.root + "/web2")
    assert refused(env, payload) == "mismatch"


# ----------------------------------------------------------------- listing


def _list(env, path=None, **fields):
    params = {"run_id": RUN, "action": "list_repositories", "path": path or env.root}
    payload = request(env, "repo_list", params, path=env.root)
    payload.update(fields)
    return payload


def test_a_signed_listing_builds_its_own_argv(env):
    assert env.call(_list(env))["ok"]
    assert env.stub.calls == [["/fake/restate", "--json", "repos", env.root]]


def test_a_removals_listing_is_of_its_target_path(env):
    env.call(request(env, "repo_list", path=env.root))
    assert env.stub.calls == [["/fake/restate", "--json", "repos", env.root]]
    assert refused(env, request(env, "repo_list", path=env.repo)) == "not_signed_path"


@pytest.mark.parametrize("path, code", [
    ("--result=/etc/x", "bad_path"),
    ("/etc", "not_signed_path"),
    ("/", "bad_path"),
])  # fmt: skip
def test_a_listing_of_another_path_is_refused(env, path, code):
    payload = _list(env)
    payload["path"] = path
    assert refused(env, payload) == code
    assert not env.stub.calls


def test_an_unsigned_listing_needs_a_configured_root(env):
    payload = {"op": "repo_list", "path": env.root}
    assert refused(env, payload) == "unsigned"
    env.rules["repositories"]["roots"] = [str(env.tmp / "elsewhere")]
    assert refused(env, payload) == "not_under_root"
    env.rules["repositories"]["roots"] = [env.root]
    assert env.call(payload)["ok"]
    assert env.stub.calls == [["/fake/restate", "--json", "repos", env.root]]


def test_extra_fields_never_reach_restate(env):
    env.call(_list(env, result="/etc/shadow", options=["--result", "/etc/x"]))
    env.call(
        request(env, "repo_destroy", result="/etc/shadow", dry_run="--even-protected")
    )
    for argv in env.stub.calls:
        assert not any("result" in word or "shadow" in word for word in argv)
        assert "--even-protected" not in argv


# ------------------------------------------------------------- the proxy


@pytest.mark.parametrize("platform, argv", [
    ("freebsd14", ["/fake/service", "restate_proxy", "reload"]),
    ("darwin", None),
])  # fmt: skip
def test_the_proxy_reload_is_fixed(env, platform, argv):
    env.part["sys"] = SimpleNamespace(platform=platform)
    answer = env.call({"op": "proxy_reload", "unit": "sshd.service"})
    assert answer["ok"]
    assert env.stub.calls == ([argv] if argv else [])


def test_the_systemd_proxy_reload_is_fixed(env, monkeypatch):
    env.part["sys"] = SimpleNamespace(platform="linux")
    monkeypatch.setattr(env.part["os"].path, "isdir",
                        lambda p: p == "/run/systemd/system")  # fmt: skip
    env.call({"op": "proxy_reload", "unit": "sshd.service"})
    assert env.stub.calls == [["/fake/systemctl", "reload", "restate-proxy.service"]]


# --------------------------------------------------------------- the runner


def test_the_runner_runs_a_fixed_argv_with_a_clean_environment(helper, monkeypatch):
    part = helper.load_part("repos")
    seen = {}

    class Proc:
        returncode = 3
        pid = 1

        def __init__(self, argv, **kwargs):
            seen.update(argv=argv, **kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def communicate(self, timeout=None):
            seen["timeout"] = timeout
            return b'{"repositories": []}', b"partial"

    monkeypatch.setattr(part["subprocess"], "Popen", Proc)
    answer = part["run"](["/usr/sbin/restate", "--json", "repos", "/srv"], 60)
    assert answer == {
        "exit_code": 3,
        "stdout": '{"repositories": []}',
        "stderr": "partial",
    }
    assert seen["argv"] == ["/usr/sbin/restate", "--json", "repos", "/srv"]
    assert set(seen["env"]) == {"PATH", "LC_ALL", "LANG"} and seen["cwd"] == "/"
    assert seen["timeout"] == 60
