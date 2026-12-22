# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's plan part (installer/common/agent-helper-plan, server
ROADMAP 28.24): a root step of the server's signed plan runs only as signed
and only as often as the plan holds it, with a program sudoers no longer
grants; a plan's file is written from the signed content, mode and owner --
and each way a step, a path, a signature or a replay is refused."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import hashlib
import io
import json
import os
import stat
from types import SimpleNamespace

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import HOST, server, sign  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytestmark = pytest.mark.skip(reason="no ML-DSA-87 on this host")

RSYNC = ["sudo", "rsync", "-aH", "--stats", "/var/mirror/a/", "/var/mirror/b/"]


class Runner:
    """run_step: argv and timeout recorded, an exit code scripted."""

    def __init__(self):
        self.calls = []
        self.exit = 0

    def __call__(self, argv, seconds):
        self.calls.append((list(argv), seconds))
        return {"exit_code": self.exit, "stdout": "Number of files: 3", "stderr": ""}


@pytest.fixture
def env(helper, server, tmp_path, monkeypatch):
    part = helper.load_part("plan")
    real = helper.load_part
    monkeypatch.setattr(helper, "load_part",
                        lambda name: part if name == "plan" else real(name))  # fmt: skip
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/fake/" + names[0]
    )
    runner = Runner()
    real_run_step = part["run_step"]
    part["run_step"] = runner
    base = tmp_path / "root"
    base.mkdir()
    rules = {"playbooks": {"server_identity_sha256": server["pin"], "host_id": HOST},
             "plan_steps": {"enabled": True, "deny_prefixes": [str(base / "deny")],
                            "max_timeout": 3600}}  # fmt: skip
    ns = SimpleNamespace(helper=helper, part=part, runner=runner, base=base, rules=rules,
                         real_run_step=real_run_step)  # fmt: skip

    def call(request):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps(ns.rules), encoding="utf-8")
        path.chmod(0o644)
        return helper.handle_request(request, str(path), str(tmp_path / "state"))

    def refused(request):
        with pytest.raises(helper.Refused) as caught:
            call(request)
        return caught.value.code

    def signed(op, parameters, command_type="apply_deployment_plan", **fields):
        return {"op": op, "envelope": sign(server, parameters, command_type),
                "announcement": server["document"], **fields}  # fmt: skip

    ns.call, ns.refused, ns.signed = call, refused, signed
    return ns


def _step(env, argv, commands=None):
    commands = commands if commands is not None else [{"argv": argv, "timeout": 600}]
    return env.signed("plan_step", {"plan": {"commands": commands}}, argv=argv)


# ------------------------------------------------------------- plan_step


def test_a_signed_root_step_runs_with_the_root_owned_program(env):
    answer = env.call(_step(env, RSYNC))
    assert answer["ok"] and answer["exit_code"] == 0
    assert answer["stdout"] == "Number of files: 3"
    assert env.runner.calls == [(["/fake/rsync"] + RSYNC[2:], 600)]


def test_sudo_true_steps_and_sudo_n_and_absolute_programs_run(env):
    argv = ["install", "-m", "0644", "/tmp/a", "/var/mirror/a"]
    request = _step(env, argv, [{"argv": argv, "sudo": True}])
    assert env.call(request)["ok"]
    argv = ["sudo", "-n", "/usr/bin/chmod", "-R", "a-w", "/var/mirror/v1"]
    assert env.call(_step(env, argv))["ok"]
    assert env.runner.calls[1][0] == ["/fake/chmod", "-R", "a-w", "/var/mirror/v1"]


def test_the_timeout_is_the_steps_own_capped_by_the_rules(env):
    env.call(_step(env, RSYNC, [{"argv": RSYNC, "timeout": 99999}]))
    env.call(_step(env, RSYNC, [{"argv": RSYNC}]))
    assert [c[1] for c in env.runner.calls] == [3600, 60]


def test_a_failing_step_is_reported_not_refused(env):
    env.runner.exit = 23
    answer = env.call(_step(env, RSYNC))
    assert not answer["ok"] and answer["exit_code"] == 23


def test_a_step_the_plan_does_not_hold_is_refused(env):
    other = RSYNC[:-1] + ["/etc/"]
    request = env.signed(
        "plan_step", {"plan": {"commands": [{"argv": RSYNC}]}}, argv=other
    )
    assert env.refused(request) == "not_signed"
    assert not env.runner.calls


def test_a_step_the_plan_runs_without_root_is_refused(env):
    argv = ["rsync", "-a", "/a/", "/b/"]
    assert env.refused(_step(env, argv, [{"argv": argv}])) == "not_signed"


@pytest.mark.parametrize("argv", [
    ["sudo", "sh", "-c", "id"],
    ["sudo", "rm", "-rf", "/var/x"],
    ["sudo", "python3", "-c", "x"],
    ["sudo", "./rsync", "-a", "/a", "/b"],
    ["sudo"],
    ["sudo", "-n"],
])  # fmt: skip
def test_only_the_narrowed_programs_are_run(env, argv):
    assert env.refused(_step(env, argv)) in ("bad_program", "bad_option")


def test_an_unsigned_or_wrongly_typed_command_is_refused(env):
    assert env.refused({"op": "plan_step", "argv": RSYNC}) == "unsigned"
    request = env.signed("plan_step", {"plan": {"commands": [{"argv": RSYNC}]}},
                         "deploy_files", argv=RSYNC)  # fmt: skip
    assert env.refused(request) == "wrong_command"


def test_each_step_runs_as_often_as_the_plan_holds_it(env):
    request = _step(env, RSYNC, [{"argv": RSYNC}, {"argv": RSYNC}])
    env.call(request)
    env.call(request)
    assert env.refused(request) == "replayed"
    assert len(env.runner.calls) == 2


def test_a_missing_program_is_refused(env, monkeypatch):
    monkeypatch.setattr(env.helper, "find_tool", lambda names, path=None: None)
    assert env.refused(_step(env, RSYNC)) == "no_tool"


def test_the_section_must_be_there_and_on(env):
    del env.rules["plan_steps"]
    assert env.refused(_step(env, RSYNC)) == "rules_section_missing"
    env.rules["plan_steps"] = {"enabled": False}
    assert env.refused(_step(env, RSYNC)) == "op_disabled"


def test_run_step_runs_with_a_clean_environment(env, tmp_path):
    script = tmp_path / "show"
    script.write_text('#!/bin/sh\npwd; echo "$PATH|$HOME|$LC_ALL|${SECRET:-}"\n')
    script.chmod(0o755)
    os.environ["SECRET"] = "leak"
    try:
        done = env.real_run_step([str(script)], 10)
    finally:
        del os.environ["SECRET"]
    lines = done["stdout"].splitlines()
    assert done["exit_code"] == 0 and lines[0] == "/"
    assert lines[1] == f"{env.helper.SAFE_PATH}|/root|C|"


def test_run_step_stops_a_step_that_runs_too_long(env):
    with pytest.raises(env.helper.Refused) as caught:
        env.real_run_step(["/bin/sleep", "5"], 1)
    assert caught.value.code == "timeout"


# ------------------------------------------------------------- plan_file


def _spec(path, content="key = value", **extra):
    return {"path": str(path), "content": content, "permissions": "0640",
            "owner_uid": os.getuid(), "owner_gid": os.getgid(), **extra}  # fmt: skip


def _file(env, spec, command="deploy_files", action="write"):
    params = {"files": [spec]}
    if command == "apply_deployment_plan":
        params = {"plan": {"files": [spec], "commands": []}}
    if command == "execute_command_sequence":
        params = {"steps": [{"type": "deploy_file", **spec}]}
    return env.signed("plan_file", params, command, path=spec["path"], action=action)


@pytest.mark.parametrize(
    "command", ["deploy_files", "apply_deployment_plan", "execute_command_sequence"]
)
def test_a_signed_file_is_written_from_the_signed_content(env, command):
    target = env.base / "etc" / "app" / "app.conf"
    answer = env.call(_file(env, _spec(target), command))
    assert answer["ok"] and target.read_text() == "key = value\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o755
    assert answer["sha256"] == hashlib.sha256(b"key = value\n").hexdigest()


def test_mode_falls_back_to_the_plans_mode_field(env):
    target = env.base / "script.sh"
    spec = _spec(target)
    del spec["permissions"]
    spec["mode"] = 0o700
    env.call(_file(env, spec))
    assert stat.S_IMODE(target.stat().st_mode) == 0o700


def test_a_backup_is_kept_and_can_be_put_back(env):
    target = env.base / "clamd.conf"
    target.write_text("old\n")
    os.chmod(target, 0o600)
    spec = _spec(target, "new", backup=True)
    answer = env.call(_file(env, spec))
    backup = env.base / "clamd.conf.sysmanage.bak"
    assert answer["backup_path"] == str(backup) and backup.read_text() == "old\n"
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert target.read_text() == "new\n"
    assert env.call(_file(env, spec, action="restore"))["ok"]
    assert target.read_text() == "old\n" and not backup.exists()


def test_restore_needs_a_signed_backup(env):
    target = env.base / "x.conf"
    assert env.refused(_file(env, _spec(target), action="restore")) == "no_backup"


def test_a_file_the_command_does_not_hold_is_refused(env):
    request = _file(env, _spec(env.base / "a.conf"))
    request["path"] = str(env.base / "b.conf")
    assert env.refused(request) == "not_signed"


def test_a_content_that_does_not_match_its_hash_is_refused(env):
    spec = _spec(env.base / "a.conf", expected_sha256="0" * 64)
    assert env.refused(_file(env, spec)) == "mismatch"
    assert not (env.base / "a.conf").exists()


@pytest.mark.parametrize("path", ["/etc/sudoers.d/x", "/etc/sudoers", "/proc/x/y",
                                  "/etc/sysmanage-agent-helper.json"])  # fmt: skip
def test_protected_paths_are_refused(env, path):
    assert env.refused(_file(env, _spec(path))) == "denied_path"


def test_the_rules_deny_prefixes_are_refused(env):
    assert env.refused(_file(env, _spec(env.base / "deny" / "x"))) == "denied_path"


@pytest.mark.parametrize("path", ["relative", "/", "/x", "/a/../b", "//a/b"])
def test_bad_paths_are_refused(env, path):
    assert env.refused(_file(env, _spec(path))) == "bad_path"


def test_a_symlinked_parent_the_agent_planted_is_not_followed(env, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    planted = env.base / "planted"
    planted.symlink_to(elsewhere)
    # nosemgrep: insecure-file-permissions -- deliberately world-writable temp dir: the test proves a planted symlink there is refused; codeql[py/overly-permissive-file] a world-writable temp dir on purpose: the test proves the helper refuses it
    os.chmod(env.base, 0o777)
    try:
        assert env.refused(_file(env, _spec(planted / "x.conf"))) == "symlink"
    finally:
        # nosemgrep: insecure-file-permissions -- restores the temp dir's normal 0755 after the refusal test; codeql[py/overly-permissive-file] restores the temp dir's normal 0755
        os.chmod(env.base, 0o755)
    assert not (elsewhere / "x.conf").exists()


def test_a_symlink_at_the_target_is_replaced_not_followed(env, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    target = env.base / "link.conf"
    target.symlink_to(victim)
    env.call(_file(env, _spec(target)))
    assert victim.read_text() == "keep\n" and not target.is_symlink()


def test_a_file_is_written_as_often_as_the_command_holds_it(env):
    request = _file(env, _spec(env.base / "once.conf"))
    env.call(request)
    assert env.refused(request) == "replayed"


@pytest.mark.parametrize("bad", [{"owner_uid": -1}, {"owner_gid": "root"},
                                 {"content": None}, {"owner_uid": True}])  # fmt: skip
def test_bad_specs_are_refused(env, bad):
    spec = {**_spec(env.base / "bad.conf"), **bad}
    assert env.refused(_file(env, spec)) == "bad_option"


def test_an_unknown_action_is_refused(env):
    assert (
        env.refused(_file(env, _spec(env.base / "a"), action="chmod")) == "bad_option"
    )


def test_plan_ops_work_in_the_agents_own_namespace(env):
    assert {"plan_step", "plan_file"} <= set(env.helper.AGENT_NAMESPACE_OPS)
    assert set(env.helper.PLAN_OPS) == set(env.part["OPS"])


# ------------------------------------------------------- the namespaces


class _Out:
    """sys.stdout with a byte buffer, as the relay writes to."""

    def __init__(self):
        self.buffer = io.BytesIO()
        self.text = io.StringIO()

    def write(self, text):
        return self.text.write(text)

    def flush(self):
        return None


def _main(helper, monkeypatch, request, relayed):
    calls = []

    def host_namespace(argv, data=b""):
        calls.append((argv, data))
        return relayed

    out = _Out()
    monkeypatch.setattr(helper.os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "host_namespace", host_namespace)
    monkeypatch.setattr(
        helper, "handle_request", lambda req: {"ok": True, "here": True}
    )
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    monkeypatch.setattr(helper.sys, "stdout", out)
    data = json.dumps(request).encode()
    monkeypatch.setattr(helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(data)))
    code = helper.main(["request"])
    return code, out, calls, data


def test_other_ops_are_answered_in_the_host_namespace(helper, monkeypatch):
    request = {"op": "file_remove", "path": "/etc/restate/x"}
    code, out, calls, data = _main(
        helper, monkeypatch, request, (b'{"ok": false}\n', 64)
    )
    assert code == 64 and out.buffer.getvalue() == b'{"ok": false}\n'
    assert calls == [(["request"], data)] and not out.text.getvalue()


def test_plan_ops_are_answered_where_the_agent_runs(helper, monkeypatch):
    for op in ("plan_step", "plan_file", "snap_install"):
        code, out, calls, _data = _main(helper, monkeypatch, {"op": op}, (b"", 1))
        assert code == 0 and not calls
        assert json.loads(out.text.getvalue()) == {"ok": True, "here": True}


def test_without_another_namespace_the_request_is_answered_here(helper, monkeypatch):
    code, out, calls, _data = _main(helper, monkeypatch, {"op": "file_remove"}, None)
    assert code == 0 and len(calls) == 1 and json.loads(out.text.getvalue())["here"]


def test_host_namespace_relays_the_request_through_nsenter(helper, monkeypatch):
    monkeypatch.setattr(helper.os.path, "exists", lambda path: True)
    links = {"/proc/self/ns/mnt": "mnt:[1]", "/proc/1/ns/mnt": "mnt:[2]"}
    monkeypatch.setattr(helper.os, "readlink", links.get)
    monkeypatch.setattr(
        helper, "find_tool", lambda names, path=None: "/usr/bin/nsenter"
    )
    seen = {}

    def run(argv, **kwargs):
        seen["argv"], seen["input"] = argv, kwargs.get("input")
        return SimpleNamespace(stdout=b'{"ok": true}\n', returncode=0)

    monkeypatch.setattr(helper.subprocess, "run", run)
    assert helper.host_namespace(["request"], b"{}") == (b'{"ok": true}\n', 0)
    assert seen["argv"][:5] == ["/usr/bin/nsenter", "--target", "1", "--mount", "--"]
    assert (
        seen["argv"][-2:] == ["request", helper.HOST_NS_FLAG] and seen["input"] == b"{}"
    )
    assert helper.host_namespace(["request", helper.HOST_NS_FLAG], b"{}") is None
    links["/proc/1/ns/mnt"] = "mnt:[1]"
    assert helper.host_namespace(["request"], b"{}") is None


# ------------------------------------ the agent's own trust configuration (28.2)


@pytest.mark.parametrize("path", [
    "/etc/sysmanage-agent.yaml",
    "/etc/sysmanage-agent/server_command_keys.json",
    "/usr/local/etc/sysmanage-agent.yaml",
    "/usr/pkg/etc/sysmanage-agent/client.key",
    "/var/lib/sysmanage-agent/agent.db",
    "/var/db/sysmanage-agent/agent.db",
    "/etc/sudoers.d/sysmanage-agent",
    "/usr/sbin/sysmanage-agent-helper-plan",
])  # fmt: skip
@pytest.mark.parametrize("command", ["deploy_files", "apply_deployment_plan",
                                     "execute_command_sequence"])  # fmt: skip
def test_the_agents_own_files_are_never_written(env, path, command):
    assert env.refused(_file(env, _spec(path), command)) == "denied_path"


@pytest.mark.parametrize("argv", [
    ["sudo", "mv", "/tmp/new.yaml", "/etc/sysmanage-agent.yaml"],
    ["sudo", "mv", "/tmp/sysmanage-agent.yaml", "/etc/"],
    ["sudo", "install", "-m", "0644", "/tmp/a", "/etc/sysmanage-agent/server_pins.json"],
    ["sudo", "install", "--target-directory=/etc/sysmanage-agent", "/tmp/a"],
    ["sudo", "chmod", "0666", "/etc/sysmanage-agent.yaml"],
    ["sudo", "chown", "-R", "nobody", "/var/lib/sysmanage-agent"],
    ["sudo", "chown", "-R", "nobody", "/etc"],
    ["sudo", "chmod", "-R", "a+w", "/"],
    ["sudo", "sed", "-i", "s/false/true/", "/etc/sysmanage-agent.yaml"],
    ["sudo", "curl", "-o/etc/sysmanage-agent.yaml", "https://x/y"],
    ["sudo", "rsync", "-a", "/tmp/sysmanage-agent", "/usr/local/etc/"],
    ["sudo", "find", "/var/lib", "-name", "agent.db", "-delete"],
])  # fmt: skip
def test_a_step_never_changes_the_agents_own_files(env, argv):
    assert env.refused(_step(env, argv)) == "denied_path"
    assert not env.runner.calls


def test_a_step_beside_the_agents_files_still_runs(env):
    argv = ["sudo", "install", "-m", "0644", "/tmp/a.conf", "/etc/"]
    assert env.call(_step(env, argv))["ok"]
    argv = ["sudo", "chmod", "0644", "/etc/ntp.conf"]
    assert env.call(_step(env, argv))["ok"]


def test_the_rules_deny_prefixes_hold_for_steps(env):
    argv = ["sudo", "chmod", "0600", str(env.base / "deny" / "x")]
    assert env.refused(_step(env, argv)) == "denied_path"


def test_the_helpers_copy_is_the_agents_list(env, helper):
    from src.sysmanage_agent.backup import agent_trust

    files = helper.load_part("files")
    assert env.part["AGENT_TRUST"] == list(agent_trust.DEPLOY_PROTECTED_UNIX)
    assert files["AGENT_TRUST"] == list(agent_trust.DEPLOY_PROTECTED_UNIX)
