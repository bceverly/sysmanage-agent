# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A deployment plan's root step and file go to the root helper on an agent
that elevates through sudo (server ROADMAP 28.24): sudoers no longer grants
systemd-run, find, sed, rsync, curl, chmod, chown, install, mv, useradd or
``snap install``, so the helper runs such a step exactly as the server
signed it, and writes a signed file from the signed content.  A root agent,
and a step without root, keep their own path."""

import ast
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.core import root_files, root_helper
from src.sysmanage_agent.operations import generic_deployment_plan, plan_steps
from src.sysmanage_agent.operations.generic_deployment import GenericDeployment


class FakeHelper:
    """root_helper.request: requests (and timeouts) recorded, one answer."""

    def __init__(self):
        self.requests = []
        self.timeouts = []
        self.answer = {"ok": True}

    async def __call__(self, payload, timeout=0):
        self.requests.append(payload)
        self.timeouts.append(timeout)
        return dict(self.answer)


@pytest.fixture
def helper(monkeypatch):
    fake = FakeHelper()
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(root_helper, "request", fake)
    monkeypatch.setattr(root_helper, "signed_fields",
                        lambda agent=None: {"envelope": {"m": 1}, "announcement": "doc"})  # fmt: skip
    monkeypatch.setattr(plan_steps, "is_root", lambda: False)
    # Unprivileged wherever the suite runs (Windows has no euid: root there).
    monkeypatch.setattr(generic_deployment_plan, "is_root", lambda: False)
    return fake


def _deployment():
    agent = Mock()
    agent.send_message = AsyncMock()
    return GenericDeployment(agent)


@pytest.mark.parametrize("argv, spec", [
    (["sudo", "rsync", "-a", "/a/", "/b/"], {}),
    (["sudo", "-n", "/usr/bin/chmod", "-R", "a-w", "/v"], {}),
    (["install", "-m", "0644", "/a", "/b"], {"sudo": True}),
    (["doas", "sed", "-i", "s/a/b/", "/etc/x"], {}),
    (["sudo", "systemd-run", "--scope", "--", "apt-mirror", "/c"], {}),
    (["sudo", "snap", "install", "lxd"], {}),
    (["sudo", "skopeo", "copy", "oci:/a:t", "containers-storage:x"], {}),
    # 28.3: sudoers grants these in the agent's own forms only.
    (["sudo", "apt-get", "-o", "Dpkg::Options::=--force-confold", "update"], {}),
    (["sudo", "ln", "-sfn", "v3", "/srv/env"], {}),
    (["sudo", "nginx", "-t"], {}),
    (["systemctl", "daemon-reload"], {"sudo": True}),
])  # fmt: skip
@pytest.mark.usefixtures("helper")
def test_a_narrowed_program_run_as_root_goes_to_the_helper(argv, spec):
    assert plan_steps.through_helper(argv, spec)


@pytest.mark.parametrize("argv, spec", [
    (["rsync", "-a", "/a/", "/b/"], {}),
    (["sudo", "virsh", "list"], {}),
    (["sudo", "rm", "-f", "/x"], {}),
    (["qemu-img", "info", "/x"], {"sudo": True}),
    (["sh", "-c", "sudo -n rsync -a /a /b"], {}),
])  # fmt: skip
@pytest.mark.usefixtures("helper")
def test_anything_else_keeps_its_own_path(argv, spec):
    assert not plan_steps.through_helper(argv, spec)


def test_a_root_agent_or_one_without_the_helper_keeps_its_own_path(monkeypatch):
    monkeypatch.setattr(plan_steps, "is_root", lambda: True)
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    assert not plan_steps.through_helper(["sudo", "rsync", "/a", "/b"], {})
    monkeypatch.setattr(plan_steps, "is_root", lambda: False)
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    assert not plan_steps.through_helper(["sudo", "rsync", "/a", "/b"], {})
    assert root_files.use_helper() is False


@pytest.mark.asyncio
async def test_a_step_goes_with_the_signed_plan_and_reports_like_any_step(helper):
    helper.answer = {"ok": True, "exit_code": 0, "stdout": "Number of files: 3",
                     "stderr": ""}  # fmt: skip
    argv = ["sudo", "rsync", "-a", "--stats", "/a/", "/b/"]
    spec = {"argv": argv, "timeout": 7200, "description": "copy"}
    result, error, hard = await plan_steps.run(argv, spec, (0,), {"k": 1})
    assert helper.requests == [{"op": "plan_step", "argv": argv,
                                "envelope": {"m": 1}, "announcement": "doc"}]  # fmt: skip
    assert helper.timeouts == [7200 + plan_steps.MARGIN]
    assert result["success"] and result["stdout"] == "Number of files: 3"
    assert result["returncode"] == 0 and result["k"] == 1
    assert error is None and not hard


@pytest.mark.asyncio
async def test_a_failing_step_honors_ok_exit_codes_and_ignore_errors(helper):
    helper.answer = {"ok": False, "exit_code": 1, "stdout": "", "stderr": "none"}
    argv = ["sudo", "find", "/m", "-name", "*.tmp", "-delete"]
    result, error, hard = await plan_steps.run(argv, {}, (0, 1), {})
    assert result["success"] and error is None and not hard
    result, error, hard = await plan_steps.run(argv, {"description": "tidy"}, (0,), {})
    assert not result["success"] and "tidy" in error and "none" in error and hard
    _r, _e, hard = await plan_steps.run(argv, {"ignore_errors": True}, (0,), {})
    assert not hard


@pytest.mark.asyncio
async def test_a_refusal_is_reported_with_its_reason(helper):
    helper.answer = {"ok": False, "code": "not_signed", "detail": "not in the plan"}
    result, error, hard = await plan_steps.run(["sudo", "mv", "/a", "/b"], {}, (0,), {})
    assert not result["success"] and result["returncode"] == 1
    assert "not in the plan" in result["stderr"] and "not in the plan" in error and hard


@pytest.mark.asyncio
async def test_the_plan_runner_hands_a_narrowed_root_step_to_the_helper(helper):
    helper.answer = {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
    deployment = _deployment()
    spec = {"argv": ["chmod", "-R", "a-w", "/var/mirror/v1"], "sudo": True}
    with patch.object(deployment, "_exec_plan_command", new=AsyncMock()) as direct:
        result, error, _hard = await deployment._run_one_plan_command(spec)
    direct.assert_not_awaited()
    assert result["success"] and error is None
    assert helper.requests[0]["argv"] == spec["argv"]


@pytest.mark.asyncio
async def test_the_plan_runner_keeps_other_steps(helper):
    deployment = _deployment()
    spec = {
        "argv": ["qemu-img", "info", "/var/lib/libvirt/images/a.qcow2"],
        "sudo": True,
    }
    with patch.object(
        deployment, "_exec_plan_command", new=AsyncMock(return_value=({}, None, False))
    ) as direct:
        await deployment._run_one_plan_command(spec)
    assert direct.await_args.args[1] == [
        "sudo", "-n", "qemu-img", "info", "/var/lib/libvirt/images/a.qcow2"
    ]  # fmt: skip
    assert not helper.requests


# ------------------------------------------------------------ plan files


@pytest.mark.asyncio
async def test_a_file_the_agent_cannot_write_is_written_by_the_helper(helper):
    deployment = _deployment()
    with patch.object(deployment, "_run_sudo", new=AsyncMock()) as sudo:
        await deployment._write_via_sudo(
            "x", mode=0o644, owner_uid=0, owner_gid=0, dest_path="/etc/app.conf"
        )
    sudo.assert_not_awaited()
    assert helper.requests == [{"op": "plan_file", "path": "/etc/app.conf",
                                "action": "write", "envelope": {"m": 1},
                                "announcement": "doc"}]  # fmt: skip


@pytest.mark.asyncio
async def test_a_refused_file_write_is_a_permission_error(helper):
    helper.answer = {"ok": False, "code": "denied_path", "detail": "no"}
    with pytest.raises(PermissionError):
        await _deployment()._write_via_sudo(
            "x", mode=0o644, owner_uid=0, owner_gid=0, dest_path="/etc/sudoers.d/x"
        )


@pytest.mark.asyncio
async def test_a_backup_the_agent_cannot_make_is_left_to_the_helper(helper, tmp_path):
    original = tmp_path / "clamd.conf"
    original.write_text("old\n")
    deployment = _deployment()
    with patch(
        "src.sysmanage_agent.operations.generic_deployment.shutil.copy2",
        side_effect=PermissionError("denied"),
    ), patch.object(deployment, "_run_sudo", new=AsyncMock()) as sudo:
        backup, error = await deployment._maybe_backup(str(original), True)
    assert error is None and backup == str(original) + ".sysmanage.bak"
    sudo.assert_not_awaited()
    assert not helper.requests


@pytest.mark.asyncio
async def test_a_rollback_in_a_root_owned_directory_asks_the_helper(helper, tmp_path):
    target = tmp_path / "clamd.conf"
    target.write_text("bad\n")
    deployment = _deployment()
    with patch(
        "src.sysmanage_agent.operations.generic_deployment.os.replace",
        side_effect=PermissionError("denied"),
    ), patch.object(deployment, "_run_sudo", new=AsyncMock()) as sudo:
        message = await deployment._rollback_file(str(target), str(target) + ".bak")
    sudo.assert_not_awaited()
    assert "Restored" in message
    assert helper.requests[0]["op"] == "plan_file"
    assert helper.requests[0]["action"] == "restore"
    helper.answer = {"ok": False, "code": "no_backup", "detail": "gone"}
    with patch(
        "src.sysmanage_agent.operations.generic_deployment.os.replace",
        side_effect=PermissionError("denied"),
    ):
        message = await deployment._rollback_file(str(target), str(target) + ".bak")
    assert "could not be restored" in message


def test_the_agent_and_its_helper_agree_on_the_programs():
    """Read from the helper's source rather than run: it is POSIX-only (it
    needs os.O_NOFOLLOW at import), and the suite also runs on Windows."""
    part = Path(__file__).resolve().parent.parent / "installer/common/agent-helper-plan"
    tree = ast.parse(part.read_text(encoding="utf-8"), str(part))
    tools = [
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(getattr(t, "id", None) == "PLAN_TOOLS" for t in node.targets)
    ]
    assert len(tools) == 1
    assert frozenset(tools[0]) == plan_steps.PLAN_TOOLS
