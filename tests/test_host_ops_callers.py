# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's callers of the root helper's host changes (server ROADMAP
28.24): where the agent elevates through sudo it sends the helper's op
(snap_install, user_add, sources_codename, ufw_forward_accept,
rc_script_install, rc_conf_set, grub_fips, repo_file_write, swap_fstab,
swap_file_mode) and runs no sed / install / chmod / useradd / snap install
through sudo; a root agent keeps its direct path."""

# pylint: disable=protected-access

import io
import logging
import os
import subprocess
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.collection.update_detection_linux import LinuxUpdateDetector
from src.sysmanage_agent.core import agent_privileges, bsd_service_control, root_helper
from src.sysmanage_agent.operations import (
    fips_switch,
    lxd_firewall_helper,
    release_upgrade,
    repository_files,
    swap_file,
)
from src.sysmanage_agent.operations.user_account_operations import UserAccountOperations

HELPER = "/usr/sbin/sysmanage-agent-helper"
OK = {"ok": True, "exit_code": 0, "stdout": "done", "stderr": "", "changed": True}


@pytest.fixture
def helper(monkeypatch):
    """An unprivileged agent with its root helper installed; the requests
    it sends are recorded."""
    sent = []

    def sync(payload, timeout=root_helper.DEFAULT_TIMEOUT):
        del timeout
        sent.append(dict(payload))
        return dict(answers.pop(0)) if answers else dict(OK)

    async def request(payload, timeout=root_helper.DEFAULT_TIMEOUT):
        return sync(payload, timeout)

    answers = []
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: HELPER)
    monkeypatch.setattr(root_helper, "request_sync", sync)
    monkeypatch.setattr(root_helper, "request", request)
    monkeypatch.setattr(root_helper, "signed_fields",
                        lambda agent=None: {"envelope": {"e": 1}, "announcement": "a"})  # fmt: skip
    monkeypatch.setattr(agent_privileges, "elevate",
                        lambda argv, system=None: ["sudo", "-n", *argv])  # fmt: skip
    run = MagicMock(side_effect=AssertionError("no program through sudo"))
    monkeypatch.setattr(subprocess, "run", run)
    return MagicMock(sent=sent, answers=answers)


# ------------------------------------------------------------------- snap


def test_a_snap_goes_through_the_helper_and_retries_classic(helper):
    helper.answers.append({"ok": False, "exit_code": 1, "stdout": "",
                           "stderr": "requires classic confinement"})  # fmt: skip
    result = LinuxUpdateDetector()._install_with_snap("code")
    assert result["success"] is True and result["output"] == "done"
    assert helper.sent == [
        {"op": "snap_install", "name": "code", "classic": False},
        {"op": "snap_install", "name": "code", "classic": True},
    ]


def test_a_refused_snap_says_why(helper):
    helper.answers.append(
        {"ok": False, "code": "bad_name", "detail": "not a snap name"}
    )
    result = LinuxUpdateDetector()._install_with_snap("--devmode")
    assert result["success"] is False and "not a snap name" in result["error"]
    assert len(helper.sent) == 1


# ---------------------------------------------------------------- user_add


@pytest.mark.asyncio
@pytest.mark.parametrize("system", ["Linux", "FreeBSD", "NetBSD"])
async def test_a_user_is_added_by_the_helper_from_the_signed_command(helper, system):
    ops = UserAccountOperations(MagicMock(update_user_access=AsyncMock()))
    ops.system_platform = system
    with patch("asyncio.create_subprocess_exec", side_effect=AssertionError("ran")):
        result = await ops.create_host_user({"username": "alice", "uid": 1001})
    assert result["success"] is True
    assert helper.sent == [
        {"op": "user_add", "envelope": {"e": 1}, "announcement": "a"}
    ]


@pytest.mark.asyncio
async def test_a_refused_user_add_reports_the_helper_reason(helper):
    helper.answers.append({"ok": False, "code": "bad_uid", "detail": "never 0"})
    ops = UserAccountOperations(MagicMock(update_user_access=AsyncMock()))
    ops.system_platform = "Linux"
    result = await ops.create_host_user({"username": "alice"})
    assert result == {"success": False, "error": "never 0"}


# --------------------------------------------------------- release upgrade


def test_debian_sources_move_through_the_helper(helper):
    del helper
    step = release_upgrade._codename_rewrite("bookworm", "trixie", ["/etc/apt/x"])
    assert step.startswith("printf '%s\\n' ")
    assert '"op":"sources_codename","from":"bookworm","to":"trixie"' in step
    assert step.endswith(f"| sudo -n {HELPER} request") and "sed" not in step


def test_a_root_agent_still_rewrites_with_sed(monkeypatch):
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    monkeypatch.setattr(
        agent_privileges, "elevate", lambda argv, system=None: list(argv)
    )
    step = release_upgrade._codename_rewrite("bookworm", "trixie", ["/etc/apt/x"])
    assert step.startswith("sed -i")


@pytest.mark.skipif(os.name == "nt", reason="a POSIX shell")
def test_the_shell_step_pipes_exactly_the_request(tmp_path, monkeypatch):
    fake = tmp_path / "helper"
    fake.write_text(f"#!/bin/sh\ncat > {tmp_path}/got\n", encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: str(fake))
    monkeypatch.setattr(
        agent_privileges, "elevate", lambda argv, system=None: list(argv)
    )
    payload = {"op": "sources_codename", "from": "it's", "to": "a $(b)"}
    subprocess.run(["sh", "-c", root_helper.shell_request(payload)], check=True)
    import json  # pylint: disable=import-outside-toplevel

    assert json.loads((tmp_path / "got").read_text(encoding="utf-8")) == payload


# ---------------------------------------------------------------- fips


def test_sles_fips_edits_grub_through_the_helper(helper):
    del helper
    command, refusal = fips_switch.sles_command(True, "1-2", read=lambda: "")
    assert refusal is None
    assert command.startswith(
        "sudo -n zypper --non-interactive install -t pattern fips"
    )
    assert '"op":"grub_fips","enable":true' in command
    assert command.endswith("sudo -n grub2-mkconfig -o /boot/grub2/grub.cfg")
    assert " install -m" not in command


def test_sles_fips_off_skips_the_pattern(helper):
    del helper
    command, _refusal = fips_switch.sles_command(False, None)
    assert command.startswith("printf") and '"enable":false' in command


# ---------------------------------------------------------------- lxd / ufw


def test_lxd_forwarding_goes_through_the_helper(helper, monkeypatch):
    monkeypatch.setattr(
        lxd_firewall_helper, "_detect_bridge_subnet", lambda b: "10.9.0.0/24"
    )
    errors = []
    lxd_firewall_helper._set_ufw_forward_policy(errors)
    lxd_firewall_helper._configure_nat_masquerade(logging.getLogger(), "lxdbr0", errors)
    assert not errors
    assert helper.sent == [
        {"op": "ufw_forward_accept", "step": "forward_policy"},
        {"op": "ufw_forward_accept", "step": "nat_masquerade", "subnet": "10.9.0.0/24"},
    ]


def test_a_refused_lxd_step_is_an_error(helper):
    helper.answers.append({"ok": False, "code": "symlink", "detail": "a link"})
    errors = []
    lxd_firewall_helper._set_ufw_forward_policy(errors)
    assert errors == ["Failed to set UFW forward policy: a link"]


def test_ip_forwarding_is_persisted_by_the_helper(helper, monkeypatch):
    # The module's own ``open`` (looked up before the builtin) reads "0".
    monkeypatch.setattr(lxd_firewall_helper, "open",
                        lambda *_a, **_k: io.StringIO("0\n"), raising=False)  # fmt: skip
    done = subprocess.CompletedProcess([], 0, "", "")
    monkeypatch.setattr(subprocess, "run", MagicMock(return_value=done))
    errors = []
    lxd_firewall_helper._enable_ip_forwarding(logging.getLogger(), errors)
    assert helper.sent == [{"op": "ufw_forward_accept", "step": "sysctl_persist"}]
    assert subprocess.run.call_args.args[0][-1] == "net.ipv4.ip_forward=1"


# ------------------------------------------------------------ NetBSD rc.d


def test_netbsd_enable_goes_through_the_helper(helper, tmp_path):
    examples = tmp_path / "examples"
    examples.mkdir()
    (examples / "clamd").write_text("#!/bin/sh\n", encoding="utf-8")
    ok, error = bsd_service_control.netbsd_set_enabled(
        "clamd", True, str(tmp_path / "rc.conf"), str(tmp_path / "rc.d"), str(examples)
    )
    assert (ok, error) == (True, "")
    assert helper.sent == [{"op": "rc_script_install", "service": "clamd"},
                           {"op": "rc_conf_set", "service": "clamd", "enabled": True}]  # fmt: skip
    assert not (tmp_path / "rc.conf").exists()


def test_a_refused_rc_conf_change_is_reported(helper, tmp_path):
    helper.answers.append({"ok": False, "code": "bad_name", "detail": "no variable"})
    ok, error = bsd_service_control.netbsd_set_enabled(
        "x-y", False, str(tmp_path / "rc")
    )
    assert (ok, error) == (False, "no variable")


# ------------------------------------------------------- repository files


def test_a_repository_file_is_written_by_the_helper_with_the_signed_command(helper):
    assert repository_files.write_root_file("/etc/pacman.conf", "[x]\n") is None
    assert helper.sent == [{"op": "repo_file_write", "path": "/etc/pacman.conf",
                            "content": "[x]\n", "envelope": {"e": 1},
                            "announcement": "a"}]  # fmt: skip
    helper.answers.append({"ok": False, "code": "bad_content", "detail": "an odd line"})
    assert repository_files.write_root_file("/etc/pacman.conf", "x") == "an odd line"


# -------------------------------------------------------------------- swap


@pytest.mark.parametrize("path, where", [
    ("/var/sysmanage.swap", {"kind": "file", "mount": "/var"}),
    ("/sysmanage.swap", {"kind": "file", "mount": "/"}),
    ("/home/sysmanage-swap/sysmanage.swap", {"kind": "btrfs", "mount": "/home"}),
    ("/dev/zvol/rpool/sysmanage-swap", {"kind": "zvol", "pool": "rpool"}),
    ("/etc/passwd", None),
    ("/dev/zvol/rpool/other", None),
])  # fmt: skip
def test_only_our_own_swap_paths_map_to_the_helper(path, where):
    assert swap_file.fstab_where(path) == where


def test_fstab_is_edited_by_the_helper(helper, monkeypatch):
    monkeypatch.setattr(swap_file.root_files, "use_helper", lambda: True)
    install = MagicMock(side_effect=AssertionError("no install"))
    assert swap_file._add_to_fstab("Linux", "/var/sysmanage.swap", install) is True
    swap_file._drop_from_fstab("/var/sysmanage.swap")
    assert helper.sent == [
        {"op": "swap_fstab", "action": "add", "kind": "file", "mount": "/var"},
        {"op": "swap_fstab", "action": "remove", "kind": "file", "mount": "/var"},
    ]


def test_a_refused_fstab_edit_is_a_swap_refusal(helper, monkeypatch):
    monkeypatch.setattr(swap_file.root_files, "use_helper", lambda: True)
    helper.answers.append({"ok": False, "code": "symlink", "detail": "a link"})
    with pytest.raises(swap_file.SwapRefused):
        swap_file._add_to_fstab("Linux", "/var/sysmanage.swap", MagicMock())


def test_the_swap_files_mode_is_set_by_the_helper(helper, monkeypatch):
    monkeypatch.setattr(swap_file.root_files, "use_helper", lambda: True)
    assert swap_file._run_step(["chmod", "600", "/var/sysmanage.swap"]) == (0, "")
    assert helper.sent == [{"op": "swap_file_mode", "mount": "/var"}]


def test_other_swap_steps_still_use_the_runner(monkeypatch):
    monkeypatch.setattr(swap_file.root_files, "use_helper", lambda: True)
    monkeypatch.setattr(swap_file, "_run", lambda argv: (0, " ".join(argv)))
    assert swap_file._run_step(["mkswap", "/var/sysmanage.swap"]) == (
        0,
        "mkswap /var/sysmanage.swap",
    )


def test_a_root_agent_keeps_its_direct_paths(monkeypatch):
    monkeypatch.setattr(root_helper, "available", lambda exists=None: False)
    monkeypatch.setattr(swap_file.root_files, "use_helper", lambda: False)
    monkeypatch.setattr(swap_file, "_run", lambda argv: (0, argv[0]))
    assert swap_file._run_step(["chmod", "600", "/var/sysmanage.swap"]) == (0, "chmod")
    assert lxd_firewall_helper._through_helper("forward_policy") is None
