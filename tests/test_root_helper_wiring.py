# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's side of the narrow root helper (core/root_helper.py): when it
is used (sudo mode with the helper installed; never as root), what each
feature hands it -- the server's own signed message for a playbook, the named
user for a key, the finding for a quarantine -- and how its answers come back."""

# pylint: disable=missing-function-docstring,protected-access

import asyncio
import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.sysmanage_agent.collection import malware_quarantine
from src.sysmanage_agent.communication import command_guard
from src.sysmanage_agent.core import agent_privileges, root_helper
from src.sysmanage_agent.core.sudo_allowlist import DOAS_GRANTS, SUDOERS_GRANTS
from src.sysmanage_agent.operations import (
    config_mgmt_operations,
    malware_scan_operations,
)
from src.sysmanage_agent.operations.config_mgmt_operations import ConfigMgmtOperations
from src.sysmanage_agent.operations.gpg_operations import GpgOperations

FPR = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"


@pytest.fixture(name="sudo_mode")
def _sudo_mode(monkeypatch):
    monkeypatch.setattr(agent_privileges, "privilege_mode", lambda: "sudo")
    monkeypatch.setattr(
        root_helper,
        "find_helper",
        lambda exists=None: "/usr/sbin/sysmanage-agent-helper",
    )


@pytest.fixture(name="sent")
def _sent(monkeypatch, sudo_mode):  # pylint: disable=unused-argument
    """Captures what the agent sends the helper; answers with ``answer``."""
    box = {"answer": {"ok": True}, "requests": []}

    async def fake(payload, timeout=root_helper.DEFAULT_TIMEOUT):
        box["requests"].append(payload)
        return box["answer"]

    monkeypatch.setattr(root_helper, "request", fake)
    return box


# ------------------------------------------------------------- when it is used


@pytest.mark.parametrize("mode, helper, used", [
    ("sudo", "/usr/sbin/sysmanage-agent-helper", True),
    ("sudo", None, False),
    ("root", "/usr/sbin/sysmanage-agent-helper", False),
    ("none", "/usr/sbin/sysmanage-agent-helper", False),
])  # fmt: skip
def test_only_an_agent_that_elevates_through_sudo_uses_the_helper(
    monkeypatch, mode, helper, used
):
    monkeypatch.setattr(agent_privileges, "privilege_mode", lambda: mode)
    assert root_helper.available(lambda path: path == helper) is used


def test_the_helper_is_on_every_allowlist():
    for family in ("debian", "rhel", "suse", "arch"):
        assert "/usr/sbin/sysmanage-agent-helper" in SUDOERS_GRANTS[family]
    assert "/usr/local/sbin/sysmanage-agent-helper" in SUDOERS_GRANTS["freebsd"]
    assert "/usr/pkg/sbin/sysmanage-agent-helper" in SUDOERS_GRANTS["netbsd"]
    assert "/usr/local/sbin/sysmanage-agent-helper" in DOAS_GRANTS


@pytest.mark.parametrize("stdout, code, ok", [
    (b'{"ok": true, "x": 1}\n', 0, True),
    (b"noise\n" + b'{"ok": false, "code": "replayed"}\n', 64, False),
    (b"", 1, False),
    (b"not json", 1, False),
])  # fmt: skip
def test_answers_are_parsed_and_a_silent_helper_is_a_failure(stdout, code, ok):
    answer = root_helper.parse_answer(stdout, code)
    assert answer["ok"] is ok
    if not stdout.strip().startswith(b"{") and b"ok" not in stdout:
        assert answer["code"] == root_helper.CODE_NO_ANSWER


@pytest.mark.skipif(os.name == "nt", reason="POSIX helper script")
def test_a_request_goes_on_standard_input_with_the_one_word(monkeypatch, tmp_path):
    record = tmp_path / "record"
    fake = tmp_path / "helper"
    fake.write_text(
        f'#!/bin/sh\necho "$@" > {record}\ncat >> {record}\necho \'{{"ok": true}}\'\n',
        encoding="utf-8",
    )
    fake.chmod(0o755)
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: str(fake))
    monkeypatch.setattr(
        agent_privileges, "elevate", lambda argv, system=None: list(argv)
    )
    answer = asyncio.run(
        root_helper.request({"op": "restore", "finding_id": "abc12345"})
    )
    assert answer == {"ok": True}
    text = record.read_text(encoding="utf-8")
    assert text.startswith("request\n") and '"op": "restore"' in text


def test_the_helper_is_elevated_through_sudo_and_nothing_else(monkeypatch):
    monkeypatch.setattr(agent_privileges, "is_root", lambda: False)
    monkeypatch.setattr(agent_privileges, "_sudo_installed", lambda: True)
    argv = agent_privileges.elevate(
        ["/usr/sbin/sysmanage-agent-helper", "request"], "Linux"
    )
    assert argv == ["sudo", "-n", "/usr/sbin/sysmanage-agent-helper", "request"]


def test_no_helper_is_a_structured_failure(monkeypatch):
    monkeypatch.setattr(root_helper, "find_helper", lambda exists=None: None)
    answer = asyncio.run(root_helper.request({"op": "x"}))
    assert answer["ok"] is False and answer["code"] == root_helper.CODE_NO_ANSWER


# ------------------------------------------------------- configuration profiles


def _agent(tmp_path):
    agent = MagicMock()
    agent.cert_store.config_dir = str(tmp_path)
    return agent


def test_a_signed_profile_is_handed_over_inside_the_servers_message(
    sent, tmp_path, monkeypatch
):
    monkeypatch.setattr(config_mgmt_operations.platform, "system", lambda: "Linux")
    agent = _agent(tmp_path)
    document = {"smcmd": "command_keys", "body": "{}", "sig": "x"}
    command_guard._keep_document(agent, document)
    message = {"message_type": "command", "data": {"command_type": "apply_config_profile"},
               "signature": {"v": 1}}  # fmt: skip
    sent["answer"] = {
        "ok": True, "exit_code": 0, "stderr": "",
        "stdout": '{"type": "task", "host": "localhost", "task": "t", "status": "changed",'
                  ' "changed": true, "msg": null}\n'
                  '{"type": "recap", "ok": 0, "changed": 1, "failed": 0, "skipped": 0,'
                  ' "unreachable": 0}\n',
    }  # fmt: skip
    token = root_helper.set_current_message(message)
    try:
        result = asyncio.run(ConfigMgmtOperations(agent).apply_config_profile(
            {"profile": {"playbook": "- hosts: localhost"}, "profile_id": "p1"}))  # fmt: skip
    finally:
        root_helper.reset_current_message(token)
    request = sent["requests"][0]
    assert request["op"] == "playbook" and request["envelope"] is message
    assert request["announcement"] == document and "playbook" not in request
    assert result["success"] and result["changed"] and result["privileged"]
    assert result["profile_id"] == "p1"


def test_a_refused_profile_reports_the_helpers_code(sent, tmp_path, monkeypatch):
    monkeypatch.setattr(config_mgmt_operations.platform, "system", lambda: "Linux")
    sent["answer"] = {"ok": False, "code": "unsigned", "detail": "not signed"}
    result = asyncio.run(ConfigMgmtOperations(_agent(tmp_path)).apply_config_profile(
        {"profile": {"playbook": "- hosts: localhost"}}))  # fmt: skip
    assert not result["success"] and result["reason"] == "helper_refused"
    assert result["helper_code"] == "unsigned"


def test_a_playbook_path_goes_to_the_directory_rule(sent, tmp_path, monkeypatch):
    monkeypatch.setattr(config_mgmt_operations.platform, "system", lambda: "Linux")
    sent["answer"] = {"ok": True, "exit_code": 0, "stdout": "", "stderr": ""}
    asyncio.run(ConfigMgmtOperations(_agent(tmp_path)).apply_config_profile(
        {"profile": {"playbook_path": "/etc/books/site.yml"}, "check_mode": True}))  # fmt: skip
    assert sent["requests"][0] == {"op": "playbook", "path": "/etc/books/site.yml",
                                   "check_mode": True}  # fmt: skip


def test_handle_command_marks_the_message_being_handled(monkeypatch):
    from src.sysmanage_agent.core.agent_utils import (
        MessageProcessor,
    )  # pylint: disable=import-outside-toplevel

    seen = {}
    processor = MessageProcessor.__new__(MessageProcessor)
    processor.agent = MagicMock()
    processor.agent.send_message = AsyncMock()
    processor.logger = MagicMock()

    async def dispatch(
        command_type, parameters, depth=0
    ):  # pylint: disable=unused-argument
        seen["message"] = root_helper.current_message()
        return {"success": True}

    processor._dispatch_command = dispatch
    message = {"message_id": "m1", "data": {"command_type": "x", "parameters": {}}}
    asyncio.run(processor.handle_command(message))
    assert seen["message"] is message and root_helper.current_message() is None


def test_the_signed_command_keys_document_is_kept_as_received(tmp_path):
    agent = _agent(tmp_path)
    assert command_guard.signed_document(agent) is None
    command_guard._keep_document(agent, json.dumps({"smcmd": "command_keys"}))
    assert command_guard.signed_document(agent) == {"smcmd": "command_keys"}
    assert oct(os.stat(tmp_path / command_guard.DOCUMENT_FILE).st_mode & 0o777) in (
        "0o600",
        "0o666",
    )


# ----------------------------------------------------------------- GPG keys


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX")
def test_a_named_users_key_goes_to_the_helper(sent):
    ops = GpgOperations(MagicMock())
    ops._find_gpg = lambda: "/usr/bin/gpg"
    result = asyncio.run(ops.install_gpg_key({"armored_key": "KEY", "fingerprint": FPR,
                                              "target_username": "alice", "key_id": "k"}))  # fmt: skip
    assert result["success"] and sent["requests"][0] == {
        "op": "gpg_import",
        "user": "alice",
        "armored_key": "KEY",
        "fingerprint": FPR,
    }


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX")
def test_a_host_key_goes_to_roots_keyring_through_the_helper(sent):
    ops = GpgOperations(MagicMock())
    ops._find_gpg = lambda: "/usr/bin/gpg"
    sent["answer"] = {
        "ok": False,
        "code": "not_public_key",
        "detail": "only public keys",
    }
    result = asyncio.run(ops.remove_gpg_key({"fingerprint": FPR, "has_private": True}))
    assert sent["requests"][0] == {"op": "gpg_remove", "user": None, "fingerprint": FPR,
                                   "has_private": True}  # fmt: skip
    assert not result["success"] and result["helper_code"] == "not_public_key"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX")
def test_a_root_agent_runs_gpg_as_the_user_without_su(monkeypatch):
    import pwd  # pylint: disable=import-outside-toplevel

    from src.sysmanage_agent.operations import (
        gpg_operations,
    )  # pylint: disable=import-outside-toplevel

    me = pwd.getpwuid(os.getuid())
    monkeypatch.setattr(gpg_operations.os, "geteuid", lambda: 0)
    drop = gpg_operations._as_user(me.pw_name)
    if me.pw_uid == 0:
        assert drop == {}
    else:
        assert drop["user"] == me.pw_uid and drop["group"] == me.pw_gid
    monkeypatch.setattr(gpg_operations.os, "geteuid", lambda: 1000)
    assert gpg_operations._as_user(me.pw_name) == {}


# --------------------------------------------------------------- quarantine


def test_quarantine_goes_through_the_helper(sent):
    ops = malware_scan_operations.MalwareScanOperations.__new__(
        malware_scan_operations.MalwareScanOperations
    )
    ops.logger = MagicMock()
    sent["answer"] = {"ok": True, "quarantine": {"original_path": "/home/a/x"}}
    result = asyncio.run(ops.quarantine_file({"finding_id": "abcd1234", "path": "/home/a/x",
                                              "expected_sha256": "f" * 64}))  # fmt: skip
    assert result == {"success": True, "finding_id": "abcd1234",
                      "quarantine": {"original_path": "/home/a/x"}}  # fmt: skip
    assert sent["requests"][0]["sha256"] == "f" * 64


@pytest.mark.parametrize("code, reason", [
    ("file_changed", "file_changed"), ("symlink", "symlink"),
    ("hard_linked", "hard_linked"), ("denied_path", "denied_path"),
    ("bad_path", "bad_path"), ("missing_sha256", "missing_sha256"),
    ("helper_failed", "permission_denied"), ("bad_store", "permission_denied"),
])  # fmt: skip
def test_helper_refusals_map_to_reasons_the_server_knows(sent, code, reason):
    ops = malware_scan_operations.MalwareScanOperations.__new__(
        malware_scan_operations.MalwareScanOperations
    )
    ops.logger = MagicMock()
    sent["answer"] = {"ok": False, "code": code, "detail": "d"}
    result = asyncio.run(ops.restore_file({"finding_id": "abcd1234"}))
    assert result["reason"] == reason and not result["success"]


def test_a_file_quarantined_before_the_helper_is_restored_locally(
    sent, monkeypatch, tmp_path
):
    monkeypatch.setattr(malware_quarantine, "quarantine_dir", lambda: tmp_path)
    (tmp_path / "abcd1234.json").write_text("{}", encoding="utf-8")
    ops = malware_scan_operations.MalwareScanOperations.__new__(
        malware_scan_operations.MalwareScanOperations
    )
    ops.logger = MagicMock()
    monkeypatch.setattr(
        malware_quarantine, "restore", lambda finding: {"original_path": "/x"}
    )
    result = asyncio.run(ops.restore_file({"finding_id": "abcd1234"}))
    assert result["success"] and not sent["requests"]


def test_the_helpers_store_is_never_a_finding():
    for store in malware_quarantine.HELPER_STORES:
        assert malware_quarantine.is_quarantined(os.path.join(store, "x.bin"))
    assert not malware_quarantine.is_quarantined("/home/alice/x.bin")
