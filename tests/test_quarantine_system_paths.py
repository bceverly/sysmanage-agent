# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Quarantine of a file under a system location is the HOST's choice
(ROADMAP 28.2, 2026-12-17): refused by default, allowed only by the host's
own ``quarantine.allow_system_paths: true`` (and, through the root helper,
the helper's own root-owned rules), never by anything the server sends.
The agent's own files and /proc, /sys, /dev, /run are refused regardless.
One table of paths drives the agent's check and the helper's."""

# pylint: disable=missing-function-docstring,protected-access,unused-import

import asyncio
import hashlib
import os
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.sysmanage_agent.collection import malware_quarantine as mq
from src.sysmanage_agent.collection import quarantine_paths as qp
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.config import ConfigManager
from src.sysmanage_agent.operations import malware_scan_operations as mso
from tests.agent_helper_support import _helper  # noqa: F401  (fixture)

POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX paths and the helper")
FID = "0123abcd-0000-1111-2222-333344445555"
# Joined at run time: written whole, this file (and its .pyc) is itself a
# malware finding on every host holding a copy of the repository.
BODY = b"".join((b"<?", b"php sys", b"tem($_GET['c']); ?>"))
SHA = hashlib.sha256(BODY).hexdigest()

# path -> (refused by default, refused with the host's opt-in)
SYSTEM = (True, False)
ALWAYS = (True, True)
ORDINARY = (False, False)
PATHS = [
    ("/etc/passwd", SYSTEM),
    ("/private/etc/hosts", SYSTEM),
    ("/usr/bin/webshell.php", SYSTEM),
    ("/usr/local/www/shell.php", SYSTEM),
    ("/bin/sh", SYSTEM),
    ("/sbin/init", SYSTEM),
    ("/lib/x.so", SYSTEM),
    ("/lib64/ld.so", SYSTEM),
    ("/libexec/x", SYSTEM),
    ("/boot/vmlinuz", SYSTEM),
    ("/System/Library/x", SYSTEM),
    ("/bsd", SYSTEM),
    ("/netbsd", SYSTEM),
    ("/proc/self/environ", ALWAYS),
    ("/sys/kernel/x", ALWAYS),
    ("/dev/null", ALWAYS),
    ("/run/x", ALWAYS),
    ("/var/run/x.pid", ALWAYS),
    ("/opt/sysmanage-agent/main.py", ALWAYS),
    ("/var/lib/sysmanage-agent/agent.db", ALWAYS),
    ("/var/db/sysmanage-agent/agent.db", ALWAYS),
    ("/var/log/sysmanage-agent/sysmanage-agent.log", ALWAYS),
    ("/var/lib/sysmanage-agent-helper/pin.json", ALWAYS),
    ("/var/db/sysmanage-agent-helper/pin.json", ALWAYS),
    ("/etc/sysmanage-agent.yaml", ALWAYS),
    ("/usr/local/etc/sysmanage-agent.yaml", ALWAYS),
    ("/etc/sysmanage-agent-helper.json", ALWAYS),
    ("/usr/local/etc/sysmanage-agent-helper.json", ALWAYS),
    ("/usr/pkg/etc/sysmanage-agent-helper.json", ALWAYS),
    ("/etc/sudoers", ALWAYS),
    ("/etc/sudoers.d/sysmanage-agent", ALWAYS),
    ("/usr/local/etc/sudoers.d/sysmanage-agent", ALWAYS),
    ("/usr/pkg/etc/sudoers.d/sysmanage-agent", ALWAYS),
    ("/etc/doas.conf", ALWAYS),
    ("/usr/sbin/sysmanage-agent-helper", ALWAYS),
    ("/usr/sbin/sysmanage-agent-helper-files", ALWAYS),
    ("/usr/local/sbin/sysmanage-agent-helper", ALWAYS),
    ("/usr/pkg/sbin/sysmanage-agent-helper", ALWAYS),
    ("/usr/sbin/sysmanage-malware-scan", ALWAYS),
    ("/usr/lib/systemd/system/sysmanage-agent.service", ALWAYS),
    ("/etc/rc.d/sysmanage_agent", ALWAYS),
    ("/usr/local/lib/sysmanage-agent/sysmanage-agent-wrapper.sh", ALWAYS),
    ("/var/lib/flatpak/app/org.sysmanage.Agent/x", ALWAYS),
    ("/var/snap/sysmanage-agent-strict/common/x", ALWAYS),
    ("/home/alice/shell.php", ORDINARY),
    ("/usr/home/alice/shell.php", ORDINARY),
    ("/usr/home/alice/sysmanage-update.sh", ORDINARY),
    ("/tmp/sysmanage-update.sh", ORDINARY),
    ("/srv/www/shell.php", ORDINARY),
    ("/var/www/html/shell.php", ORDINARY),
    ("/usrx/y", ORDINARY),
]


@pytest.fixture(name="policy")
def _policy(helper):
    """The helper's own path policy (installer/common/agent-helper-files)."""
    return helper.load_part("files")


# ------------------------------------------------ the agent and the helper


@POSIX
@pytest.mark.parametrize("path, expected", PATHS)
def test_the_agent_and_the_helper_agree_on_every_path(policy, path, expected):
    by_default, opted_in = expected
    assert qp.denied(path) is by_default
    assert qp.denied(path, allow_system=True) is opted_in
    assert policy["quarantine_denied"](path, False) is by_default
    assert policy["quarantine_denied"](path, True) is opted_in


@POSIX
def test_the_two_lists_are_the_same(policy):
    assert policy["QUARANTINE_SYSTEM"] == qp.POSIX_SYSTEM
    assert policy["QUARANTINE_NOT_SYSTEM"] == qp.POSIX_ALLOW
    assert policy["QUARANTINE_ALWAYS"] == qp.POSIX_ALWAYS
    assert policy["QUARANTINE_AGENT_TREES"] == qp.POSIX_AGENT_TREES
    assert policy["QUARANTINE_AGENT_NAME"].pattern == qp.AGENT_NAME.pattern
    assert policy["QUARANTINE_LIB"].pattern == qp._POSIX_LIB.pattern


@POSIX
@pytest.mark.parametrize("path", ["/ETC/sudoers", "/Proc/1/environ", "/USR/bin/x"])
def test_macos_case_is_folded(policy, monkeypatch, path):
    """/ETC/sudoers IS /etc/sudoers on a macOS file system."""
    monkeypatch.setattr(sys, "platform", "darwin")
    expected = not path.startswith("/USR")  # a system path: opt-in allows it
    assert qp.denied(path, allow_system=True) is expected
    assert policy["quarantine_denied"](path, True) is expected
    assert qp.denied(path) and policy["quarantine_denied"](path, False)


def test_windows_lists():
    assert qp.WINDOWS_SYSTEM == ("C:\\Windows",)
    assert "C:\\Program Files\\SysManage Agent" in qp.WINDOWS_ALWAYS
    assert "C:\\ProgramData\\SysManage" in qp.WINDOWS_ALWAYS


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths")
def test_windows_opt_in():
    assert qp.denied("C:\\Windows\\System32\\x.dll")
    assert not qp.denied("C:\\Windows\\System32\\x.dll", allow_system=True)
    assert qp.denied("C:\\ProgramData\\SysManage\\agent.db", allow_system=True)
    assert qp.denied("c:\\program files\\sysmanage agent\\x", allow_system=True)


# -------------------------------------------- moving a file, end to end


def _system_tree(tmp_path):
    """A file in a stand-in system location (tests cannot write /usr)."""
    tree = tmp_path / "sys"
    (tree / "bin").mkdir(parents=True)
    target = tree / "bin" / "shell.php"
    target.write_bytes(BODY)
    return str(tree), target


@POSIX
def test_in_process_opt_in_moves_a_system_file(tmp_path, monkeypatch):
    tree, target = _system_tree(tmp_path)
    monkeypatch.setattr(qp, "POSIX_SYSTEM", qp.POSIX_SYSTEM + (tree,))
    root = tmp_path / "q"
    with pytest.raises(mq.QuarantineError) as caught:
        mq.quarantine(FID, str(target), SHA, root=root)
    assert caught.value.code == "denied_path" and target.exists()
    manifest = mq.quarantine(FID, str(target), SHA, root=root, allow_system_paths=True)
    assert manifest["original_path"] == str(target) and not target.exists()
    mq.restore(FID, root=root)
    assert target.read_bytes() == BODY


@POSIX
def test_in_process_opt_in_never_moves_the_always_refused(tmp_path, monkeypatch):
    tree, target = _system_tree(tmp_path)
    monkeypatch.setattr(qp, "POSIX_ALWAYS", qp.POSIX_ALWAYS + (tree,))
    with pytest.raises(mq.QuarantineError) as caught:
        mq.quarantine(
            FID, str(target), SHA, root=tmp_path / "q", allow_system_paths=True
        )
    assert caught.value.code == "denied_path" and target.exists()


@POSIX
@pytest.mark.parametrize("truthy", ["true", 1, "yes"])
def test_only_a_real_true_opts_in(tmp_path, monkeypatch, truthy):
    tree, target = _system_tree(tmp_path)
    monkeypatch.setattr(qp, "POSIX_SYSTEM", qp.POSIX_SYSTEM + (tree,))
    with pytest.raises(mq.QuarantineError) as caught:
        mq.quarantine(
            FID, str(target), SHA, root=tmp_path / "q", allow_system_paths=truthy
        )
    assert caught.value.code == "denied_path"


def _helper_env(helper, tmp_path, monkeypatch, allow, extra_list="QUARANTINE_SYSTEM"):
    monkeypatch.setattr(helper, "log", lambda *a, **k: None)
    tree, target = _system_tree(tmp_path)
    real_load = helper.load_part

    def load(part):
        namespace = real_load(part)
        if part == "files":
            namespace[extra_list] = namespace[extra_list] + (tree,)
        return namespace

    monkeypatch.setattr(helper, "load_part", load)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    settings = {"enabled": True, "store": str(tmp_path / "store")}
    if allow is not None:
        settings["allow_system_paths"] = allow
    return {"quarantine": settings}, str(state), target


@POSIX
@pytest.mark.parametrize("allow", [None, False, "true", 1])
def test_the_helper_refuses_a_system_file_by_default(
    helper, tmp_path, monkeypatch, allow
):
    rules, state, target = _helper_env(helper, tmp_path, monkeypatch, allow)
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": FID, "path": str(target), "sha256": SHA}
        )
    assert caught.value.code == "denied_path" and target.exists()


@POSIX
def test_the_helpers_rules_opt_in_moves_a_system_file(helper, tmp_path, monkeypatch):
    rules, state, target = _helper_env(helper, tmp_path, monkeypatch, True)
    answer = helper.op_quarantine(
        rules, state, {"finding_id": FID, "path": str(target), "sha256": SHA}
    )
    assert answer["ok"] and not target.exists()
    helper.op_restore(rules, state, {"finding_id": FID})
    assert target.read_bytes() == BODY


@POSIX
def test_the_helpers_opt_in_never_moves_the_always_refused(
    helper, tmp_path, monkeypatch
):
    rules, state, target = _helper_env(
        helper, tmp_path, monkeypatch, True, "QUARANTINE_ALWAYS"
    )
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": FID, "path": str(target), "sha256": SHA}
        )
    assert caught.value.code == "denied_path" and target.exists()


@POSIX
def test_the_helpers_rules_file_is_never_moved(helper, tmp_path, monkeypatch):
    rules, state, _target = _helper_env(helper, tmp_path, monkeypatch, True)
    rules_file = tmp_path / "rules.json"
    rules_file.write_bytes(BODY)
    monkeypatch.setitem(helper.RULES, "path", str(rules_file))
    with pytest.raises(helper.Refused) as caught:
        helper.op_quarantine(
            rules, state, {"finding_id": FID, "path": str(rules_file), "sha256": SHA}
        )
    assert caught.value.code == "denied_path" and rules_file.exists()


def test_the_shipped_rules_keep_system_paths_refused():
    import json  # pylint: disable=import-outside-toplevel

    shipped = Path(__file__).resolve().parent.parent / "installer" / "common"
    rules = json.loads((shipped / "agent-helper.json").read_text(encoding="utf-8"))
    assert rules["quarantine"]["allow_system_paths"] is False


# ------------------------------------------------ the host's own setting


def _config(tmp_path, body):
    path = tmp_path / "sysmanage-agent.yaml"
    path.write_text("server:\n  url: https://s\n" + body, encoding="utf-8")
    return ConfigManager(str(path))


@pytest.mark.parametrize(
    "body, allowed",
    [
        ("", False),
        ("quarantine:\n  allow_system_paths: false\n", False),
        ("quarantine:\n  allow_system_paths: 'true'\n", False),
        ("quarantine:\n  allow_system_paths: 1\n", False),
        ("quarantine:\n  allow_system_paths: true\n", True),
    ],
)
def test_the_setting_is_read_from_the_hosts_file(tmp_path, body, allowed):
    assert _config(tmp_path, body).is_quarantine_of_system_paths_allowed() is allowed


def _ops(config):
    ops = mso.MalwareScanOperations(SimpleNamespace(config=config))
    ops.logger = MagicMock()
    return ops


# The server's request may carry anything; none of it opts the host in.
SNEAKY = {
    "finding_id": FID,
    "path": "/usr/bin/webshell.php",
    "expected_sha256": SHA,
    "allow_system_paths": True,
    "quarantine": {"allow_system_paths": True},
}


@POSIX
def test_the_servers_request_cannot_opt_in(tmp_path):
    ops = _ops(_config(tmp_path, ""))
    result = asyncio.run(ops.quarantine_file(dict(SNEAKY)))
    assert result == {"success": False, "finding_id": FID, "reason": "denied_path"}


@POSIX
def test_the_servers_request_cannot_opt_in_through_the_helper(tmp_path, monkeypatch):
    sent = []

    async def request(payload, timeout=None):  # pylint: disable=unused-argument
        sent.append(payload)
        return {"ok": True, "quarantine": {}}

    monkeypatch.setattr(root_helper, "available", lambda *a: True)
    monkeypatch.setattr(root_helper, "request", request)
    result = asyncio.run(_ops(_config(tmp_path, "")).quarantine_file(dict(SNEAKY)))
    assert result["reason"] == "denied_path" and not sent
    opted = _config(tmp_path, "quarantine:\n  allow_system_paths: true\n")
    assert asyncio.run(_ops(opted).quarantine_file(dict(SNEAKY)))["success"]
    assert set(sent[0]) == {"op", "finding_id", "path", "sha256"}  # nothing else


@POSIX
def test_the_hosts_opt_in_reaches_the_in_process_move(tmp_path, monkeypatch):
    seen = {}

    def fake(finding_id, path, sha, root, allow):
        seen.update(path=path, root=root, allow=allow)
        return {"original_path": path}

    monkeypatch.setattr(root_helper, "available", lambda *a: False)
    monkeypatch.setattr(mq, "quarantine", fake)
    opted = _config(tmp_path, "quarantine:\n  allow_system_paths: true\n")
    assert asyncio.run(_ops(opted).quarantine_file(dict(SNEAKY)))["success"]
    assert seen == {"path": SNEAKY["path"], "root": None, "allow": True}


SRC = Path(__file__).resolve().parent.parent / "src"


def test_nothing_but_the_config_file_fills_the_configuration():
    """The configuration is only ever loaded from the host's file:
    no message handler writes into it (logging_config_update keeps its own
    overrides), so no server message can set quarantine.allow_system_paths."""
    writers = []
    for source in SRC.rglob("*.py"):
        text = source.read_text(encoding="utf-8")
        for match in re.finditer(r"config_data\s*(\[[^\]]*\]\s*)?=(?!=)", text):
            writers.append((source.name, text[: match.start()].count("\n") + 1))
    assert [name for name, _line in writers] == ["config.py"]
    readers = [
        p.relative_to(SRC).as_posix()
        for p in SRC.rglob("*.py")
        if "quarantine.allow_system_paths" in p.read_text(encoding="utf-8")
        and 'self.get("quarantine.allow_system_paths"' in p.read_text(encoding="utf-8")
    ]
    assert readers == ["sysmanage_agent/core/config.py"]


def test_a_clones_first_boot_config_never_carries_the_setting():
    from src.sysmanage_agent.backup import (  # pylint: disable=import-outside-toplevel
        clone,
    )

    request = {
        "server": {"url": "https://s", "verify_ssl": True},
        "enroll": {
            "auto_approve_token": "t",
            "enrollment_token": "e",
            "reenroll_code": "r",
        },
    }
    assert "quarantine" not in clone.first_boot(request)


@POSIX
@pytest.mark.parametrize(
    "path",
    [
        "/etc/sysmanage-agent-helper.json",
        "/usr/local/etc/sysmanage-agent-helper.json",
        "/usr/pkg/etc/sysmanage-agent-helper.json",
    ],
)
def test_a_signed_plan_cannot_write_the_helpers_rules(helper, path):
    """The helper's opt-in lives in its rules file: no op writes it, and the
    server's signed plans are refused it."""
    plan = helper.load_part("plan")
    with pytest.raises(helper.Refused) as caught:
        plan["check_allowed"](path, {})
    assert caught.value.code == "denied_path"
