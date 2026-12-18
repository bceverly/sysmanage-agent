# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``refresh_ca_trust``: trust deployed CA anchors without a shell step
(ROADMAP 28.2).

The secrets engine used to send the trust refresh as shell steps of
``execute_command_sequence``, refused while script execution is off.  The
typed command names only anchor files; the agent picks its own OS's fixed
command and refuses any path outside its anchor directory."""

import logging
import os
from dataclasses import replace
from unittest.mock import MagicMock

import pytest

from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.core.capabilities import build_capability_report
from src.sysmanage_agent.core.capability_probes import (
    PRIVILEGED_COMMANDS,
    SANDBOX_BLOCKED_COMMANDS,
)
from src.sysmanage_agent.operations import ca_trust


class _Runs:
    def __init__(self, returncode=0):
        self.argvs = []
        self.returncode = returncode

    def __call__(self, argv, **kwargs):
        assert "shell" not in kwargs
        self.argvs.append(list(argv))
        result = MagicMock()
        result.returncode = self.returncode
        result.stderr = ""
        return result


@pytest.fixture(name="anchors")
def _anchors(tmp_path, monkeypatch):
    """Point every POSIX layout's anchor directory at a temporary one."""
    directory = tmp_path / "anchors"
    directory.mkdir()
    real = os.path.realpath(str(directory))
    layouts = {
        key: (layout if layout.windows else replace(layout, anchors=real))
        for key, layout in ca_trust._LAYOUTS.items()  # pylint: disable=protected-access
    }
    monkeypatch.setattr(ca_trust, "_LAYOUTS", layouts)
    monkeypatch.setattr(ca_trust, "elevate", lambda argv: ["sudo", "-n", *argv])
    return real


def _cert(directory, name="corp-root.crt"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("-----BEGIN CERTIFICATE-----\n")
    return path


def test_debian_rebuilds_the_store_once_with_a_fixed_argv(anchors):
    runs = _Runs()
    path = _cert(anchors)
    result = ca_trust.refresh_ca_trust({"anchor_paths": [path]}, "debian", runs)
    assert result == {"success": True, "trusted": [path]}
    assert runs.argvs == [["sudo", "-n", "/usr/sbin/update-ca-certificates"]]


def test_rhel_and_freebsd_use_their_own_tool(anchors):
    path = _cert(anchors)
    for key, argv in (
        ("rhel", ["/usr/bin/update-ca-trust", "extract"]),
        ("arch", ["/usr/bin/update-ca-trust", "extract"]),
        ("suse", ["/usr/sbin/update-ca-certificates"]),
        ("freebsd", ["/usr/sbin/certctl", "rehash"]),
    ):
        runs = _Runs()
        assert ca_trust.refresh_ca_trust({"anchor_paths": [path]}, key, runs)["success"]
        assert runs.argvs == [["sudo", "-n", *argv]]


def test_macos_trusts_each_file_as_its_own_argv_element(anchors):
    runs = _Runs()
    first = _cert(anchors, "a b.crt")
    second = _cert(anchors, "c;rm -rf x.crt")
    result = ca_trust.refresh_ca_trust({"anchor_paths": [first, second]}, "macos", runs)
    assert result["success"]
    assert [argv[-1] for argv in runs.argvs] == [first, second]
    assert all(argv[3] == "add-trusted-cert" for argv in runs.argvs)


@pytest.mark.parametrize(
    "bad",
    [
        "/etc/shadow",
        "relative.crt",
        "{dir}/../evil.crt",
        "{dir}/./corp-root.crt",
        "{dir}/sub/corp-root.crt",
        "{dir}/-rf.crt",
        "{dir}/.hidden.crt",
        "{dir}/missing.crt",
        "{dir}/corp\nroot.crt",
        42,
        "",
    ],
)
def test_a_bad_path_refuses_everything_and_runs_nothing(anchors, bad):
    runs = _Runs()
    good = _cert(anchors)
    os.mkdir(os.path.join(anchors, "sub"))
    _cert(os.path.join(anchors, "sub"))
    if isinstance(bad, str):
        bad = bad.replace("{dir}", anchors)
    result = ca_trust.refresh_ca_trust({"anchor_paths": [good, bad]}, "debian", runs)
    assert result["success"] is False and result["error"]
    assert not runs.argvs


def test_a_symlink_or_directory_is_refused(anchors, tmp_path):
    runs = _Runs()
    outside = _cert(str(tmp_path), "outside.crt")
    link = os.path.join(anchors, "link.crt")
    os.symlink(outside, link)
    os.mkdir(os.path.join(anchors, "dir.crt"))
    for path in (link, os.path.join(anchors, "dir.crt")):
        result = ca_trust.refresh_ca_trust({"anchor_paths": [path]}, "debian", runs)
        assert result["success"] is False
    assert not runs.argvs


def test_a_linked_anchor_directory_is_refused(anchors, tmp_path, monkeypatch):
    """The file must really be in the anchor directory, not behind a link."""
    real_dir = tmp_path / "elsewhere"
    real_dir.mkdir()
    _cert(str(real_dir))
    linked = os.path.join(str(tmp_path), "linked")
    os.symlink(str(real_dir), linked)
    layouts = dict(ca_trust._LAYOUTS)  # pylint: disable=protected-access
    layouts["debian"] = replace(layouts["debian"], anchors=linked)
    monkeypatch.setattr(ca_trust, "_LAYOUTS", layouts)
    runs = _Runs()
    result = ca_trust.refresh_ca_trust(
        {"anchor_paths": [os.path.join(linked, "corp-root.crt")]}, "debian", runs
    )
    assert result["success"] is False
    assert not runs.argvs


def test_no_paths_or_too_many_are_refused(anchors):
    runs = _Runs()
    for parameters in ({}, {"anchor_paths": []}, {"anchor_paths": "x"}, None):
        assert ca_trust.refresh_ca_trust(parameters, "debian", runs)["success"] is False
    many = [_cert(anchors, f"c{i}.crt") for i in range(ca_trust.MAX_ANCHORS + 1)]
    assert (
        ca_trust.refresh_ca_trust({"anchor_paths": many}, "debian", runs)["success"]
        is False
    )
    assert not runs.argvs


def test_openbsd_and_netbsd_are_refused():
    runs = _Runs()
    for system in ("OpenBSD", "NetBSD"):
        key = ca_trust.platform_key(system)
        assert key is None
        result = ca_trust.refresh_ca_trust({"anchor_paths": ["/etc/ssl/x"]}, key, runs)
        assert result["success"] is False
    assert not runs.argvs


def test_windows_paths_must_be_in_its_anchor_directory():
    layout = ca_trust.layout_for("windows")
    shape = ca_trust._shape_problem  # pylint: disable=protected-access
    assert shape("C:\\ProgramData\\SysManage\\ca\\corp.crt", layout) is None
    assert shape("c:\\programdata\\sysmanage\\CA\\corp.crt", layout) is None
    assert shape("C:\\Windows\\System32\\corp.crt", layout)
    assert shape("C:\\ProgramData\\SysManage\\ca\\..\\corp.crt", layout)
    assert shape("C:\\ProgramData\\SysManage\\ca\\-f.crt", layout)
    argvs = ca_trust.trust_argvs(layout, ["C:\\ProgramData\\SysManage\\ca\\a.crt"])
    assert argvs[0][0].lower().endswith("certutil.exe")
    assert argvs[0][1:] == [
        "-addstore",
        "-f",
        "Root",
        "C:\\ProgramData\\SysManage\\ca\\a.crt",
    ]


def test_a_failing_tool_reports_a_fixed_message(anchors):
    runs = _Runs(returncode=1)
    result = ca_trust.refresh_ca_trust(
        {"anchor_paths": [_cert(anchors)]}, "debian", runs
    )
    assert result == {
        "success": False,
        "error": "The operating system's CA trust command failed.",
    }


def test_the_command_is_routed_and_advertised():
    agent = MagicMock()
    processor = MessageProcessor(agent, logging.getLogger(__name__))
    handlers = processor._get_command_handlers()  # pylint: disable=protected-access
    assert handlers["refresh_ca_trust"] is agent.refresh_ca_trust
    report = build_capability_report(handlers)
    assert "refresh_ca_trust" in report["commands"]
    assert "refresh_ca_trust" in PRIVILEGED_COMMANDS
    assert "refresh_ca_trust" in SANDBOX_BLOCKED_COMMANDS


def test_the_delegator_runs_off_the_event_loop(monkeypatch):
    # pylint: disable=import-outside-toplevel
    import asyncio

    from src.sysmanage_agent.core.agent_delegators import MiscDelegator

    seen = {}

    def _fake(parameters):
        seen["parameters"] = parameters
        return {"success": True}

    monkeypatch.setattr(ca_trust, "refresh_ca_trust", _fake)
    result = asyncio.run(MiscDelegator().refresh_ca_trust({"anchor_paths": ["x"]}))
    assert result == {"success": True}
    assert seen["parameters"] == {"anchor_paths": ["x"]}
