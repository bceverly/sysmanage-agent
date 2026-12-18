# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""add-apt-repository through the root helper (ROADMAP 28.2).

The Debian/Ubuntu sudoers file granted ``add-apt-repository *`` (and the same
through nsenter), so the agent's account could add ``deb [trusted=yes]
http://evil/ ./`` as root past ``repository_input.apt_repository_problem``.
Now no rule grants it; the helper's op ``apt_repository`` checks the
repository again as root and runs an argv with ``--``.  These tests pin the
helper's argv and refusals, that its check agrees with the agent's on one
list, that no sudoers file grants add-apt-repository, and that the agent's
callers use the helper."""

# pylint: disable=unused-import,redefined-outer-name,protected-access  # fixtures

import asyncio
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.security import pq_channel
from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.sudo_allowlist import SUDOERS_FILES, SUDOERS_GRANTS
from src.sysmanage_agent.operations import apt_repository_root, repository_input
from src.sysmanage_agent.operations.linux_repository_operations import (
    LinuxRepositoryOperations,
)
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import server  # noqa: F401
from tests.agent_helper_host_ops_support import env  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
NEEDS_ML_DSA = pytest.mark.skipif(
    not pq_channel.supported(), reason="no ML-DSA here to sign with"
)

# One list for both checks: (repository, acceptable).
CORPUS = [
    ("ppa:deadsnakes/ppa", True),
    ("ppa:bceverly/restate", True),
    ("  ppa:owner/name  ", True),
    ("deb http://archive.example.com/ubuntu noble main", True),
    ("deb-src https://example.com/x ./", True),
    (
        "deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] https://x/y noble main",
        True,
    ),
    ("deb [trusted=yes] http://evil/ ./", False),
    ("deb [ trusted=yes ] http://evil/ ./", False),
    ("deb [arch=amd64 trusted+=yes] http://evil/ ./", False),
    ("deb [allow-insecure=yes] http://evil/ ./", False),
    ("deb [allow-weak=yes] http://evil/ ./", False),
    ("deb [allow-downgrade-to-insecure=yes] http://evil/ ./", False),
    ("deb file:///tmp/repo ./", False),
    ("--help", False),
    ("-y", False),
    ("ppa:owner/name\nppa:x/y", False),
    ("ppa:owner/name; reboot", False),
    ("", False),
    ("x" * 2000, False),
]


# ------------------------------------------------------------- the helper op


@POSIX_ONLY
@NEEDS_ML_DSA
def test_a_ppa_is_added_with_a_built_argv(env):
    answer = env.call({"op": "apt_repository", "action": "add",
                       "repository": "ppa:deadsnakes/ppa"})  # fmt: skip
    assert answer["ok"] and answer["exit_code"] == 0
    assert env.stub.calls == [
        ["/fake/add-apt-repository", "-y", "--", "ppa:deadsnakes/ppa"]
    ]


@POSIX_ONLY
@NEEDS_ML_DSA
def test_a_ppa_is_removed_with_remove(env):
    env.call({"op": "apt_repository", "action": "remove", "repository": "ppa:o/n"})
    assert env.stub.calls == [
        ["/fake/add-apt-repository", "--remove", "-y", "--", "ppa:o/n"]
    ]


@POSIX_ONLY
@NEEDS_ML_DSA
@pytest.mark.parametrize("repository, acceptable", CORPUS)
def test_the_helper_checks_what_the_agent_checks(env, repository, acceptable):
    assert (repository_input.apt_repository_problem(repository) is None) is acceptable
    request = {"op": "apt_repository", "action": "add", "repository": repository}
    if acceptable:
        assert env.call(request)["ok"]
        assert env.stub.calls[0][-2:] == ["--", repository.strip()]
    else:
        assert env.refused(request) in ("bad_field", "bad_name", "bad_content")
        assert not env.stub.calls


@POSIX_ONLY
@NEEDS_ML_DSA
@pytest.mark.parametrize("request_, code", [
    ({"action": "install", "repository": "ppa:o/n"}, "bad_field"),
    ({"repository": "ppa:o/n"}, "bad_field"),
    ({"action": "add", "repository": 5}, "bad_field"),
    ({"action": "remove", "repository": "deb http://x/ ./"}, "bad_name"),
])  # fmt: skip
def test_a_request_out_of_shape_is_refused(env, request_, code):
    assert env.refused({"op": "apt_repository", **request_}) == code
    assert not env.stub.calls


@POSIX_ONLY
@NEEDS_ML_DSA
def test_a_failed_add_says_so(env):
    env.stub.exit = 1
    answer = env.call(
        {"op": "apt_repository", "action": "add", "repository": "ppa:o/n"}
    )
    assert not answer["ok"] and answer["exit_code"] == 1


@POSIX_ONLY
def test_the_op_runs_in_the_hosts_mount_namespace(helper):
    """add-apt-repository writes /root/.launchpadlib, read-only in the
    agent's own namespace."""
    assert "apt_repository" in helper.HOST_OPS
    assert "apt_repository" not in helper.AGENT_NAMESPACE_OPS


# ------------------------------------------------------------------ sudoers


def test_no_sudoers_file_grants_add_apt_repository():
    for family, name in SUDOERS_FILES.items():
        assert not any("add-apt-repository" in p for p in SUDOERS_GRANTS[family])
        text = (ROOT / name).read_text(encoding="utf-8")
        rules = [
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        ]
        assert not any("add-apt-repository" in line for line in rules), name


# -------------------------------------------------------- the agent callers


@pytest.fixture
def through_helper(monkeypatch):
    request = AsyncMock(return_value={"ok": True, "exit_code": 0, "stdout": "added",
                                      "stderr": ""})  # fmt: skip
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(root_helper, "request", request)
    return request


def test_the_handler_adds_through_the_helper(through_helper):
    ops = LinuxRepositoryOperations(MagicMock())
    result = asyncio.run(ops.add_apt_repository("ppa:deadsnakes/ppa"))
    assert result["success"] is True
    through_helper.assert_awaited_once_with(
        {"op": "apt_repository", "action": "add", "repository": "ppa:deadsnakes/ppa"},
        apt_repository_root.TIMEOUT_SECONDS,
    )


def test_the_handler_removes_a_ppa_through_the_helper(through_helper):
    ops = LinuxRepositoryOperations(MagicMock())
    result = asyncio.run(ops.delete_apt_repository({"name": "ppa:o/n"}))
    assert result["success"] is True
    assert through_helper.call_args[0][0] == {
        "op": "apt_repository", "action": "remove", "repository": "ppa:o/n",
    }  # fmt: skip


def test_a_helper_refusal_is_a_failed_add(monkeypatch):
    monkeypatch.setattr(root_helper, "available", lambda exists=None: True)
    monkeypatch.setattr(
        root_helper,
        "request",
        AsyncMock(
            return_value={
                "ok": False,
                "code": "bad_content",
                "detail": "turns off signature checks",
            }
        ),
    )
    ops = LinuxRepositoryOperations(MagicMock())
    result = asyncio.run(ops.add_apt_repository("ppa:o/n"))
    assert result["success"] is False
    assert "turns off signature checks" in result["error"]


def test_equip_adds_restates_ppa_through_the_helper(through_helper, monkeypatch):
    monkeypatch.setattr(
        equip,
        "_os_release",
        lambda path="": {
            "ID": "ubuntu",
            "VERSION_ID": "24.04",
            "VERSION_CODENAME": "noble",
        },
    )
    monkeypatch.setattr(equip.host_mount, "systemd_running", lambda: True)
    ran = []

    async def run(argv):
        ran.append(argv)
        return 0, ""

    result = asyncio.run(equip.equip("/var/lib/x", run=run, system="Linux"))
    assert result == {"success": True, "installed": "ppa"}
    assert through_helper.call_args[0][0]["repository"] == equip.PPA
    assert not any("add-apt-repository" in argv for argv in ran)
    assert ran and ran[-1][-4:] == ["apt-get", "install", "-y", "restate"]
