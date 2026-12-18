# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The server cannot turn the host's own switches back on (ROADMAP 28.2):
deploy_files, a deployment plan's files and commands, and a command
sequence's deploy_file steps never write, move over, remove or re-own the
agent's settings, certificate store, sudo or doas rules, the helper's rules,
state and programs, or the agent's database and state -- on any platform,
refused whole before anything runs."""

# pylint: disable=protected-access

import os
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.backup import agent_trust
from src.sysmanage_agent.operations import protected_paths, sequence_bounds
from src.sysmanage_agent.operations.generic_deployment import GenericDeployment

PROTECTED = [
    "/etc/sysmanage-agent.yaml",
    "/etc/sysmanage-agent/server_command_keys.json",
    "/private/etc/sysmanage-agent.yaml",
    "/usr/local/etc/sysmanage-agent.yaml",
    "/usr/pkg/etc/sysmanage-agent/client.key",
    "/etc/sysmanage-agent-helper.json",
    "/etc/sudoers.d/sysmanage-agent",
    "/etc/doas.d/sysmanage-agent",
    "/var/lib/sysmanage-agent/agent.db",
    "/var/db/sysmanage-agent/agent.db",
    "/var/lib/sysmanage-agent-helper/nonces.json",
    "/var/snap/sysmanage-agent/common/sysmanage-agent.yaml",
    "/usr/sbin/sysmanage-agent-helper",
    "//etc//sysmanage-agent.yaml",
    "/etc/x/../sysmanage-agent.yaml",
]
# This host's own settings file, as the in-process checks see it.
CONFIG = (
    "C:\\ProgramData\\SysManage\\sysmanage-agent.yaml"
    if os.name == "nt"
    else "/etc/sysmanage-agent.yaml"
)
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX paths on this host")
ALLOWED = ["/etc/ntp.conf", "/var/mirror/a/x", "/etc/sysmanage-agent.yaml.d/x"]


@pytest.mark.parametrize("path", PROTECTED)
def test_protected_paths(path):
    assert protected_paths.protected_path(path, "Linux")


@pytest.mark.parametrize("path", ALLOWED + ["relative/sysmanage-agent.yaml", None])
def test_other_paths_are_not_protected(path):
    assert protected_paths.protected_path(path, "Linux") is None


def test_macos_folds_case():
    assert protected_paths.protected_path("/ETC/Sysmanage-Agent.yaml", "Darwin")
    assert protected_paths.protected_path("/ETC/Sysmanage-Agent.yaml", "Linux") is None


@pytest.mark.parametrize(
    "path",
    [
        "C:\\ProgramData\\SysManage\\sysmanage-agent.yaml",
        "c:/programdata/sysmanage/Server_Command_Keys.json",
        "C:\\ProgramData\\SysManage\\client.key",
        "C:\\ProgramData\\sysmanage-agent\\state.json",
        "C:\\Program Files\\SysManage Agent\\agent.db",
    ],
)
def test_windows_paths(path):
    assert protected_paths.protected_path(path, "Windows")


@pytest.mark.parametrize(
    "path",
    [
        "C:\\ProgramData\\SysManage\\certs\\site.crt",
        "C:\\ProgramData\\SysManage\\ca\\root.crt",
        "C:\\ProgramData\\SysManage\\graylog-sidecar.staged.yml",
    ],
)
def test_windows_deploy_targets_stay_writable(path):
    """Secrets and the Graylog shim write beside the settings."""
    assert protected_paths.protected_path(path, "Windows") is None


def test_the_one_list_covers_everything_restores_leave_out():
    deploy = agent_trust.deploy_protected("Linux")
    assert set(agent_trust.restore_excludes("Linux")) <= set(deploy)
    assert "/var/lib/sysmanage-agent" in deploy


@pytest.mark.parametrize(
    "argv",
    [
        ["sudo", "mv", "/tmp/new.yaml", "/etc/sysmanage-agent.yaml"],
        ["mv", "/tmp/sysmanage-agent.yaml", "/etc"],
        ["cp", "--target-directory=/etc/sysmanage-agent", "/tmp/x"],
        ["chmod", "0666", "/etc/sysmanage-agent.yaml"],
        ["chown", "-R", "nobody", "/etc"],
        ["rm", "-rf", "/var/lib/sysmanage-agent"],
        ["tar", "-xf", "/tmp/a.tgz", "-C", "/"],
        ["curl", "-o/etc/sysmanage-agent.yaml", "https://x/y"],
        ["sed", "-i", "s/false/true/", "/etc/sysmanage-agent.yaml"],
    ],
)
def test_commands_naming_the_agents_files_are_refused(argv):
    assert protected_paths.argv_refusal(argv, "Linux")


@pytest.mark.parametrize(
    "argv",
    [
        ["sudo", "rsync", "-aH", "/var/mirror/a/", "/var/mirror/b/"],
        ["install", "-m", "0644", "/tmp/a.conf", "/etc/"],
        ["sudo", "-n", "/usr/bin/chmod", "-R", "a-w", "/var/mirror/v1"],
        ["sudo", "-n", "/usr/sbin/sysmanage-agent-helper", "request"],
        ["lxc", "file", "push", "/tmp/c.yaml", "ct/etc/sysmanage-agent.yaml"],
        ["find", "/var/mirror", "-type", "f"],
    ],
)
def test_ordinary_commands_still_run(argv):
    assert protected_paths.argv_refusal(argv, "Linux") is None


def test_a_deploy_file_spec_is_refused():
    refused = sequence_bounds.file_spec_refusal({"path": CONFIG, "content": "x"})
    assert refused and CONFIG in refused


def test_a_sequence_writing_the_config_is_refused_whole():
    steps = [
        {"type": "shell", "command": "true"},
        {"type": "deploy_file", "path": CONFIG, "content": "x"},
    ]
    assert sequence_bounds.steps_refusal(steps)


@pytest.mark.asyncio
async def test_deploy_files_writes_nothing():
    deploy = GenericDeployment(Mock())
    files = [
        {"path": "/tmp/sysmanage-ok", "content": "x"},
        {"path": CONFIG, "content": "script_execution: on"},
    ]
    with patch.object(deploy, "_deploy_single_file", new=AsyncMock()) as single:
        result = await deploy.deploy_files({"files": files})
    assert result["success"] is False
    single.assert_not_awaited()


@POSIX_ONLY
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "plan",
    [
        {"files": [{"path": "/etc/sysmanage-agent/server_pins.json", "content": ""}]},
        {"commands": [{"argv": ["mv", "/tmp/y", "/etc/sysmanage-agent.yaml"]}]},
        {
            "packages": ["htop"],
            "commands": [{"argv": ["chown", "-R", "nobody", "/var/lib"]}],
        },
    ],
)
async def test_a_plan_is_refused_before_anything_runs(plan):
    deploy = GenericDeployment(Mock())
    with patch.object(
        deploy, "_phase_install_packages", new=AsyncMock(return_value=None)
    ) as packages:
        result = await deploy.apply_deployment_plan({"plan": plan})
    assert result["success"] is False
    packages.assert_not_awaited()


@POSIX_ONLY
def test_the_open_database_is_protected(monkeypatch):
    monkeypatch.setattr(
        "src.database.base.current_database_path", lambda: "/srv/agent/agent.db"
    )
    assert protected_paths.protected_path("/srv/agent/agent.db-wal")
    assert protected_paths.protected_path("/srv/agent/other") is None
