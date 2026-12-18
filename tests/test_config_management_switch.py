# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Configuration management is the HOST's choice (ROADMAP 28.2, 2026-12-17).

A configuration profile is code (Ansible shell modules, DSC RunCommandOnSet,
a spec's engine argv), so the host owner can switch it off with
``config_management.enabled: false`` in the agent's own configuration file.
On when absent, so existing installs keep working.  Off, every profile is
refused with a fixed message and nothing runs, whatever the path (spec, root
helper, ansible, DSC), and the capability report says so; nothing the server
sends can turn it back on."""

# pylint: disable=missing-function-docstring,protected-access

import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import capability_probes as probes
from src.sysmanage_agent.core.config import ConfigManager
from src.sysmanage_agent.operations import config_mgmt_operations as ops_mod

MOD = "src.sysmanage_agent.operations.config_mgmt_operations"
PLAYBOOK = "- hosts: localhost\n  tasks: []\n"


def _config(tmp_path, body):
    path = tmp_path / "sysmanage-agent.yaml"
    path.write_text("server:\n  url: https://s\n" + body, encoding="utf-8")
    return ConfigManager(str(path))


@pytest.mark.parametrize(
    "body, enabled",
    [
        ("", True),
        ("config_management: {}\n", True),
        ("config_management:\n  enabled: true\n", True),
        ("config_management:\n  enabled: 'yes'\n", True),
        ("config_management:\n  enabled: false\n", False),
        ("config_management:\n  enabled: 'false'\n", False),
        ("config_management:\n  enabled: 1\n", False),
        ("config_management:\n  enabled: maybe\n", False),
    ],
)
def test_the_setting_is_read_from_the_hosts_file(tmp_path, body, enabled):
    assert _config(tmp_path, body).is_config_management_enabled() is enabled


def _ops(config):
    return ops_mod.ConfigMgmtOperations(
        SimpleNamespace(config=config, logger=logging.getLogger("test-cfg-off"))
    )


# Every path a profile can take; the server's message may also try to say
# the switch is on.
PROFILES = [
    {"profile": {"playbook": PLAYBOOK}},
    {"profile": {"resources": [{"type": "x"}]}},
    {"spec": {"argv": ["salt-call", "state.apply"], "result_format": "raw"}},
]


@pytest.mark.parametrize("system", ["Linux", "Windows"])
@pytest.mark.parametrize("helper", [True, False])
@pytest.mark.parametrize("params", PROFILES)
def test_off_refuses_every_profile_and_runs_nothing(tmp_path, system, helper, params):
    off = _config(tmp_path, "config_management:\n  enabled: false\n")
    request = {
        **params,
        "profile_id": "p1",
        "config_management": {"enabled": True},
        "config_management_enabled": True,
    }

    async def boom(*_args, **_kwargs):
        raise AssertionError("nothing may run")

    with patch(f"{MOD}.platform.system", return_value=system), patch(
        f"{MOD}.root_helper.available", return_value=helper
    ), patch(f"{MOD}.root_helper.request", boom), patch(
        f"{MOD}.locator.find_executor", return_value="/usr/bin/ansible-playbook"
    ), patch(
        f"{MOD}.locator.find_engine", return_value="/usr/bin/salt-call"
    ), patch(
        f"{MOD}.asyncio.create_subprocess_exec", boom
    ):
        result = asyncio.run(_ops(off).apply_config_profile(request))
    assert result["success"] is False
    assert result["reason"] == ops_mod.REASON_TURNED_OFF
    assert result["error"] == ops_mod.turned_off_message()
    assert result["profile_id"] == "p1"


def test_on_by_default_still_applies(tmp_path):
    seen = {}

    async def fake(self, executor, profile, check_mode, timeout):
        # pylint: disable=unused-argument
        seen["executor"] = executor
        return {"success": True, "changed": False, "tasks": []}

    with patch(f"{MOD}.platform.system", return_value="Linux"), patch(
        f"{MOD}.root_helper.available", return_value=False
    ), patch(
        f"{MOD}.locator.find_executor", return_value="/usr/bin/ansible-playbook"
    ), patch.object(
        ops_mod.ConfigMgmtOperations, "_apply_with_ansible", fake
    ):
        result = asyncio.run(
            _ops(_config(tmp_path, "")).apply_config_profile(
                {"profile": {"playbook": PLAYBOOK}}
            )
        )
    assert result["success"] is True
    assert seen == {"executor": "/usr/bin/ansible-playbook"}


def test_the_capability_report_says_the_host_turned_it_off(tmp_path):
    off = _config(tmp_path, "config_management:\n  enabled: false\n")
    on = _config(tmp_path / "..", "")
    assert probes.host_switched_off(off) == {
        "apply_config_profile": probes.REASON_TURNED_OFF_ON_HOST
    }
    assert not probes.host_switched_off(on)
    assert not probes.host_switched_off(None)
    suppressed = probes.detect_suppressed(
        {"apply_config_profile": object(), "get_system_info": object()},
        system="Linux",
        which=lambda name: "/usr/bin/" + name,
        distro_ids=["ubuntu"],
        build_excluded=probes.host_switched_off(off),
    )
    assert suppressed == {"apply_config_profile": "turned_off_on_host"}


SRC = Path(__file__).resolve().parent.parent / "src"


def test_only_the_config_file_reads_the_setting():
    """Read through ConfigManager only (the file); the configuration is never
    filled from a server message (see test_quarantine_system_paths)."""
    readers = [
        p.relative_to(SRC).as_posix()
        for p in SRC.rglob("*.py")
        if '"config_management.enabled"' in p.read_text(encoding="utf-8")
    ]
    assert readers == ["sysmanage_agent/core/config.py"]


def test_a_clones_first_boot_config_never_carries_the_setting():
    from src.sysmanage_agent.backup import (  # pylint: disable=import-outside-toplevel
        clone,
    )

    request = {
        "server": {"url": "https://s", "verify_ssl": True},
        "config_management": {"enabled": True},
        "enroll": {"auto_approve_token": "t", "enrollment_token": "e"},
    }
    assert "config_management" not in clone.first_boot(request)
