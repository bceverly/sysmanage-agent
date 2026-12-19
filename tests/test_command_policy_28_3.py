# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The host's own command policy (ROADMAP 28.3): ``command_policy.allow``.

What is pinned here:
  * every command the agent accepts has exactly one class, and no class
    names a command the agent does not accept;
  * each class allows its own commands (and inventory) and refuses the rest;
  * a refused command is answered as refused by policy, not as a failure;
  * a missing setting means everything, an unreadable one inventory only,
    an unknown class name is ignored -- each logged;
  * the server cannot change it: no message writes the configuration, and a
    discovered server's suggested configuration cannot carry it.
"""

import ast
import asyncio
import logging
import pathlib
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.sysmanage_agent.core import capability_probes
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.core.config import ConfigManager
from src.sysmanage_agent.operations import command_policy as policy
from src.sysmanage_agent.registration.discovery import ServerDiscoveryClient

REPO = pathlib.Path(__file__).resolve().parents[1]
CLASSES = sorted(policy.COMMAND_CLASSES)
NARROWABLE = [name for name in CLASSES if name != policy.INVENTORY]


class _Config:
    """A configuration as ConfigManager reads it: dotted ``get``."""

    def __init__(self, data):
        self.config_data = data

    def get(self, key_path, default=None):
        value = self.config_data
        try:
            for key in key_path.split("."):
                value = value[key]
            return value
        except (KeyError, TypeError):
            return default


def _agent(allow=None, section=True):
    agent = MagicMock()
    if section:
        agent.config = _Config({"command_policy": {"allow": allow}})
    else:
        agent.config = _Config({"command_policy": allow})
    return agent


@pytest.fixture(autouse=True)
def _fresh_warnings():
    policy._warned["value"] = None  # pylint: disable=protected-access
    yield
    policy._warned["value"] = None  # pylint: disable=protected-access


def _handler_names():
    return set(
        MessageProcessor(MagicMock(), logging.getLogger("t"))._get_command_handlers()
    )


# -- the classes match the commands the agent accepts -----------------------


def test_every_accepted_command_has_exactly_one_class():
    handlers = _handler_names()
    classified = [c for commands in policy.COMMAND_CLASSES.values() for c in commands]
    assert len(classified) == len(set(classified)), "a command is in two classes"
    assert sorted(handlers - set(classified)) == [], "new command: give it a class"
    assert sorted(set(classified) - handlers) == [], "class names a gone command"


def test_the_class_list_stays_small():
    assert CLASSES == [
        "backups",
        "inventory",
        "scripts",
        "security",
        "system",
        "updates",
    ]


def test_server_supplied_code_is_never_inventory():
    inventory = policy.COMMAND_CLASSES[policy.INVENTORY]
    for command in (
        "execute_shell",
        "execute_script",
        "execute_command_sequence",
        "sync_custom_metrics",
        "apply_config_profile",
        "apply_deployment_plan",
        "deploy_files",
        "install_packages",
        "update_agent",
    ):
        assert command not in inventory, command


def test_a_script_plan_is_a_script_and_any_other_plan_is_system():
    assert (
        policy.classify("apply_deployment_plan", {"plan": {"kind": "script"}})
        == "scripts"
    )
    assert policy.classify("apply_deployment_plan", {"kind": "script"}) == "scripts"
    assert policy.classify("apply_deployment_plan", {"plan": {"steps": []}}) == "system"
    assert policy.classify("apply_deployment_plan", None) == "system"
    assert policy.classify(["not", "a", "name"]) is None
    assert policy.classify("no_such_command") is None


# -- each class allows its own and refuses the rest ----------------------------


@pytest.mark.parametrize("allowed", NARROWABLE)
def test_each_class_allows_its_own_and_inventory_and_refuses_the_rest(allowed):
    agent = _agent([allowed])
    for name, commands in policy.COMMAND_CLASSES.items():
        for command in sorted(commands):
            refused = policy.check(agent, command, {})
            if name in (allowed, policy.INVENTORY):
                assert refused is None, (allowed, command)
            else:
                assert refused["refused"] == policy.REFUSAL_CODE, command
                assert refused["command_class"] == name
                assert refused["success"] is False
                assert refused["allowed_classes"] == sorted({allowed, "inventory"})
                assert "command_policy.allow" in refused["error"]


def test_inventory_only_refuses_everything_that_changes_the_host():
    agent = _agent(["inventory"])
    for command in sorted(policy.COMMAND_CLASSES["inventory"]):
        assert policy.check(agent, command, {}) is None, command
    for name in NARROWABLE:
        for command in sorted(policy.COMMAND_CLASSES[name]):
            assert policy.is_refusal(policy.check(agent, command, {})), command


def test_a_script_plan_needs_scripts_even_where_system_is_allowed():
    agent = _agent(["system"])
    assert policy.check(agent, "apply_deployment_plan", {"plan": {"steps": []}}) is None
    refused = policy.check(agent, "apply_deployment_plan", {"plan": {"kind": "script"}})
    assert refused["command_class"] == "scripts"


def test_a_command_no_class_names_is_refused_unless_everything_is_allowed():
    assert (
        policy.check(_agent(["inventory", "system"]), "brand_new", {})["command_class"]
        == policy.UNCLASSIFIED
    )
    assert policy.check(_agent("all"), "brand_new", {}) is None


# -- reading the setting ---------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, None),
        ("all", None),
        ("ALL", None),
        (["inventory", "all"], None),
        ("inventory", {"inventory"}),
        ("updates", {"inventory", "updates"}),
        ([" Updates ", "BACKUPS"], {"inventory", "updates", "backups"}),
        ([], {"inventory"}),
    ],
)
def test_the_setting_means_what_it_says(value, expected):
    got = policy.allowed_classes(_Config({"command_policy": {"allow": value}}))
    assert got == (None if expected is None else frozenset(expected))


def test_no_setting_at_all_is_everything():
    assert policy.allowed_classes(_Config({})) is None
    assert policy.allowed_classes(_Config({"command_policy": None})) is None
    assert policy.allowed_classes(_Config({"command_policy": {}})) is None
    assert policy.allowed_classes(None) is None


def test_the_list_without_allow_is_read_as_meant():
    assert policy.allowed_classes(_Config({"command_policy": ["updates"]})) == {
        "inventory",
        "updates",
    }


@pytest.mark.parametrize("value", [True, False, 0, 7, 1.5, {"updates": True}])
def test_an_unreadable_value_falls_back_to_inventory_only_and_logs(value, caplog):
    with caplog.at_level(logging.ERROR):
        got = policy.allowed_classes(_Config({"command_policy": {"allow": value}}))
    assert got == frozenset({"inventory"})
    assert "command_policy.allow" in caplog.text


def test_an_unreadable_section_falls_back_to_inventory_only(caplog):
    with caplog.at_level(logging.ERROR):
        got = policy.allowed_classes(_Config({"command_policy": 3}))
    assert got == frozenset({"inventory"})


def test_an_unknown_class_is_ignored_and_logged_once(caplog):
    config = _Config({"command_policy": {"allow": ["inventory", "updatez"]}})
    with caplog.at_level(logging.ERROR):
        for _ in range(3):
            assert policy.allowed_classes(config) == frozenset({"inventory"})
    assert caplog.text.count("updatez") == 1


def test_a_real_configuration_file(tmp_path):
    path = tmp_path / "sysmanage-agent.yaml"
    path.write_text(
        "server:\n  url: https://sysmanage.example.org\n"
        "command_policy:\n  allow: [inventory, updates]\n",
        encoding="utf-8",
    )
    agent = MagicMock()
    agent.config = ConfigManager(str(path))
    assert policy.check(agent, "install_packages", {}) is None
    assert policy.is_refusal(policy.check(agent, "execute_shell", {}))


# -- the dispatcher refuses before any handler runs -----------------------------


def _processor(allow):
    agent = _agent(allow)
    processor = MessageProcessor(agent, logging.getLogger("t"))
    handler = AsyncMock(return_value={"success": True})
    processor._get_command_handlers = lambda: {  # pylint: disable=protected-access
        "install_packages": handler,
        "get_system_info": handler,
        "execute_script": handler,
    }
    return processor, handler, agent


def test_a_refused_command_never_reaches_its_handler():
    processor, handler, _ = _processor(["inventory"])
    result = asyncio.run(processor._dispatch_command("install_packages", {}))
    assert policy.is_refusal(result)
    handler.assert_not_awaited()


def test_a_wrapped_command_is_judged_by_what_it_wraps():
    processor, handler, _ = _processor(["inventory"])
    result = asyncio.run(
        processor._dispatch_command(
            "generic_command", {"command_type": "install_packages", "parameters": {}}
        )
    )
    assert result["command_class"] == "updates"
    handler.assert_not_awaited()


def test_an_allowed_command_runs():
    processor, handler, _ = _processor(["inventory"])
    assert asyncio.run(processor._dispatch_command("get_system_info", {})) == {
        "success": True
    }
    handler.assert_awaited_once()


def test_the_refusal_reaches_the_server_as_refused_by_policy():
    processor, _handler, agent = _processor(["inventory"])
    agent.send_message = AsyncMock()
    agent.create_message = lambda kind, data: {"message_type": kind, "data": data}
    asyncio.run(
        processor.handle_command(
            {
                "message_id": "m-1",
                "data": {"command_type": "install_packages", "parameters": {}},
            }
        )
    )
    sent = agent.send_message.await_args.args[0]["data"]
    assert sent["command_id"] == "m-1"
    assert sent["success"] is False
    assert sent["result"]["refused"] == "command_policy"
    assert sent["result"]["command_class"] == "updates"
    assert "command policy" in sent["error"]


def test_a_refused_script_is_answered_both_ways():
    processor, _handler, agent = _processor(["inventory"])
    agent.send_message = AsyncMock()
    agent.create_message = lambda kind, data: {"message_type": kind, "data": data}
    processor._send_script_execution_result = (
        AsyncMock()
    )  # pylint: disable=protected-access
    asyncio.run(
        processor.handle_command(
            {
                "message_id": "m-2",
                "data": {
                    "command_type": "execute_script",
                    "parameters": {"script": "id"},
                },
            }
        )
    )
    processor._send_script_execution_result.assert_awaited_once()  # pylint: disable=protected-access
    script_result = processor._send_script_execution_result.await_args.args[
        1
    ]  # pylint: disable=protected-access
    assert policy.is_refusal(script_result)
    assert agent.send_message.await_args.args[0]["data"]["result"]["refused"] == (
        "command_policy"
    )


# -- capability report --------------------------------------------------------


def test_the_capability_report_shows_refused_commands_as_turned_off():
    config = MagicMock()
    config.is_config_management_enabled.return_value = True
    config.get = _Config({"command_policy": {"allow": ["updates"]}}).get
    off = capability_probes.host_switched_off(config)
    assert off["execute_shell"] == "turned_off_on_host"
    assert off["backup_run"] == "turned_off_on_host"
    assert "install_packages" not in off
    assert "get_system_info" not in off


def test_the_default_turns_nothing_off():
    config = MagicMock()
    config.is_config_management_enabled.return_value = True
    config.get = _Config({}).get
    assert capability_probes.host_switched_off(config) == {}


# -- the server cannot change it ----------------------------------------------


def _python_sources():
    return [p for p in (REPO / "src").rglob("*.py") if "__pycache__" not in p.parts]


def test_nothing_outside_the_config_reader_touches_the_loaded_configuration():
    """No message handler can rewrite what was read from the file: only
    core/config.py assigns or mutates ``config_data``."""
    offenders = []
    for path in _python_sources():
        if path.name == "config.py" and path.parent.name == "core":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "config_data":
                offenders.append(f"{path.relative_to(REPO)}:{node.lineno}")
    assert offenders == []


def test_no_message_type_carries_the_setting():
    """The agent's inbound message types: none of them is a configuration
    write (logging_config_update only replaces in-memory logging overrides)."""
    from src.sysmanage_agent.communication.message_handler import (  # noqa: PLC0415
        MessageHandler,
    )

    handler = MessageHandler.__new__(MessageHandler)
    handler.agent = MagicMock()
    names = set(
        handler._received_message_handlers()
    )  # pylint: disable=protected-access
    assert names == {
        "command",
        "broadcast",
        "ping",
        "ack",
        "host_approved",
        "registration_success",
        "message_stored",
        "registration_pending",
        "logging_config_update",
    }
    agent = _agent(["inventory"])
    handler.agent = agent
    handler._on_logging_config_update(  # pylint: disable=protected-access
        {
            "data": {
                "logging": {"log_level": "DEBUG"},
                "command_policy": {"allow": "all"},
            }
        }
    )
    assert policy.allowed_classes(agent.config) == frozenset({"inventory"})


def test_the_agent_never_writes_its_configuration_file_at_runtime():
    """Only two places write a configuration: auto-discovery, when no file
    exists at all, and a clone's first-boot script, which root runs on the
    copy.  Neither runs on a configured host."""
    writers = []
    for path in _python_sources():
        text = path.read_text(encoding="utf-8")
        if "sysmanage-agent.yaml" in text and (
            "> /etc/sysmanage-agent.yaml" in text
            or 'open(self.config_file, "w"' in text
        ):
            writers.append(path.relative_to(REPO).as_posix())
    main = (REPO / "main.py").read_text(encoding="utf-8")
    assert 'open(self.config_file, "w"' in main
    assert "if not self.try_load_config(config_file):" in main
    assert writers == ["src/sysmanage_agent/backup/clone.py"]


def test_a_discovered_server_cannot_set_the_policy_or_script_execution():
    client = ServerDiscoveryClient()
    config = client.create_agent_config_from_discovery(
        {
            "server_ip": "192.0.2.10",
            "default_config": {
                "server": {"hostname": "x", "port": 8443},
                "logging": {"level": "INFO"},
                "command_policy": {"allow": "all"},
                "script_execution": {"enabled": True},
                "security": {"server_fingerprint": "attacker"},
                "quarantine": {"allow_system_paths": True},
            },
        }
    )
    assert config["server"] == {"hostname": "192.0.2.10", "port": 8443}
    assert config["logging"] == {"level": "INFO"}
    assert set(config) == {"server", "logging"}


def test_the_clone_first_boot_leaves_the_configuration_root_owned():
    text = (REPO / "src/sysmanage_agent/backup/clone.py").read_text(encoding="utf-8")
    assert "chown root:sysmanage-agent /etc/sysmanage-agent.yaml" in text
    assert "chown sysmanage-agent:sysmanage-agent /etc/sysmanage-agent.yaml" not in text
