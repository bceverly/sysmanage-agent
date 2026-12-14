# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Capability honesty (ROADMAP 28.16): the legacy child-host stubs that
always refuse are not advertised (C-1), and the strict snap and the Flatpak
do not advertise what their sandbox cannot do on the host (C-11, G-28/G-29,
D17)."""

# pylint: disable=missing-function-docstring,protected-access

from unittest.mock import Mock

from src.sysmanage_agent.core import capability_probes as probes
from src.sysmanage_agent.core.capabilities import build_capability_report
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.operations.child_host_ops_stub import ChildHostOperations


def _which_all(_name):
    return "/usr/bin/x"


def _handlers():
    agent = Mock()
    agent.child_host_ops = ChildHostOperations(agent)
    return MessageProcessor(agent, Mock())._get_command_handlers()


STUBBED = (
    "check_virtualization_support", "list_child_hosts", "create_child_host",
    "enable_wsl", "initialize_lxd", "initialize_vmm", "initialize_kvm",
    "initialize_bhyve", "disable_bhyve", "enable_kvm_modules",
    "disable_kvm_modules", "start_child_host", "stop_child_host",
    "restart_child_host", "delete_child_host", "update_child_agent",
    "setup_kvm_networking", "list_kvm_networks",
)  # fmt: skip


def test_every_stub_is_suppressed_as_engine_plan():
    handlers = _handlers()
    suppressed = probes.detect_suppressed(
        handlers, system="Linux", which=_which_all, distro_ids=["ubuntu"]
    )
    for command in STUBBED:
        assert suppressed.get(command) == probes.REASON_ENGINE_PLAN, command
    assert "execute_shell" not in suppressed


def test_stub_groups_are_not_applicable_not_limited():
    handlers = _handlers()
    suppressed = probes.detect_suppressed(
        handlers, system="Linux", which=_which_all, distro_ids=["ubuntu"]
    )
    report = build_capability_report(handlers, suppressed)
    assert report["not_applicable"]["virtualization"] == probes.REASON_ENGINE_PLAN
    assert report["not_applicable"]["child_hosts"] == probes.REASON_ENGINE_PLAN
    assert "virtualization" not in report["unavailable"]
    assert "create_child_host" not in report["commands"]


def test_a_command_list_without_handlers_is_unchanged():
    # Callers that pass names only (and the existing tests) see no change.
    assert (
        probes.detect_suppressed(["initialize_kvm"], system="Linux", which=_which_all)
        == {}
    )


def test_sandbox_kind_detection(tmp_path):
    assert probes.sandbox_kind({"FLATPAK_ID": "org.sysmanage.Agent"}) == "flatpak"
    assert probes.sandbox_kind({"SNAP_NAME": "sysmanage-agent-strict"}) == "snap_strict"
    assert probes.sandbox_kind({}) is None
    meta = tmp_path / "meta"
    meta.mkdir()
    (meta / "snap.yaml").write_text("name: sysmanage-agent\nconfinement: classic\n")
    env = {"SNAP_NAME": "sysmanage-agent", "SNAP": str(tmp_path)}
    assert probes.sandbox_kind(env) is None
    (meta / "snap.yaml").write_text("name: other\nconfinement: strict\n")
    assert probes.sandbox_kind(env) == "snap_strict"
    assert probes.sandbox_kind({"SNAP_NAME": "x", "SNAP": "/nonexistent"}) is None


def test_sandboxed_agent_does_not_advertise_host_actions():
    commands = [
        "reboot_system", "service_control", "execute_shell", "apply_deployment_plan",
        "install_packages", "backup_run", "get_system_info", "collect_processes",
        "update_agent",
    ]  # fmt: skip
    suppressed = probes.detect_suppressed(
        commands, system="Linux", which=_which_all, distro_ids=["ubuntu"],
        privilege="root", sandbox="snap_strict",
    )  # fmt: skip
    for command in ("reboot_system", "service_control", "execute_shell",
                    "apply_deployment_plan", "install_packages"):  # fmt: skip
        assert suppressed.get(command) == probes.REASON_SANDBOXED, command
    assert "get_system_info" not in suppressed
    assert "collect_processes" not in suppressed


def test_not_sandboxed_nothing_changes():
    suppressed = probes.detect_suppressed(
        ["reboot_system", "execute_shell"], system="Linux", which=_which_all,
        distro_ids=["ubuntu"], privilege="root", sandbox=None,
    )  # fmt: skip
    assert suppressed == {}


def test_a_reason_already_found_wins_over_the_sandbox():
    suppressed = probes.detect_suppressed(
        ["initialize_bhyve"], system="Linux", which=_which_all, sandbox="flatpak"
    )
    assert suppressed == {"initialize_bhyve": probes.REASON_WRONG_PLATFORM}


def test_cloud_backup_is_not_offered_where_no_storage_host_can_be():
    """OpenBSD and NetBSD are backed-up hosts only: their cloud runs were
    advertised and always refused (ROADMAP 28.16 D-cap 3)."""
    from src.sysmanage_agent.cloud_backup import kind_tools, tool

    for system in ("OpenBSD", "NetBSD"):
        assert (
            tool.enable_unavailable_reason(None, system) == tool.REASON_WRONG_PLATFORM
        )
        assert (
            kind_tools.drive_unavailable_reason("/nonexistent", lambda _p: None, system)
            == tool.REASON_WRONG_PLATFORM
        )
    assert tool.enable_unavailable_reason(None, "FreeBSD") is None


def test_reads_that_would_see_the_sandbox_are_not_advertised():
    """Reporting-only builds: a read of the sandbox instead of the host is
    suppressed as sandboxed too, so the report agrees with the matrix."""
    from src.sysmanage_agent.core import (
        capability_probes as probes,
    )  # pylint: disable=import-outside-toplevel

    commands = [
        "check_updates",
        "run_query_pack",
        "get_system_info",
        "update_os_version",
    ]
    snap = probes.detect_suppressed(commands, system="Linux", which=lambda _n: "/x",
                                    distro_ids=["ubuntu"], sandbox="snap_strict")  # fmt: skip
    flatpak = probes.detect_suppressed(commands, system="Linux", which=lambda _n: "/x",
                                       distro_ids=["ubuntu"], sandbox="flatpak")  # fmt: skip
    assert snap == {"check_updates": "sandboxed", "update_os_version": "sandboxed"}
    assert flatpak == {"check_updates": "sandboxed", "run_query_pack": "sandboxed"}
