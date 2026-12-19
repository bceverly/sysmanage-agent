# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""A newer agent shows on the patches screen on every OS
(collection/agent_release_updates.py), and FreeBSD agents installed from a
file can apply it (agent_self_upgrade + system_control)."""

# pylint: disable=protected-access

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import agent_release_updates as aru
from src.sysmanage_agent.operations import agent_self_upgrade as upgrade
from src.sysmanage_agent.operations.update_operations import UpdateOperations


@pytest.fixture(autouse=True)
def _fresh():
    aru._latest.update(key=None, version=None, at=0.0)
    aru.configure(None)
    yield
    aru._latest.update(key=None, version=None, at=0.0)
    aru._settings.update(repository_url=None, read=False)


def _no_repo():
    return False


@pytest.mark.parametrize(
    "system,expected",
    [
        ("Windows", "windows"),
        ("Darwin", "darwin"),
        ("OpenBSD", "openbsd"),
        ("NetBSD", "netbsd"),
        ("FreeBSD", "freebsd"),
    ],
)
def test_the_self_upgrading_systems(system, expected):
    assert aru.self_upgrading_system(system, from_repository=_no_repo) == expected


def test_freebsd_from_a_pkg_repository_is_left_to_pkg():
    assert aru.self_upgrading_system("FreeBSD", from_repository=lambda: True) is None


@pytest.mark.parametrize(
    "info,expected",
    [
        ({"ID": "ubuntu", "ID_LIKE": "debian"}, None),  # apt lists it
        ({"ID": "fedora"}, None),
        ({"ID": "alpine"}, "alpine"),
        ({"ID": "arch"}, "arch"),
        ({"ID": "endeavouros", "ID_LIKE": "arch"}, "arch"),
    ],
)
def test_linux(info, expected):
    assert aru.self_upgrading_system("Linux", os_release=lambda: info) == expected


@pytest.mark.parametrize("kind", ["windows", "darwin", "openbsd", "netbsd", "freebsd"])
def test_a_newer_agent_is_listed(kind):
    found = aru.available(
        kind, current=lambda: "3.15.0.42p0", latest=lambda _k: "3.16.0.4"
    )
    assert found == [
        {
            "package_name": "sysmanage-agent",
            "current_version": "3.15.0.42p0",
            "available_version": "3.16.0.4",
            "package_manager": "sysmanage-agent-release",
            "source": "repo.sysmanage.org",
            "is_security_update": False,
            "is_system_update": False,
            "requires_reboot": False,
            "update_size": 0,
        }
    ]


@pytest.mark.parametrize(
    "current,latest",
    [
        ("3.16.0.4", "3.16.0.4"),  # current
        ("3.16.0.4p0", "3.16.0.4"),  # OpenBSD's p0 is the same release
        ("3.17.0.1", "3.16.0.4"),  # ahead of the repository
        ("3.16.0.4-dev", "3.17.0.1"),  # a source checkout
        ("unknown", "3.17.0.1"),
        ("3.15.0.1", None),  # repository unreachable
    ],
)
def test_nothing_is_listed(current, latest):
    assert (
        aru.available("openbsd", current=lambda: current, latest=lambda _k: latest)
        == []
    )


def test_a_failing_check_lists_nothing():
    def boom(_kind):
        raise OSError("no route")

    assert aru.available("netbsd", current=lambda: "3.15.0.1", latest=boom) == []


def test_the_newest_version_is_cached_and_failures_keep_the_last_answer():
    calls = []

    def lookup(kind):
        calls.append(kind)
        if len(calls) > 1:
            raise OSError("down")
        return "3.16.0.4"

    clock = [1000.0]
    assert aru.latest_version("openbsd", lookup, lambda: clock[0]) == "3.16.0.4"
    assert aru.latest_version("openbsd", lookup, lambda: clock[0]) == "3.16.0.4"
    assert len(calls) == 1
    clock[0] += aru.LATEST_TTL + 1
    assert aru.latest_version("openbsd", lookup, lambda: clock[0]) == "3.16.0.4"
    assert len(calls) == 2


def test_the_lookup_uses_the_hosts_mirror():
    aru.configure("https://mirror.example/agent")
    seen = []
    with patch.object(upgrade, "latest_version",
                      side_effect=lambda base, chan: seen.append((base, chan)) or "3.16.0.4"), \
         patch.object(aru.platform, "release", return_value="8.0"), \
         patch.object(upgrade.platform, "processor", return_value="amd64"):  # fmt: skip
        assert aru._lookup("openbsd") == "3.16.0.4"
    assert seen == [("https://mirror.example/agent", "openbsd")]


def test_arch_reads_the_aur():
    with patch.object(upgrade, "aur_latest", return_value="3.16.0.4-1"):
        assert aru._lookup("arch") == "3.16.0.4"


def test_freebsd_repository_check():
    def run(found):
        return lambda *_a, **_k: SimpleNamespace(returncode=0 if found else 1,
                                                 stdout="3.16.0.4\n" if found else "")  # fmt: skip

    assert aru.freebsd_from_repository(run(True)) is True
    assert aru.freebsd_from_repository(run(False)) is False

    def missing(*_a, **_k):
        raise FileNotFoundError("pkg")

    assert aru.freebsd_from_repository(missing) is False


@pytest.mark.usefixtures("unprivileged_sudo")
def test_freebsd_has_a_channel_and_installs_with_the_granted_command():
    assert upgrade.channel("freebsd", "amd64", "14.4-RELEASE-p8") == (
        "freebsd",
        "sysmanage-agent-{v}-freebsd14.pkg",
    )
    with patch.object(upgrade.os, "geteuid", return_value=1001, create=True):
        steps = upgrade.install_steps("freebsd", "/tmp/x/sysmanage-agent-3.16.0.4.pkg")
    # Granted by the shipped sudoers: "pkg install *" and /usr/sbin/service.
    assert steps == [
        ["sudo", "-n", "/usr/local/sbin/pkg", "install", "-y",
         "/tmp/x/sysmanage-agent-3.16.0.4.pkg"],
        ["sudo", "-n", "/usr/sbin/service", "sysmanage_agent", "restart"],
    ]  # fmt: skip


def test_the_shipped_freebsd_sudoers_grants_those_commands():
    with open("installer/freebsd/sysmanage-agent.sudoers", encoding="utf-8") as handle:
        rules = handle.read()
    # pkg by name only through the root helper's run (28.3, 2026-12-18).
    assert "sysmanage-agent-helper ^run -- (/usr(/local)?/sbin/)?pkg " in rules
    assert "NOPASSWD: /usr/local/sbin/pkg install *" not in rules
    assert "NOPASSWD: /usr/sbin/service" in rules
    # pylint: disable-next=import-outside-toplevel
    from tests.agent_run_policy import refusal

    assert (
        refusal(["/usr/local/sbin/pkg", "install", "-y", "sysmanage-agent"], "FreeBSD")
        is None
    )


@pytest.mark.asyncio
async def test_freebsd_update_agent_chooses_by_where_the_agent_came_from():
    from src.sysmanage_agent.operations.system_control import (  # noqa: PLC0415
        SystemControl,
    )

    control = SystemControl.__new__(SystemControl)
    control._update_agent_from_repository = AsyncMock(return_value={"success": True})
    control._agent_update_command = AsyncMock(return_value={"success": True})
    with patch.object(aru, "freebsd_from_repository", return_value=False):
        await control._update_agent_freebsd()
    control._update_agent_from_repository.assert_awaited_once_with(
        None, system="freebsd"
    )
    control._agent_update_command.assert_not_awaited()

    control._update_agent_from_repository.reset_mock()
    with patch.object(aru, "freebsd_from_repository", return_value=True):
        await control._update_agent_freebsd()
    control._agent_update_command.assert_awaited_once()
    control._update_agent_from_repository.assert_not_awaited()


def test_applying_the_listed_entry_runs_update_agent_last():
    """The entry needs no new apply path: by its name it is the agent's own
    package, run through Update Agent after the rest of the batch."""
    ops = UpdateOperations.__new__(UpdateOperations)
    ops.logger = Mock()
    listed = aru.available("openbsd", current=lambda: "3.15.0.42p0",
                           latest=lambda _k: "3.16.0.4")[0]  # fmt: skip
    valid = ops._validate_packages_from_list(
        [{"package_name": listed["package_name"],
          "package_manager": listed["package_manager"]},
         {"package_name": "curl", "package_manager": "pkg_add"}]
    )  # fmt: skip
    others, own = UpdateOperations._split_own_package(valid)
    assert [p["name"] for p in own] == ["sysmanage-agent"]
    assert [p["name"] for p in others] == ["curl"]
