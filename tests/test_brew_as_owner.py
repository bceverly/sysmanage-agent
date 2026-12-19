# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""brew refuses root, and launchd sets no SUDO_USER: a root agent's role
detection runs ``brew services list`` / ``brew list`` as Homebrew's owner
(server ROADMAP 28.5)."""

import sys
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.collection import brew_as_owner
from src.sysmanage_agent.collection.brew_as_owner import brew_argv, find_brew
from src.sysmanage_agent.collection.role_detection_service_status import (
    ServiceStatusDetector,
)

BREW = "/opt/homebrew/bin/brew"
posix = pytest.mark.skipif(sys.platform == "win32", reason="pwd is POSIX-only")


def _owned_by(name):
    return patch.object(
        brew_as_owner.pwd, "getpwuid", return_value=SimpleNamespace(pw_name=name)
    )


def _stat(_path):
    return SimpleNamespace(st_uid=501)


def test_an_unprivileged_agent_runs_brew_directly():
    assert brew_argv(BREW, ["services", "list"], euid=lambda: 501) == [
        BREW,
        "services",
        "list",
    ]


@posix
def test_a_root_agent_runs_brew_as_its_owner():
    with _owned_by("bryan"):
        argv = brew_argv(BREW, ["services", "list"], euid=lambda: 0, stat=_stat)
    assert argv == ["sudo", "-n", "-u", "bryan", "-H", BREW, "services", "list"]


@posix
@pytest.mark.parametrize("owner", ["root", "bad;name", ""])
def test_root_without_a_usable_owner_does_not_run_brew(owner):
    with _owned_by(owner):
        assert brew_argv(BREW, ["list"], euid=lambda: 0, stat=_stat) is None


@posix
def test_an_unreadable_brew_is_not_run_as_root():
    def gone(_path):
        raise OSError("gone")

    assert brew_argv(BREW, ["list"], euid=lambda: 0, stat=gone) is None


def test_the_known_paths_come_before_path():
    assert find_brew(exists=lambda p: p == BREW, which=lambda _n: None) == BREW
    assert find_brew(exists=lambda _p: False, which=lambda _n: "/x/brew") == "/x/brew"
    assert find_brew(exists=lambda _p: False, which=lambda _n: None) is None


@posix
def test_service_status_asks_brew_as_its_owner_under_launchd():
    detector = ServiceStatusDetector("darwin", Mock())
    out = Mock(returncode=0, stdout="Name Status User File\nnginx started bryan x\n")
    with patch.object(
        brew_as_owner.os.path, "exists", lambda p: p == BREW
    ), patch.object(brew_as_owner.os, "geteuid", return_value=0), patch.object(
        brew_as_owner.os, "stat", _stat
    ), _owned_by(
        "bryan"
    ), patch(
        "subprocess.run", return_value=out
    ) as run:
        assert detector._check_brew_services("nginx") == "running"
    assert run.call_args[0][0][:5] == ["sudo", "-n", "-u", "bryan", "-H"]


@posix
def test_service_status_is_unknown_when_brew_cannot_run():
    detector = ServiceStatusDetector("darwin", Mock())
    with patch.object(
        brew_as_owner.os.path, "exists", lambda p: p == BREW
    ), patch.object(brew_as_owner.os, "geteuid", return_value=0), patch.object(
        brew_as_owner.os, "stat", _stat
    ), _owned_by(
        "root"
    ), patch(
        "subprocess.run"
    ) as run:
        assert detector._check_brew_services("nginx") == "unknown"
    run.assert_not_called()
