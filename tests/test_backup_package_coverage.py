# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Whether a restore reinstalls this host's packages comes from restate
(``restore_package_managers``), not from the OS's name (2026-11-30)."""

from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import system_packages

FEATURES = {"restore_package_managers": ["apt", "snap", "flatpak", "pip", "npm", "gem"]}


def test_apt_host_reinstalls():
    assert contract.package_coverage(FEATURES, manager="apt") == ["reinstall"]


def test_other_system_managers_are_a_list_only():
    for manager in ("rpm", "pkg", "pkgsrc", "apk", "pacman", None):
        assert contract.package_coverage(FEATURES, manager=manager) == ["package_list"]


def test_an_older_restate_says_nothing():
    assert contract.package_coverage({"commands": ["capture"]}, manager="apt") == []
    assert contract.package_coverage(None, manager="apt") == []


def test_system_manager_by_database():
    present = {"/var/lib/dpkg/status"}
    assert system_packages.system_manager("Linux", present.__contains__) == "apt"
    rpm = {"/usr/lib/sysimage/rpm"}
    assert system_packages.system_manager("Linux", rpm.__contains__) == "rpm"
    assert system_packages.system_manager("Linux", set().__contains__) is None
    assert system_packages.system_manager("OpenBSD") == "pkg"
    assert system_packages.system_manager("NetBSD") == "pkgsrc"
    assert system_packages.system_manager("FreeBSD") == "pkg"
    assert system_packages.system_manager("Darwin") is None
    assert system_packages.system_manager("Windows") is None
