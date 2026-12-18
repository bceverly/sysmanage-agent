# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.2: server values that reached a root command as something
other than a value -- a URL or file for a package manager, a unit FILE for
systemctl, an option, or a repository that switches signature checks off.
(Ubuntu Pro's shell injection is in test_service_and_pro_escalation.py.)
"""

# pylint: disable=protected-access

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.collection import update_detection
from src.sysmanage_agent.core import service_manager
from src.sysmanage_agent.operations import (
    linux_repository_operations,
    package_operations,
    package_uninstall,
    repository_input,
)
from src.sysmanage_agent.operations.linux_repository_operations import (
    LinuxRepositoryOperations,
)
from src.sysmanage_agent.operations.package_name_guard import package_name_problem

# ---------------------------------------------------------------- packages

URLS_AND_FILES = [
    "https://host/x.rpm",
    "http://host/pkg",
    "ftp://host/x",
    "file:/tmp/x",
    "x.rpm",
    "evil.deb",
    "tmp/x.deb",
    "x.apk",
    "pkg.tgz",
    "Formula.rb",
    "setup.msi",
]


@pytest.mark.parametrize("name", URLS_AND_FILES)
def test_a_url_or_package_file_is_not_a_name(name):
    assert package_name_problem(name) is not None
    assert package_name_problem(name, "apt") is not None


@pytest.mark.parametrize("manager", ["dnf", "yum", "zypper", "apk", "pkg_add",
                                     "pkgin", "snap", "winget", "choco"])  # fmt: skip
def test_a_slash_is_a_path_to_most_managers(manager):
    assert package_name_problem("tmp/evil", manager) is not None


@pytest.mark.parametrize(
    "name, manager",
    [
        ("pkg/bookworm-backports", "apt"),
        ("user/tap/formula", "brew"),
        ("www/nginx", "pkg"),
        ("extra/nginx", "pacman"),
        ("openssl:amd64", "apt"),
        ("pkg=1.2-3ubuntu1", "apt"),
        ("file:amd64", "apt"),
        ("python3.11", "dnf"),
        ("Microsoft.PowerShell", "winget"),
        ("vim--no_x11", "pkg_add"),
        ("nginx", None),
        ("pkg/stable", None),
    ],
)
def test_real_names_still_pass(name, manager):
    assert package_name_problem(name, manager) is None


def test_openbsd_pkg_reads_a_slash_as_a_path():
    with patch.object(update_detection.platform, "system", return_value="OpenBSD"):
        assert update_detection._guard_manager("pkg") == "pkg_add"
    with patch.object(update_detection.platform, "system", return_value="FreeBSD"):
        assert update_detection._guard_manager("pkg") == "pkg"


@pytest.mark.asyncio
async def test_install_package_checks_the_name():
    """The single-package path had no check: the URL reached dnf as root."""
    ops = package_operations.PackageOperations.__new__(
        package_operations.PackageOperations
    )
    ops.logger = MagicMock()
    ops._send_installation_status_update = AsyncMock()
    with patch.object(package_operations, "UpdateDetector") as detector:
        result = await ops.install_package(
            {"package_name": "https://host/x.rpm", "package_manager": "dnf"}
        )
    assert result["success"] is False
    detector.assert_not_called()


def test_the_detector_refuses_before_any_manager_runs():
    detector = update_detection.UpdateDetector.__new__(update_detection.UpdateDetector)
    detector.detector = MagicMock()
    result = detector.install_package("tmp/evil", "dnf")
    assert result["success"] is False
    detector.detector._install_with_dnf.assert_not_called()


@pytest.mark.parametrize(
    "manager, prefix",
    [
        ("dnf", ["dnf", "remove", "-y", "--"]),
        ("yum", ["yum", "remove", "-y", "--"]),
        ("zypper", ["zypper", "--non-interactive", "remove", "--"]),
        ("apk", ["apk", "del", "--"]),
        ("pacman", ["pacman", "-R", "--noconfirm", "--"]),
    ],
)
def test_removals_end_the_options(manager, prefix):
    assert package_uninstall.removal_commands(manager, ["nginx"], "Linux") == [
        prefix + ["nginx"]
    ]


def test_freebsd_pkg_delete_ends_the_options():
    assert package_uninstall.removal_commands("pkg", ["nginx"], "FreeBSD") == [
        ["pkg", "delete", "-y", "--", "nginx"]
    ]


# ---------------------------------------------------------------- services


@pytest.mark.parametrize(
    "service",
    ["/etc/systemd/system/evil.service", "-h", "--root=/tmp", "a b", "../x", ""],
)
def test_systemctl_never_gets_a_path_or_option(service):
    with patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        with pytest.raises(service_manager.InvalidServiceName):
            service_manager.build_control_cmd("enable", service)


def test_systemctl_ends_the_options():
    with patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        assert service_manager.build_control_cmd("enable", "getty@tty1.service") == [
            "systemctl", "enable", "--", "getty@tty1.service"
        ]  # fmt: skip


def test_an_unknown_action_is_refused():
    with patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        with pytest.raises(service_manager.InvalidServiceName):
            service_manager.build_control_cmd("link", "nginx")


@pytest.mark.parametrize(
    "kind, good, bad",
    [
        ("openrc", "sshd", "/etc/init.d/x"),
        ("launchd", "com.sysmanage.agent", "gui/501/x"),
        ("sc", "MSSQL$SQLEXPRESS", "start="),
    ],
)
def test_every_manager_checks_names(kind, good, bad):
    assert service_manager.valid_service_name(kind, good)
    assert not service_manager.valid_service_name(kind, bad)
    assert not service_manager.valid_service_name(kind, "-x")


@pytest.mark.asyncio
async def test_status_of_a_bad_name_runs_nothing():
    runner = AsyncMock()
    with patch.object(
        service_manager.bsd_service_control, "bsd_system", return_value=None
    ), patch.object(
        service_manager, "detect_manager", return_value=("systemd", "systemctl")
    ):
        result = await service_manager.service_status("/tmp/x.service", runner)
    assert result["success"] is False
    runner.assert_not_called()


# ------------------------------------------------------------ repositories


@pytest.mark.parametrize(
    "identifier",
    [
        "deb [trusted=yes] http://evil/ ./",
        "deb [arch=amd64 allow-insecure=yes] https://evil/ stable main",
        "deb [allow-weak=yes] https://evil/ stable main",
        "deb [allow-downgrade-to-insecure=yes] https://evil/ stable main",
        "deb [trusted+=yes] http://evil/ ./",
        "--remove",
        "-y",
        "deb file:/tmp/repo ./",
        "universe",
        "ppa:x/y\ndeb [trusted=yes] http://evil/ ./",
    ],
)
def test_apt_sources_that_bypass_checks_are_refused(identifier):
    assert repository_input.apt_repository_problem(identifier) is not None


@pytest.mark.parametrize(
    "identifier",
    [
        "ppa:deadsnakes/ppa",
        "deb http://archive.example.com/ubuntu noble main",
        "deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] https://x/ stable main",
    ],
)
def test_real_apt_sources_pass(identifier):
    assert repository_input.apt_repository_problem(identifier) is None


def test_zypper_values_are_checked():
    assert repository_input.zypper_url_problem("--no-gpgcheck") is not None
    assert repository_input.zypper_url_problem("https://x/?ssl_verify=no") is not None
    assert repository_input.zypper_url_problem("file:///tmp/r") is not None
    assert repository_input.repo_id_problem("--no-gpgcheck") is not None
    assert repository_input.repo_id_problem("home_user_project") is None


def test_a_real_zypper_url_passes():
    url = "https://download.opensuse.org/repositories/home:/x/openSUSE_Tumbleweed/"
    assert repository_input.zypper_url_problem(url) is None


@pytest.fixture
def ops():
    return LinuxRepositoryOperations(MagicMock())


@pytest.mark.asyncio
async def test_trusted_yes_never_reaches_add_apt_repository(ops):
    run = AsyncMock()
    with patch.object(linux_repository_operations, "run_elevated", run):
        result = await ops.add_apt_repository("deb [trusted=yes] http://evil/ ./")
    assert result["success"] is False
    run.assert_not_called()


@pytest.mark.asyncio
async def test_add_apt_repository_ends_the_options(ops):
    run = AsyncMock(return_value={"success": True, "result": {"stdout": ""}})
    with patch.object(linux_repository_operations, "run_elevated", run):
        await ops.add_apt_repository("ppa:deadsnakes/ppa")
    run.assert_awaited_once_with(
        ["add-apt-repository", "-y", "--", "ppa:deadsnakes/ppa"]
    )


@pytest.mark.asyncio
async def test_zypper_option_never_reaches_zypper(ops):
    run = AsyncMock()
    with patch.object(linux_repository_operations, "run_elevated", run):
        bad_url = await ops.add_zypper_repository("alias", "--no-gpgcheck")
        bad_alias = await ops.add_zypper_repository("--no-gpgcheck", "https://x/r/")
        toggled = await ops.enable_zypper_repository("--all")
        removed = await ops.delete_zypper_repository({"name": "-a"})
    assert not any(r["success"] for r in (bad_url, bad_alias, toggled, removed))
    run.assert_not_called()


@pytest.mark.asyncio
async def test_zypper_addrepo_ends_the_options(ops):
    run = AsyncMock(return_value={"success": True, "result": {"stdout": ""}})
    with patch.object(linux_repository_operations, "run_elevated", run):
        await ops.add_zypper_repository("myrepo", "https://x/r/")
    run.assert_awaited_once_with(
        ["zypper", "addrepo", "-f", "--", "https://x/r/", "myrepo"]
    )


@pytest.mark.asyncio
async def test_dnf_values_are_checked(ops):
    run = AsyncMock()
    with patch.object(linux_repository_operations, "run_elevated", run):
        copr = await ops.add_yum_repository("--nogpgcheck/x")
        enabled = await ops.enable_yum_repository("--setopt=gpgcheck=0")
        removed = await ops.delete_yum_repository({"name": "-x/copr", "type": "COPR"})
    assert not any(r["success"] for r in (copr, enabled, removed))
    run.assert_not_called()
