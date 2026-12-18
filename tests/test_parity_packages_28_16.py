# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 area A: distro families, uninstall with every manager,
update_system, Alpine / NetBSD installs and catalog, Alpine kernels."""

# pylint: disable=protected-access

import subprocess  # nosec B404
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import distro_family, kernel_state
from src.sysmanage_agent.collection.package_collector_linux import (
    LinuxPackageCollector,
)
from src.sysmanage_agent.collection.update_detection import UpdateDetector
from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector
from src.sysmanage_agent.collection.update_detection_linux import LinuxUpdateDetector
from src.sysmanage_agent.operations import package_uninstall, system_update

_UNINSTALL = "src.sysmanage_agent.operations.package_uninstall"


# ------------------------------------------------------------ distro_family


@pytest.mark.parametrize(
    "distro_id, id_like, family",
    [
        ("ubuntu", "debian", "debian"),
        ("linuxmint", "ubuntu debian", "debian"),
        ("ol", "fedora", "rhel"),
        ("amzn", "fedora", "rhel"),
        ("rocky", "rhel centos fedora", "rhel"),
        ("fedora", "", "rhel"),
        ("sles", "suse", "suse"),
        ("opensuse-leap", "suse opensuse", "suse"),
        ("opensuse-slowroll", "", "suse"),
        ("alpine", "", "alpine"),
        ("endeavouros", "arch", "arch"),
        ("somethingnew", "rhel fedora", "rhel"),
        ("gentoo", "", None),
        ("", "", None),
    ],
)
def test_family_of(distro_id, id_like, family):
    assert distro_family.family_of(distro_id, id_like) == family


def test_read_os_release_parses_quotes_and_comments(tmp_path):
    release = tmp_path / "os-release"
    release.write_text("# comment\nID=\"sles\"\nID_LIKE='suse'\nVERSION_ID=15.6\n")
    info = distro_family.read_os_release((str(tmp_path / "missing"), str(release)))
    assert info == {"ID": "sles", "ID_LIKE": "suse", "VERSION_ID": "15.6"}
    assert distro_family.family(info) == "suse"
    assert distro_family.read_os_release((str(tmp_path / "none"),)) == {}


def test_system_updates_classified_for_amazon_and_sles():
    """GAP-A32: amzn / sles reach the RHEL / SUSE system-update detectors."""
    detector = LinuxUpdateDetector()
    for family, method in (
        ("rhel", "_detect_redhat_system_updates"),
        ("suse", "_detect_suse_system_updates"),
    ):
        with (
            patch.object(distro_family, "family", return_value=family),
            patch.object(detector, method) as called,
        ):
            detector._detect_linux_system_updates()
        called.assert_called_once()


# -------------------------------------------------------- package_uninstall


@pytest.mark.parametrize(
    "manager, system, expected",
    [
        ("dnf", "Linux", [["dnf", "remove", "-y", "--", "a", "b"]]),
        ("yum", "Linux", [["yum", "remove", "-y", "--", "a", "b"]]),
        (
            "zypper",
            "Linux",
            [["zypper", "--non-interactive", "remove", "--", "a", "b"]],
        ),
        ("apk", "Linux", [["apk", "del", "--", "a", "b"]]),
        ("pacman", "Linux", [["pacman", "-R", "--noconfirm", "--", "a", "b"]]),
        ("snap", "Linux", [["snap", "remove", "a", "b"]]),
        ("flatpak", "Linux", [["flatpak", "uninstall", "-y", "a", "b"]]),
        ("pkg", "FreeBSD", [["pkg", "delete", "-y", "--", "a", "b"]]),
        ("pkg", "OpenBSD", [["pkg_delete", "a", "b"]]),
        ("pkg_add", "OpenBSD", [["pkg_delete", "a", "b"]]),
        ("pkgin", "NetBSD", [["pkgin", "-y", "remove", "a", "b"]]),
        ("pkg", "NetBSD", [["pkgin", "-y", "remove", "a", "b"]]),
        ("pkg_delete", "NetBSD", [["pkg_delete", "a", "b"]]),
        ("chocolatey", "Windows", [["choco", "uninstall", "a", "b", "-y"]]),
        ("pkg", "Linux", None),
        ("nonsense", "Linux", None),
    ],
)
def test_removal_commands(manager, system, expected):
    assert package_uninstall.removal_commands(manager, ["a", "b"], system) == expected


def test_winget_removes_one_id_at_a_time():
    commands = package_uninstall.removal_commands("winget", ["A.B", "C.D"], "Windows")
    assert [c[3] for c in commands] == ["A.B", "C.D"]
    assert all(c[:2] == ["winget", "uninstall"] and "--exact" in c for c in commands)


def test_brew_runs_as_the_homebrew_owner():
    with patch(
        "src.sysmanage_agent.operations.bsd_macos_repository_operations.brew_command",
        return_value="sudo -u bryan /opt/homebrew/bin/brew",
    ):
        commands = package_uninstall.removal_commands("homebrew", ["wget"], "Darwin")
    assert commands == [
        ["sudo", "-u", "bryan", "/opt/homebrew/bin/brew", "uninstall", "wget"]
    ]
    with patch(
        "src.sysmanage_agent.operations.bsd_macos_repository_operations.brew_command",
        return_value=None,
    ):
        assert package_uninstall.removal_commands("brew", ["wget"], "Darwin") is None


def test_uninstall_runs_elevated_and_reports():
    done = subprocess.CompletedProcess([], 0, stdout="removed", stderr="")
    with (
        patch(
            f"{_UNINSTALL}.elevate", side_effect=lambda argv, _s: ["sudo", "-n", *argv]
        ),
        patch(f"{_UNINSTALL}.subprocess.run", return_value=done) as run,
    ):
        result = package_uninstall.uninstall("dnf", ["htop"], "Linux")
    assert result["success"] is True
    assert run.call_args[0][0] == ["sudo", "-n", "dnf", "remove", "-y", "--", "htop"]


def test_uninstall_failure_timeout_and_unknown():
    failed = subprocess.CompletedProcess([], 1, stdout="", stderr="no such package")
    with patch(f"{_UNINSTALL}.subprocess.run", return_value=failed):
        result = package_uninstall.uninstall("apk", ["nope"], "Linux")
    assert result["success"] is False and "no such package" in result["error"]
    with patch(
        f"{_UNINSTALL}.subprocess.run",
        side_effect=subprocess.TimeoutExpired(["x"], 600),
    ):
        assert package_uninstall.uninstall("apk", ["x"], "Linux")["success"] is False
    with patch(f"{_UNINSTALL}.subprocess.run", side_effect=OSError("gone")):
        assert package_uninstall.uninstall("apk", ["x"], "Linux")["error"] == "gone"
    assert package_uninstall.uninstall("pkg", ["x"], "Linux")["success"] is False


# ------------------------------------------------------------ system_update


def test_routine_updates_skip_holds_releases_and_firmware():
    assert system_update.routine({"package_name": "a", "package_manager": "apt"})
    for update in (
        {"package_name": "a", "package_manager": "apt", "held": True},
        {"package_name": "a", "package_manager": "apt", "is_release_upgrade": True},
        {"package_name": "a", "package_manager": "openbsd-upgrade"},
        {"package_name": "a", "package_manager": "fedora_release"},
        {"package_name": "a", "package_manager": "fwupd"},
        {"package_name": "", "package_manager": "apt"},
        {"package_name": "a"},
    ):
        assert not system_update.routine(update)


@pytest.mark.asyncio
async def test_update_system_reports_apply_refusal():
    agent = Mock()
    agent.apply_updates = AsyncMock(return_value={"success": False, "error": "busy"})
    result = await system_update.update_system(
        agent,
        lambda: {
            "available_updates": [{"package_name": "a", "package_manager": "dnf"}]
        },
    )
    assert result == {"success": False, "error": "busy"}


# ---------------------------------------------------- Alpine / NetBSD installs


def _detector(platform_name):
    detector = UpdateDetector.__new__(UpdateDetector)
    detector.platform = platform_name
    detector.detector = None
    return detector


def test_best_manager_alpine_and_netbsd():
    alpine = _detector("linux")
    with patch.object(alpine, "_command_exists", side_effect=lambda c: c == "apk"):
        assert alpine._detect_best_package_manager() == "apk"
    netbsd = _detector("netbsd")
    with patch.object(netbsd, "_command_exists", side_effect=lambda c: c == "pkgin"):
        assert netbsd._detect_best_package_manager() == "pkgin"
    with patch.object(netbsd, "_command_exists", return_value=False):
        assert netbsd._detect_best_package_manager() == "pkg_add"
    with patch.object(_detector("freebsd"), "_command_exists", return_value=True):
        assert _detector("freebsd")._detect_best_package_manager() == "pkg"


def test_install_with_apk():
    detector = LinuxUpdateDetector()
    done = subprocess.CompletedProcess([], 0, stdout="OK", stderr="")
    with patch("subprocess.run", return_value=done) as run:
        assert detector._install_with_apk("htop")["success"] is True
    assert run.call_args[0][0][-4:] == ["apk", "add", "--", "htop"]
    error = subprocess.CalledProcessError(1, ["apk"], output="", stderr="bad")
    with patch("subprocess.run", side_effect=error):
        assert "bad" in detector._install_with_apk("htop")["error"]
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["apk"], 300)):
        assert detector._install_with_apk("htop")["success"] is False


def test_netbsd_pkg_install_uses_pkgin_or_pkg_add():
    detector = BSDUpdateDetector()
    with (
        patch("platform.system", return_value="NetBSD"),
        patch("shutil.which", return_value="/usr/pkg/bin/pkgin"),
        patch.object(
            detector, "_install_with_pkgin", return_value={"success": True}
        ) as pkgin,
    ):
        assert detector._install_with_pkg("htop")["success"] is True
    pkgin.assert_called_once_with("htop")
    done = subprocess.CompletedProcess([], 0, stdout="ok", stderr="")
    with (
        patch("platform.system", return_value="NetBSD"),
        patch("shutil.which", return_value=None),
        patch("os.path.exists", return_value=False),
        patch("subprocess.run", return_value=done) as run,
    ):
        assert detector._install_with_pkg_add("htop")["success"] is True
    assert run.call_args[0][0][-2:] == ["pkg_add", "htop"]
    with (
        patch("platform.system", return_value="OpenBSD"),
        patch.object(
            detector, "_install_with_pkg", return_value={"success": True}
        ) as pkg,
    ):
        detector._install_with_pkg_add("htop")
    pkg.assert_called_once_with("htop")


def test_apk_catalog_parse():
    output = (
        "htop-3.3.0-r0 - Interactive process viewer\n"
        "py3-foo-bar-1.2_rc1-r3 - A library\n"
        "garbage line\n"
    )
    parsed = LinuxPackageCollector._parse_apk_output(output)
    assert parsed == [
        {
            "name": "htop",
            "version": "3.3.0-r0",
            "description": "Interactive process viewer",
        },
        {"name": "py3-foo-bar", "version": "1.2_rc1-r3", "description": "A library"},
    ]


def test_alpine_kernels_flag_a_reboot(tmp_path):
    """GAP-A24: Alpine's kernels are the /lib/modules directories."""
    marker = tmp_path / "alpine-release"
    marker.write_text("3.21.0\n")
    lib = tmp_path / "lib-modules"
    for release in ("6.6.58-0-lts", "6.6.60-0-lts"):
        (lib / release).mkdir(parents=True)
        (lib / release / "modules.dep").write_text("")
    installed = kernel_state.installed_releases(
        str(tmp_path / "boot"), str(tmp_path / "usr-lib"), str(marker), str(lib)
    )
    assert installed == ["6.6.60-0-lts", "6.6.58-0-lts"]
    with patch("platform.system", return_value="Linux"):
        assert kernel_state.newer_kernel("6.6.58-0-lts", installed) == "6.6.60-0-lts"
    # Not Alpine: the modules directories are not read.
    assert (
        kernel_state.installed_releases(
            str(tmp_path / "boot"),
            str(tmp_path / "usr-lib"),
            str(tmp_path / "absent"),
            str(lib),
        )
        == []
    )
