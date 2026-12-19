# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 parity, packages: the FreeBSD pkg calls match their sudoers
rules argument for argument (A5 / A6), and deb822 APT sources are really
enabled and disabled (A13)."""

import subprocess
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges as ap
from src.sysmanage_agent.operations import linux_repository_operations as lro
from tests.agent_run_policy import refusal
from tests.sudoers_rules import allows

# --- A5 / A6: FreeBSD pkg through sudo -------------------------------------


def _freebsd_calls():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector

    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    detector = BSDUpdateDetector.__new__(BSDUpdateDetector)
    detector.available_updates = []
    results = {"updated_packages": [], "failed_packages": []}
    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch(
        "src.sysmanage_agent.core.agent_privileges.shutil.which",
        return_value="/usr/local/bin/sudo",
    ), patch("subprocess.run", fake_run), patch.object(
        ap.platform, "system", return_value="FreeBSD"
    ):
        detector._detect_pkg_updates()  # pylint: disable=protected-access
        detector._apply_pkg_updates(  # pylint: disable=protected-access
            [{"package_name": "curl"}, {"package_name": "py311-pip"}], results
        )
    return [argv[2:] for argv in seen if argv[:2] == ["sudo", "-n"]]


def test_the_freebsd_scan_and_apply_are_both_elevated():
    elevated = _freebsd_calls()
    assert ["pkg", "update", "-q"] in elevated
    assert ["pkg", "upgrade", "-y", "curl", "py311-pip"] in elevated


def test_the_freebsd_sudoers_allows_exactly_those_arguments():
    """pkg goes through the root helper's run, by name only (28.3)."""
    for argv in _freebsd_calls():
        assert refusal(argv, "FreeBSD") is None, argv
        assert not allows("freebsd", argv), argv  # never sudo pkg directly


def test_the_helper_refuses_a_form_it_does_not_name():
    assert refusal(["pkg", "update"], "FreeBSD") is None
    assert refusal(["pkg", "-o", "PKG_DBDIR=/tmp", "update"], "FreeBSD")
    assert refusal(["pkg", "install", "-y", "/tmp/evil.pkg"], "FreeBSD")


# --- A13: deb822 enable / disable --------------------------------------------

UBUNTU_SOURCES = """\
# Ubuntu sources have moved to deb822.
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: noble noble-updates
Components: main restricted
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: noble-security
Components: main
"""


def test_disabling_marks_every_stanza():
    text = lro.set_deb822_enabled(UBUNTU_SOURCES, False)
    assert text.count("Enabled: no") == 2
    assert text.splitlines()[1] == "Enabled: no"
    assert text.endswith("Components: main\n")
    entries = lro.LinuxRepositoryOperations(
        None
    )._parse_deb822_sources_file(  # pylint: disable=protected-access
        text, "/etc/apt/sources.list.d/ubuntu.sources"
    )
    assert [entry["enabled"] for entry in entries] == [False, False]


def test_enabling_removes_the_field_whatever_its_case():
    disabled = UBUNTU_SOURCES.replace(
        "Types: deb\nURIs: http://s", "enabled: No\nTypes: deb\nURIs: http://s"
    )
    text = lro.set_deb822_enabled(disabled, True)
    assert "nabled" not in text
    assert (
        lro.set_deb822_enabled(lro.set_deb822_enabled(UBUNTU_SOURCES, False), True)
        == UBUNTU_SOURCES
    )


def test_disabling_twice_changes_nothing_more():
    once = lro.set_deb822_enabled(UBUNTU_SOURCES, False)
    assert lro.set_deb822_enabled(once, False) == once


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [True, False])
async def test_a_sources_file_is_rewritten_through_the_runner(tmp_path, enabled):
    path = tmp_path / "vendor.sources"
    start = (
        UBUNTU_SOURCES if not enabled else lro.set_deb822_enabled(UBUNTU_SOURCES, False)
    )
    path.write_text(start, encoding="utf-8")
    agent = MagicMock()
    agent.system_ops.execute_shell_command = AsyncMock()
    ops = lro.LinuxRepositoryOperations(agent)
    with patch.object(
        lro.repository_files, "write_root_file", return_value=None
    ) as write:
        call = ops.enable_apt_repository if enabled else ops.disable_apt_repository
        result = await call(str(path))
    assert result["success"] is True
    written = write.call_args.args[1]
    assert ("Enabled: no" in written) is (not enabled)
    agent.system_ops.execute_shell_command.assert_not_called()


@pytest.mark.asyncio
async def test_a_failed_write_is_reported_not_success(tmp_path):
    path = tmp_path / "vendor.sources"
    path.write_text(UBUNTU_SOURCES, encoding="utf-8")
    ops = lro.LinuxRepositoryOperations(MagicMock())
    with patch.object(lro.repository_files, "write_root_file", return_value="denied"):
        result = await ops.disable_apt_repository(str(path))
    assert result == {"success": False, "error": "denied"}


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled, start, expected", [
    (False, "deb http://x y main\n# deb-src http://x y main\n",
     "# deb http://x y main\n# deb-src http://x y main\n"),
    (True, "#deb http://x y main\n# deb http://z y main\n",
     "deb http://x y main\ndeb http://z y main\n"),
])  # fmt: skip
async def test_a_list_file_is_toggled_as_sed_did_without_sed(tmp_path, enabled, start,
                                                            expected):  # fmt: skip
    """No sed through sudo since 28.24: the lines are (un)commented here
    and the file is replaced as root (repository_files)."""
    path = tmp_path / "odd name.list"
    path.write_text(start, encoding="utf-8")
    agent = MagicMock()
    agent.system_ops.execute_shell_command = AsyncMock()
    ops = lro.LinuxRepositoryOperations(agent)
    with patch.object(
        lro.repository_files, "write_root_file", return_value=None
    ) as write:
        call = ops.enable_apt_repository if enabled else ops.disable_apt_repository
        result = await call(str(path))
    assert result["success"] is True
    assert write.call_args.args == (str(path), expected)
    agent.system_ops.execute_shell_command.assert_not_called()
