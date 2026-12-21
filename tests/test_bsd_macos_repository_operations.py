#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Tests for BSDMacOSRepositoryOperations class.
"""

# pylint: disable=redefined-outer-name,protected-access

from unittest.mock import AsyncMock, MagicMock, mock_open, patch
from urllib.parse import urlparse

import pytest

from src.sysmanage_agent.operations import bsd_macos_repository_operations as brew_ops
from src.sysmanage_agent.operations.bsd_macos_repository_operations import (
    BSDMacOSRepositoryOperations,
    brew_command,
)

_WRITE_ROOT_FILE = "src.sysmanage_agent.operations.bsd_repository_changes.repository_files.write_root_file"
_SIGNED = {
    "signature_type": "pubkey",
    "signature_path": "/usr/local/etc/ssl/myrepo.pub",
}
_READ_TEXT = (
    "src.sysmanage_agent.operations.bsd_repository_changes.repository_files.read_text"
)


@pytest.fixture
def mock_agent():
    """Create a mock agent instance."""
    agent = MagicMock()
    agent.system_ops = MagicMock()
    agent.system_ops.execute_shell_command = AsyncMock()
    return agent


@pytest.fixture
def bsd_macos_ops(mock_agent):
    """Create a BSDMacOSRepositoryOperations instance."""
    return BSDMacOSRepositoryOperations(mock_agent)


class TestInit:
    """Test initialization."""

    def test_init(self, mock_agent):
        """Test initialization."""
        ops = BSDMacOSRepositoryOperations(mock_agent)
        assert ops.agent_instance == mock_agent
        assert ops.logger is not None


class TestHomebrewOperations:
    """Test Homebrew tap operations."""

    @pytest.fixture(autouse=True)
    def brew_installed(self, monkeypatch):
        monkeypatch.setattr(brew_ops, "brew_command", lambda: "/opt/homebrew/bin/brew")

    @pytest.mark.asyncio
    async def test_list_homebrew_taps(self, bsd_macos_ops, mock_agent):
        """Test listing Homebrew taps."""
        mock_agent.system_ops.execute_shell_command.side_effect = [
            {
                "success": True,
                "result": {
                    "stdout": "user/tap1\nuser/tap2\nhomebrew/core\n",
                    "stderr": "",
                },
            },
        ]
        repos = await bsd_macos_ops.list_homebrew_taps()
        assert len(repos) == 2
        assert repos[0]["name"] == "user/tap1"
        assert repos[0]["type"] == "Homebrew Tap"
        assert repos[1]["name"] == "user/tap2"

    @pytest.mark.asyncio
    async def test_list_homebrew_taps_not_installed(
        self, bsd_macos_ops, mock_agent, monkeypatch
    ):
        """Test listing Homebrew taps when brew is not installed."""
        monkeypatch.setattr(brew_ops, "brew_command", lambda: None)
        mock_agent.system_ops.execute_shell_command.return_value = {
            "success": False,
            "result": {"stdout": "", "stderr": "brew not found"},
        }
        repos = await bsd_macos_ops.list_homebrew_taps()
        assert len(repos) == 0

    @pytest.mark.asyncio
    async def test_list_homebrew_taps_error(self, bsd_macos_ops, mock_agent):
        """Test error handling when listing Homebrew taps."""
        mock_agent.system_ops.execute_shell_command.side_effect = Exception(
            "Test error"
        )
        repos = await bsd_macos_ops.list_homebrew_taps()
        assert len(repos) == 0

    @pytest.mark.asyncio
    async def test_add_homebrew_tap(self, bsd_macos_ops, mock_agent):
        """Test adding Homebrew tap."""
        mock_agent.system_ops.execute_shell_command.return_value = {
            "success": True,
            "result": {"stdout": "Tap added", "stderr": ""},
        }
        result = await bsd_macos_ops.add_homebrew_tap("user/tap")
        assert result["success"] is True
        assert "successfully" in result["result"]

    @pytest.mark.asyncio
    async def test_add_homebrew_tap_invalid_format(self, bsd_macos_ops):
        """Test adding Homebrew tap with invalid format."""
        result = await bsd_macos_ops.add_homebrew_tap("invalid-tap")
        assert result["success"] is False
        assert "Invalid tap format" in result["error"]

    @pytest.mark.asyncio
    async def test_add_homebrew_tap_failure(self, bsd_macos_ops, mock_agent):
        """Test adding Homebrew tap failure."""
        mock_agent.system_ops.execute_shell_command.return_value = {
            "success": False,
            "result": {"stdout": "", "stderr": "Error adding tap"},
        }
        result = await bsd_macos_ops.add_homebrew_tap("user/tap")
        assert result["success"] is False
        assert "Failed to add tap" in result["error"]

    @pytest.mark.asyncio
    async def test_add_homebrew_tap_error(self, bsd_macos_ops, mock_agent):
        """Test error handling when adding Homebrew tap."""
        mock_agent.system_ops.execute_shell_command.side_effect = Exception(
            "Test error"
        )
        result = await bsd_macos_ops.add_homebrew_tap("user/tap")
        assert result["success"] is False
        assert "Test error" in result["error"]

    @pytest.mark.asyncio
    async def test_taps_run_the_resolved_brew_not_path_brew(
        self, bsd_macos_ops, mock_agent, monkeypatch
    ):
        """macbookair 2026-10-28: a privileged agent's PATH had no
        /opt/homebrew/bin, so "which brew" said Homebrew was not installed."""
        monkeypatch.setattr(
            brew_ops, "brew_command", lambda: "sudo -u alice /opt/homebrew/bin/brew"
        )
        mock_agent.system_ops.execute_shell_command.return_value = {
            "success": True,
            "result": {"stdout": "user/tap1\n", "stderr": ""},
        }
        assert len(await bsd_macos_ops.list_homebrew_taps()) == 1
        await bsd_macos_ops.add_homebrew_tap("user/tap")
        commands = [
            c.args[0]["command"]
            for c in mock_agent.system_ops.execute_shell_command.call_args_list
        ]
        assert commands == [
            "sudo -u alice /opt/homebrew/bin/brew tap",
            "sudo -u alice /opt/homebrew/bin/brew tap user/tap",
        ]


class TestBrewCommand:
    """Where Homebrew is, and who runs it."""

    def test_known_paths_win_over_path(self):
        found = brew_command(
            exists=lambda p: p == "/opt/homebrew/bin/brew",
            which=lambda name: "/somewhere/else/brew",
            euid=lambda: 501,
        )
        assert found == "/opt/homebrew/bin/brew"

    def test_path_is_the_fallback_and_none_when_absent(self):
        assert (
            brew_command(
                exists=lambda p: False, which=lambda n: "/x/brew", euid=lambda: 501
            )
            == "/x/brew"
        )
        assert brew_command(exists=lambda p: False, which=lambda n: None) is None

    def test_root_runs_brew_as_its_owner(self, monkeypatch):
        if brew_ops.pwd is None:
            pytest.skip("no pwd module")
        owner = MagicMock(pw_name="alice")
        monkeypatch.setattr(brew_ops.pwd, "getpwuid", lambda uid: owner)
        found = brew_command(
            exists=lambda p: p == "/opt/homebrew/bin/brew",
            which=lambda n: None,
            euid=lambda: 0,
            stat=lambda p: MagicMock(st_uid=501),
        )
        assert found == "sudo -u alice /opt/homebrew/bin/brew"

    def test_root_owned_brew_runs_directly(self, monkeypatch):
        if brew_ops.pwd is None:
            pytest.skip("no pwd module")
        monkeypatch.setattr(
            brew_ops.pwd, "getpwuid", lambda uid: MagicMock(pw_name="root")
        )
        found = brew_command(
            exists=lambda p: p == "/usr/local/bin/brew",
            which=lambda n: None,
            euid=lambda: 0,
            stat=lambda p: MagicMock(st_uid=0),
        )
        assert found == "/usr/local/bin/brew"


def test_the_module_imports_without_geteuid(monkeypatch):
    """Windows has no os.geteuid; a default argument of os.geteuid broke the
    import of every agent module on Windows CI (2026-10-28)."""
    import importlib  # pylint: disable=import-outside-toplevel

    monkeypatch.delattr(brew_ops.os, "geteuid", raising=False)
    reloaded = importlib.reload(brew_ops)
    try:
        assert (
            reloaded.brew_command(exists=lambda p: p == "/usr/local/bin/brew")
            == "/usr/local/bin/brew"
        )
    finally:
        monkeypatch.undo()
        importlib.reload(brew_ops)


class TestFreeBSDOperations:
    """Test FreeBSD pkg repository operations."""

    @pytest.mark.asyncio
    async def test_list_freebsd_repositories(self, bsd_macos_ops):
        """Test listing FreeBSD repositories."""
        repo_url = "http://pkg.freebsd.org/FreeBSD:13:amd64/latest"
        repo_content = f'myrepo: {{\n  url: "{repo_url}",\n  enabled: yes\n}}\n'
        with (
            patch("os.path.exists", return_value=True),
            patch("os.listdir", return_value=["myrepo.conf"]),
            patch("builtins.open", mock_open(read_data=repo_content)),
        ):
            repos = await bsd_macos_ops.list_freebsd_repositories()
            assert len(repos) == 1
            assert repos[0]["name"] == "myrepo"
            assert repos[0]["type"] == "FreeBSD pkg"
            assert repos[0]["enabled"] is True
            # Properly parse URL to verify hostname
            parsed = urlparse(repos[0]["url"])
            assert parsed.hostname == "pkg.freebsd.org"

    @pytest.mark.asyncio
    async def test_list_freebsd_repositories_disabled(self, bsd_macos_ops):
        """Test listing disabled FreeBSD repositories."""
        repo_content = 'myrepo: {\n  url: "http://example.com/",\n  enabled: no\n}\n'
        with (
            patch("os.path.exists", return_value=True),
            patch("os.listdir", return_value=["myrepo.conf"]),
            patch("builtins.open", mock_open(read_data=repo_content)),
        ):
            repos = await bsd_macos_ops.list_freebsd_repositories()
            assert len(repos) == 1
            assert repos[0]["enabled"] is False

    @pytest.mark.asyncio
    async def test_list_freebsd_repositories_no_dir(self, bsd_macos_ops):
        """Test listing FreeBSD repositories when directory doesn't exist."""
        with patch("os.path.exists", return_value=False):
            repos = await bsd_macos_ops.list_freebsd_repositories()
            assert len(repos) == 0

    @pytest.mark.asyncio
    async def test_list_freebsd_repositories_error(self, bsd_macos_ops):
        """Test error handling when listing FreeBSD repositories."""
        with patch("os.path.exists", side_effect=Exception("Test error")):
            repos = await bsd_macos_ops.list_freebsd_repositories()
            assert len(repos) == 0

    @pytest.mark.asyncio
    async def test_add_freebsd_repository(self, bsd_macos_ops, mock_agent):
        """The .conf goes in as root (write_root_file), then pkg update."""
        mock_agent.system_ops.execute_shell_command.return_value = {
            "success": True,
            "result": {"stdout": "Updated", "stderr": ""},
        }
        with patch(_WRITE_ROOT_FILE, return_value=None) as write:
            result = await bsd_macos_ops.add_freebsd_repository(
                "myrepo", "https://pkg.example.org/", _SIGNED
            )
        assert result["success"] is True
        assert "successfully" in result["result"]
        path, content, system = write.call_args[0]
        assert path == "/usr/local/etc/pkg/repos/myrepo.conf"
        assert 'url: "https://pkg.example.org/"' in content
        assert 'signature_type: "pubkey"' in content
        assert system == "FreeBSD"

    @pytest.mark.asyncio
    async def test_add_freebsd_repository_no_url(self, bsd_macos_ops):
        """Test adding FreeBSD repository without URL."""
        result = await bsd_macos_ops.add_freebsd_repository("myrepo", "")
        assert result["success"] is False
        assert "required" in result["error"]

    @pytest.mark.asyncio
    async def test_add_freebsd_repository_error(self, bsd_macos_ops):
        """The install step's error is the answer."""
        with patch(_WRITE_ROOT_FILE, return_value="Permission denied"):
            result = await bsd_macos_ops.add_freebsd_repository(
                "myrepo", "https://pkg.example.org/", _SIGNED
            )
        assert result["success"] is False
        assert "Permission denied" in result["error"]

    @pytest.mark.asyncio
    async def test_add_freebsd_repository_rejects_odd_names(self, bsd_macos_ops):
        result = await bsd_macos_ops.add_freebsd_repository(
            "../etc/evil", "https://pkg.example.org/", _SIGNED
        )
        assert result["success"] is False


class TestNetBSDOperations:
    """NetBSD: pkgin's repositories.conf (GAP-A15)."""

    @pytest.mark.asyncio
    async def test_list_netbsd_repositories_no_file(self, bsd_macos_ops):
        with patch(_READ_TEXT, return_value=""):
            assert await bsd_macos_ops.list_netbsd_repositories() == []

    @pytest.mark.asyncio
    async def test_list_netbsd_repositories_error(self, bsd_macos_ops):
        with patch(_READ_TEXT, side_effect=OSError("Test error")):
            assert await bsd_macos_ops.list_netbsd_repositories() == []

    @pytest.mark.asyncio
    async def test_add_netbsd_repository(self, bsd_macos_ops):
        with (
            patch(_READ_TEXT, return_value="https://cdn.netbsd.org/x/All\n"),
            patch(_WRITE_ROOT_FILE, return_value=None) as write,
        ):
            result = await bsd_macos_ops.add_netbsd_repository(
                "mine", "https://pkg.example.com/All"
            )
        assert result["success"] is True
        assert write.call_args[0][1] == (
            "https://cdn.netbsd.org/x/All\nhttps://pkg.example.com/All\n"
        )

    @pytest.mark.asyncio
    async def test_add_netbsd_repository_no_url(self, bsd_macos_ops):
        with patch(_READ_TEXT, return_value=""):
            result = await bsd_macos_ops.add_netbsd_repository("wip", "")
        assert result["success"] is False
        assert "required" in result["error"]

    @pytest.mark.asyncio
    async def test_add_netbsd_repository_exists(self, bsd_macos_ops):
        with patch(_READ_TEXT, return_value="https://pkg.example.com/All\n"):
            result = await bsd_macos_ops.add_netbsd_repository(
                "x", "https://pkg.example.com/All"
            )
        assert result["success"] is False
        assert "already exists" in result["error"]

    @pytest.mark.asyncio
    async def test_add_netbsd_repository_failure(self, bsd_macos_ops):
        with (
            patch(_READ_TEXT, return_value=""),
            patch(_WRITE_ROOT_FILE, return_value="sudo: a password is required"),
        ):
            result = await bsd_macos_ops.add_netbsd_repository(
                "x", "https://pkg.example.com/All"
            )
        assert result["success"] is False
        assert "password" in result["error"]
