# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A pending restart is reported on Windows, macOS and the BSDs (2026-12-13).

Until then only Linux said so: Windows and macOS read an update list that
was always empty, and the BSDs were hard-coded to "no".  x13s showed no
restart while dozens of file replacements waited for one.
"""

import os
import sys
import time
import types
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import reboot_state
from src.sysmanage_agent.collection.update_detection_base import UpdateDetectorBase


def _winreg(keys=(), renames=None):
    """A stand-in for winreg with these keys present."""

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    def open_key(_root, path):
        if path in keys or (path.endswith("Session Manager") and renames is not None):
            return Key()
        raise OSError(path)

    def query(_key, name):
        if name == "PendingFileRenameOperations" and renames is not None:
            return renames, 7
        raise OSError(name)

    return types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(), OpenKey=open_key, CloseKey=lambda _k: None,
        QueryValueEx=query,
    )  # fmt: skip


CBS = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
)
WU = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"


@pytest.mark.parametrize("key", [CBS, WU])
def test_windows_updates_waiting_for_a_restart(key):
    with patch.dict(sys.modules, {"winreg": _winreg(keys=(key,))}):
        reason = reboot_state.pending_reason("Windows")
    assert reason == "Installed Windows updates are waiting for a restart"


def test_windows_files_waiting_to_be_replaced():
    with patch.dict(sys.modules, {"winreg": _winreg(renames=[r"\??\C:\x.rbf", ""])}):
        reason = reboot_state.pending_reason("Windows")
    assert reason == "Files are waiting to be replaced at the next restart"


def test_windows_with_nothing_pending():
    with patch.dict(sys.modules, {"winreg": _winreg(renames=["", ""])}):
        assert reboot_state.pending_reason("Windows") is None


def _staged_index(tmp_path, monkeypatch, products):
    import plistlib

    index = tmp_path / "index.plist"
    index.write_bytes(plistlib.dumps({"InstallAtLogout": [], "ProductPaths": products}))
    monkeypatch.setattr(reboot_state, "MACOS_STAGED_INDEX", str(index))


def test_macos_restart_waits_once_the_update_is_staged(tmp_path, monkeypatch):
    _staged_index(tmp_path, monkeypatch, {"062-12345": "062-12345/x.pkg"})
    reboot_state.remember_macos_restarts(
        [{"package_name": "macOS Sequoia 15.8.4", "requires_reboot": True},
         {"package_name": "Safari", "requires_reboot": False}]  # fmt: skip
    )
    try:
        assert reboot_state.pending_reason("Darwin") == (
            "An update that needs a restart is waiting: macOS Sequoia 15.8.4"
        )
    finally:
        reboot_state.remember_macos_restarts([])
    assert reboot_state.pending_reason("Darwin") is None


def test_macos_an_update_only_on_offer_is_no_pending_restart(tmp_path, monkeypatch):
    # macbookair, 2026-12-20: 15.8.4 installed and restarted, nothing staged.
    _staged_index(tmp_path, monkeypatch, {})
    reboot_state.remember_macos_restarts(
        [{"package_name": "macOS Sequoia 15.8.5", "requires_reboot": True}]
    )
    try:
        assert reboot_state.pending_reason("Darwin") is None
    finally:
        reboot_state.remember_macos_restarts([])


def test_macos_a_major_upgrade_is_never_a_pending_restart(tmp_path, monkeypatch):
    # macbookair, 2026-12-20: "macOS 27.3" offered to a Sequoia host.
    _staged_index(tmp_path, monkeypatch, {"MSU_UPDATE_26C62": "x"})
    reboot_state.remember_macos_restarts(
        [{"package_name": "macOS 27.3", "requires_reboot": True,
          "package_manager": "macos-upgrade"}]  # fmt: skip
    )
    try:
        assert reboot_state.pending_reason("Darwin") is None
    finally:
        reboot_state.remember_macos_restarts([])


@pytest.mark.parametrize("content", [b"", b"not a plist", None])
def test_macos_an_unreadable_index_is_no_pending_restart(
    tmp_path, monkeypatch, content
):
    index = tmp_path / "index.plist"
    if content is not None:
        index.write_bytes(content)
    monkeypatch.setattr(reboot_state, "MACOS_STAGED_INDEX", str(index))
    reboot_state.remember_macos_restarts(
        [{"package_name": "macOS Sequoia 15.8.5", "requires_reboot": True}]
    )
    try:
        assert reboot_state.pending_reason("Darwin") is None
    finally:
        reboot_state.remember_macos_restarts([])


def test_freebsd_installed_kernel_is_not_the_running_one():
    with patch.object(
        reboot_state, "_run", return_value="15.0-RELEASE-p2"
    ), patch.object(reboot_state.platform, "release", return_value="15.0-RELEASE-p1"):
        reason = reboot_state.pending_reason("FreeBSD")
    assert reason == "Kernel 15.0-RELEASE-p2 is installed; 15.0-RELEASE-p1 is running"


def test_freebsd_same_kernel_needs_nothing():
    with patch.object(reboot_state, "_run", return_value="15.0-RELEASE"), patch.object(
        reboot_state.platform, "release", return_value="15.0-RELEASE"
    ):
        assert reboot_state.pending_reason("FreeBSD") is None


def _bsd(monkeypatch, tmp_path, booted):
    monkeypatch.setattr(reboot_state, "BSD_UPGRADE", str(tmp_path / "bsd.upgrade"))
    monkeypatch.setattr(reboot_state, "SYSPATCH_DIR", str(tmp_path / "syspatch"))
    monkeypatch.setattr(reboot_state, "NETBSD_KERNEL", str(tmp_path / "netbsd"))
    monkeypatch.setattr(reboot_state, "boot_time", lambda: booted)


def test_openbsd_syspatch_after_boot(monkeypatch, tmp_path):
    _bsd(monkeypatch, tmp_path, booted=time.time() - 3600)
    (tmp_path / "syspatch" / "80-001_kernel").mkdir(parents=True)
    assert reboot_state.pending_reason("OpenBSD") == (
        "A system patch was installed after the last restart"
    )


def test_openbsd_patches_from_before_boot_need_nothing(monkeypatch, tmp_path):
    _bsd(monkeypatch, tmp_path, booted=time.time() + 3600)
    (tmp_path / "syspatch" / "80-001_kernel").mkdir(parents=True)
    assert reboot_state.pending_reason("OpenBSD") is None


def test_openbsd_staged_upgrade(monkeypatch, tmp_path):
    _bsd(monkeypatch, tmp_path, booted=time.time())
    (tmp_path / "bsd.upgrade").write_text("", encoding="utf-8")
    assert (
        reboot_state.pending_reason("OpenBSD") == "An upgrade is waiting for a restart"
    )


def test_netbsd_kernel_replaced_after_boot(monkeypatch, tmp_path):
    _bsd(monkeypatch, tmp_path, booted=time.time() - 3600)
    (tmp_path / "netbsd").write_text("", encoding="utf-8")
    assert reboot_state.pending_reason("NetBSD") == (
        "A new kernel was installed after the last restart"
    )
    os.utime(tmp_path / "netbsd", (time.time() - 7200, time.time() - 7200))
    assert reboot_state.pending_reason("NetBSD") is None


@pytest.mark.parametrize(
    "text, expected",
    [("{ sec = 1765632000, usec = 12 } Sun Dec 13", 1765632000.0),
     ("1765632000", 1765632000.0), ("", None)],  # fmt: skip
)
def test_boot_time_from_each_bsds_sysctl(text, expected):
    with patch.object(reboot_state, "_run", return_value=text):
        assert reboot_state.boot_time() == expected


def test_a_failing_check_never_raises():
    with patch.dict(
        reboot_state._CHECKS, {"netbsd": lambda: 1 / 0}
    ):  # pylint: disable=protected-access
        assert reboot_state.pending_reason("NetBSD") is None


def test_the_detector_asks_reboot_state_outside_linux():
    detector = UpdateDetectorBase.__new__(UpdateDetectorBase)
    detector.platform = "windows"
    detector.available_updates = []
    with patch.object(reboot_state, "pending_reason", return_value="x") as asked:
        assert detector.check_reboot_required() is True
    asked.assert_called_once_with("windows")
