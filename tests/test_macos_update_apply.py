# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Applying updates on macOS (2026-11-23: the macOS detector had no
apply_updates at all, so every update applied to a Mac failed -- Homebrew's
too; MacPorts, Software Update items and App Store apps were never applied)."""

from types import SimpleNamespace
from unittest.mock import patch

from src.sysmanage_agent.collection import update_apply_batch
from src.sysmanage_agent.collection import update_detection_macos_apply as mac_apply
from src.sysmanage_agent.collection.update_detection_macos import MacOSUpdateDetector

MAS = """497799835 Xcode (15.0 -> 15.1)
1295203466 Microsoft Remote Desktop (10.9.3 -> 10.9.4)
"""


def test_the_mac_detector_can_apply_at_all():
    assert (
        MacOSUpdateDetector.apply_updates.__qualname__
        == "MacOSApplyMixin.apply_updates"
    )


def test_mas_outdated_is_parsed_with_the_app_id():
    found = mac_apply.parse_mas_outdated(MAS)
    assert [(u["package_name"], u["bundle_id"], u["current_version"], u["available_version"])
            for u in found] == [
        ("Xcode", "497799835", "15.0", "15.1"),
        ("Microsoft Remote Desktop", "1295203466", "10.9.3", "10.9.4"),
    ]  # fmt: skip


def _capture():
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    return calls, run


def test_each_manager_runs_its_own_command_as_root():
    calls, run = _capture()
    detector = MacOSUpdateDetector()
    with patch.object(mac_apply.os, "geteuid", return_value=0, create=True), \
            patch.object(update_apply_batch.subprocess, "run", side_effect=run):  # fmt: skip
        result = detector.apply_updates(packages=[
            {"package_name": "Safari", "package_manager": "mac_app_store",
             "bundle_id": "Safari18.1VenturaAuto-18.1"},
            {"package_name": "curl", "package_manager": "macports"},
            {"package_name": "Xcode", "package_manager": "mas", "bundle_id": "497799835"},
        ])  # fmt: skip
    assert calls == [
        [
            "softwareupdate",
            "--install",
            "Safari18.1VenturaAuto-18.1",
            "--agree-to-license",
        ],
        ["port", "-N", "upgrade", "curl"],
        ["mas", "upgrade", "497799835"],
    ]
    assert len(result["updated_packages"]) == 3 and not result["failed_packages"]


def test_a_software_update_item_without_its_label_is_looked_up_by_title():
    calls, run = _capture()
    detector = MacOSUpdateDetector()
    with patch.object(detector, "_softwareupdate_labels",
                      return_value={"Command Line Tools for Xcode": "CLT-16.0"}), \
            patch.object(mac_apply.os, "geteuid", return_value=0, create=True), \
            patch.object(update_apply_batch.subprocess, "run", side_effect=run):  # fmt: skip
        result = detector.apply_updates(packages=[
            {"package_name": "Command Line Tools for Xcode", "package_manager": "mac_app_store"},
            {"package_name": "Gone", "package_manager": "mac_app_store"},
        ])  # fmt: skip
    assert calls == [["softwareupdate", "--install", "CLT-16.0", "--agree-to-license"]]
    assert [f["package_name"] for f in result["failed_packages"]] == ["Gone"]


def test_homebrew_goes_to_its_existing_applier():
    detector = MacOSUpdateDetector()
    with patch.object(MacOSUpdateDetector, "_apply_homebrew_updates") as brew:
        detector.apply_updates(
            packages=[{"package_name": "wget", "package_manager": "homebrew"}]
        )
    assert brew.called


def test_an_app_update_is_never_an_os_upgrade(monkeypatch):
    """macbookair, 2026-11-24: Safari 27.2 was classed ``macos-upgrade``
    (27 > macOS 15) with macOS 15.6.1 as its current version."""
    from src.sysmanage_agent.collection.update_detection_macos import (  # pylint: disable=import-outside-toplevel
        MacOSUpdateDetector,
    )

    detector = MacOSUpdateDetector()
    monkeypatch.setattr(detector, "_collect_current_macos_version", lambda: "15.6.1")
    monkeypatch.setattr(
        detector, "_is_macos_major_upgrade", lambda title, version: True
    )
    monkeypatch.setattr(
        MacOSUpdateDetector,
        "_installed_app_version",
        staticmethod(lambda title: "18.6"),
    )
    safari = detector._process_softwareupdate_entry(
        "Safari27.2SequoiaAuto-27.2",
        "Title: Safari, Version: 27.2, Size: 238722KiB, Recommended: YES,",
    )
    assert (
        safari["package_manager"] == "mac_app_store"
        and safari["current_version"] == "18.6"
    )
    big = detector._process_softwareupdate_entry(
        "macOS 27.2.1-26B131",
        "Title: macOS 27.2.1, Version: 27.2.1, Size: 1KiB, Recommended: YES, Action: restart,",
    )
    assert (
        big["package_manager"] == "macos-upgrade" and big["current_version"] == "15.6.1"
    )


def test_macos_updates_say_they_restart_and_safari_does_not(monkeypatch):
    """macbookair, 2026-12-01: macOS 15.8.3 and 27.2.1 were stored as needing
    no restart -- the agent sent ``requires_restart``, the server reads
    ``requires_reboot``.  macOS itself always restarts to update."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.update_detection_macos import (
        MacOSUpdateDetector,
    )

    detector = MacOSUpdateDetector()
    monkeypatch.setattr(detector, "_collect_current_macos_version", lambda: "15.6.1")
    monkeypatch.setattr(detector, "_is_macos_major_upgrade", lambda t, v: False)
    monkeypatch.setattr(
        MacOSUpdateDetector, "_installed_app_version", staticmethod(lambda t: "18.6")
    )
    point = detector._process_softwareupdate_entry(  # pylint: disable=protected-access
        "macOS Sequoia 15.8.3-24G400",
        "Title: macOS Sequoia 15.8.3, Version: 15.8.3, Size: 1KiB, Recommended: YES,",
    )
    assert point["requires_reboot"] is True
    safari = detector._process_softwareupdate_entry(  # pylint: disable=protected-access
        "Safari27.2SequoiaAuto-27.2",
        "Title: Safari, Version: 27.2, Size: 238722KiB, Recommended: YES,",
    )
    assert safari["requires_reboot"] is False


def test_a_password_prompt_on_apple_silicon_is_explained():
    """macbookair, 2026-12-03: softwareupdate prepared 15.8.3 for 12 minutes,
    then asked "Password:" and quit; the server was told only that."""
    results = {"failed_packages": [
        {"package_name": "macOS Sequoia 15.8.3", "package_manager": "mac_app_store",
         "error": "Password: "},
        {"package_name": "macOS 27.2.1", "package_manager": "macos-upgrade",
         "error": "Password:"},
        {"package_name": "wget", "package_manager": "homebrew", "error": "Password: "},
    ]}  # fmt: skip
    mac_apply.explain_owner_password(results, machine="arm64")
    first, second, other = results["failed_packages"]
    assert first["reason"] == second["reason"] == "needs_volume_owner"
    assert "volume owner" in first["error"] and "Software Update" in first["error"]
    assert "reason" not in other and other["error"] == "Password: "


def test_an_intel_mac_or_another_error_is_left_as_it_was():
    for machine, error in (("x86_64", "Password: "), ("arm64", "No updates found")):
        results = {"failed_packages": [{"package_name": "macOS Sequoia 15.8.3",
                                        "package_manager": "mac_app_store",
                                        "error": error}]}  # fmt: skip
        mac_apply.explain_owner_password(results, machine=machine)
        assert results["failed_packages"][0] == {
            "package_name": "macOS Sequoia 15.8.3",
            "package_manager": "mac_app_store",
            "error": error,
        }
