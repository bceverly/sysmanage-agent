# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Tests for sysmanage_agent.collection.update_detection_windows_system.

The mixin shells out to PowerShell for Windows Update detection.  Mocked
at the subprocess level -- exercises:

- _detect_windows_system_updates (success / ERROR: prefix / timeout / exception)
- _parse_windows_update_output (single update / list / null / invalid JSON)
- _classify_windows_update (security vs regular branches)
- _extract_category_text (list of dicts / string)
- _detect_windows_version_upgrades
"""

# pylint: disable=redefined-outer-name,protected-access
# pylint: disable=missing-class-docstring,missing-function-docstring

import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from src.sysmanage_agent.collection.update_detection_windows_system import (
    WindowsSystemDetectorMixin,
    is_definition_update,
    is_security_update,
)


@pytest.fixture
def detector():
    class _Bag(WindowsSystemDetectorMixin):
        def __init__(self):
            self.available_updates = []

        @staticmethod
        def _format_size_mb(num_bytes):
            return f"{num_bytes / (1024 * 1024):.1f} MB" if num_bytes else "0 MB"

    return _Bag()


def _completed(returncode=0, stdout="", stderr=""):
    proc = MagicMock(spec=subprocess.CompletedProcess)
    proc.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


# ---------------------------------------------------------------------------
# _extract_category_text  (static helper)
# ---------------------------------------------------------------------------


class TestExtractCategoryText:
    def test_list_of_dicts(self):
        cats = [{"Name": "Security Updates"}, {"Name": "Critical Updates"}]
        text = WindowsSystemDetectorMixin._extract_category_text(cats)
        assert "security" in text
        assert "critical" in text

    def test_list_of_strings(self):
        text = WindowsSystemDetectorMixin._extract_category_text(["Drivers"])
        assert "drivers" in text

    def test_string_passthrough(self):
        text = WindowsSystemDetectorMixin._extract_category_text("Updates")
        assert text == "updates"


# ---------------------------------------------------------------------------
# _classify_windows_update -- security vs regular
# ---------------------------------------------------------------------------


class TestClassifyWindowsUpdate:
    def test_security_category_is_security(self, detector):
        entry = detector._classify_windows_update(
            {
                "Title": "Patch Tuesday",
                "Categories": [{"Name": "Security Updates"}],
                "SeverityText": "Important",
            }
        )
        assert entry["update_type"] == "security"

    def test_critical_severity_is_security(self, detector):
        entry = detector._classify_windows_update(
            {
                "Title": "Random patch",
                "Categories": [{"Name": "Drivers"}],
                "SeverityText": "Critical",
            }
        )
        assert entry["update_type"] == "security"

    def test_kb_in_title_alone_is_not_security(self, detector):
        """Almost every update names its KB: the title says nothing about
        security (lab 2026-12-23: the Malicious Software Removal Tool and a
        .NET preview were counted as security updates)."""
        entry = detector._classify_windows_update(
            {
                "Title": "Cumulative Update Preview (KB1234567)",
                "Categories": [{"Name": "Updates"}],
                "SeverityText": "Unknown",
            }
        )
        assert entry["update_type"] == "regular"
        assert entry["is_security_update"] is False

    def test_plain_update_is_regular(self, detector):
        entry = detector._classify_windows_update(
            {
                "Title": "Driver Update for Acme",
                "Categories": [{"Name": "Drivers"}],
                "SeverityText": "Low",
            }
        )
        assert entry["update_type"] == "regular"

    def test_includes_revision_number_in_available_version(self, detector):
        entry = detector._classify_windows_update(
            {
                "Title": "x",
                "RevisionNumber": 42,
                "Categories": [],
                "SeverityText": "Low",
            }
        )
        assert "Rev.42" in entry["available_version"]


# ---------------------------------------------------------------------------
# _parse_windows_update_output
# ---------------------------------------------------------------------------


class TestParseWindowsUpdateOutput:
    def test_null_output_yields_no_updates(self, detector):
        detector._parse_windows_update_output("null")
        assert detector.available_updates == []

    def test_single_dict_wrapped_into_list(self, detector):
        single = {
            "Title": "KB123",
            "RevisionNumber": 1,
            "Categories": [{"Name": "Security Updates"}],
            "SeverityText": "Important",
            "Description": "test",
            "SizeInBytes": 1024,
            "IsDownloaded": False,
            "UpdateID": "u-1",
        }
        detector._parse_windows_update_output(json.dumps(single))
        assert len(detector.available_updates) == 1
        assert detector.available_updates[0]["update_type"] == "security"

    def test_list_of_updates_all_appended(self, detector):
        updates = [
            {
                "Title": f"Update {i}",
                "RevisionNumber": i,
                "Categories": [],
                "SeverityText": "Low",
                "Description": "",
                "SizeInBytes": 0,
                "IsDownloaded": False,
                "UpdateID": f"u-{i}",
            }
            for i in range(3)
        ]
        detector._parse_windows_update_output(json.dumps(updates))
        assert len(detector.available_updates) == 3

    def test_invalid_json_logged_silently(self, detector):
        # Must not raise.
        detector._parse_windows_update_output("<<not-json>>")
        assert detector.available_updates == []


# Real Windows Update entries (a Windows 11 host, 2026-12-20), in the shape
# the detection script prints them.
DEFENDER_SIGNATURES = {
    "Title": "Security Intelligence Update for Microsoft Defender Antivirus - "
    "KB2267602 (Version 1.467.96.0) - Current Channel (Broad)",
    "RevisionNumber": 200,
    "Categories": [
        {"Name": "Definition Updates", "Id": "e0789628-ce08-4437-be74-2495b842f43b"},
        {"Name": "Microsoft Defender Antivirus",
         "Id": "8c3fcc84-7410-4a95-8b89-a166a0190486"},
    ],  # fmt: skip
    "SeverityText": "Unknown",
    "Description": "Install this update to revise the files that are used to "
    "detect viruses, spyware, and other potentially unwanted software.",
    "SizeInBytes": 0,
    "IsDownloaded": False,
    "UpdateID": "d-1",
}
CUMULATIVE = {
    "Title": "2026-12 Cumulative Update for Windows 11 Version 26H1 for arm64-based "
    "Systems (KB5070000)",
    "RevisionNumber": 1,
    "Categories": [{"Name": "Security Updates",
                    "Id": "0fa1201d-4330-4fa8-8ae9-b877473b6441"}],  # fmt: skip
    "SeverityText": "Critical",
    "Description": "",
    "SizeInBytes": 1024,
    "IsDownloaded": False,
    "UpdateID": "c-1",
}


class TestDefenderDefinitionUpdatesLeftOut:
    def test_definition_update_dropped_cumulative_kept(self, detector):
        detector._parse_windows_update_output(
            json.dumps([DEFENDER_SIGNATURES, CUMULATIVE])
        )
        assert [u["update_id"] for u in detector.available_updates] == ["c-1"]
        assert detector.available_updates[0]["update_type"] == "security"

    def test_only_definition_update_leaves_nothing(self, detector):
        detector._parse_windows_update_output(json.dumps(DEFENDER_SIGNATURES))
        assert detector.available_updates == []

    def test_matched_by_category_id_in_any_language(self):
        german = dict(DEFENDER_SIGNATURES, Title="Update fuer Defender")
        german["Categories"] = [
            {"Name": "Definitionsupdates", "Id": "E0789628-CE08-4437-BE74-2495B842F43B"}
        ]
        assert is_definition_update(german)

    def test_matched_by_category_name_without_an_id(self):
        update = {"Title": "x", "Categories": {"Name": "Definition Updates"}}
        assert is_definition_update(update)

    def test_matched_by_kb_or_title_without_categories(self):
        for title in (
            "Definition Update for Microsoft Security Essentials - KB2461484",
            "Definition Update for Windows Defender - KB915597 (Definition 1.2)",
            "Security Intelligence Update for Microsoft Defender Antivirus",
            "Something - KB2267602",
        ):
            assert is_definition_update({"Title": title, "Categories": []}), title

    def test_other_updates_kept(self):
        assert not is_definition_update(CUMULATIVE)
        assert not is_definition_update(
            {"Title": "Update for Microsoft Defender Antivirus antimalware "
             "platform - KB4052623 (Version 4.18.26110.10)",
             "Categories": [{"Name": "Updates"}, "odd"]}
        )  # fmt: skip
        assert not is_definition_update({"Title": "KB22676021 lookalike"})
        assert not is_definition_update(None)
        assert not is_definition_update({"Categories": "Definition Updates"})

    def test_query_asks_for_category_ids(self, detector):
        with patch(
            "src.sysmanage_agent.collection.update_detection_windows_system.run_bounded",
            return_value=_completed(),
        ) as run:
            detector._run_windows_update_query()
        assert "Id = $cat.CategoryID" in run.call_args.args[0][-1]


# ---------------------------------------------------------------------------
# _detect_windows_system_updates orchestration
# ---------------------------------------------------------------------------


class TestDetectWindowsSystemUpdates:
    def test_returncode_nonzero_returns_silently(self, detector):
        with patch.object(
            detector,
            "_run_windows_update_query",
            return_value=_completed(1, stdout=""),
        ):
            detector._detect_windows_system_updates()
        assert detector.available_updates == []

    def test_empty_stdout_returns_silently(self, detector):
        with patch.object(
            detector,
            "_run_windows_update_query",
            return_value=_completed(0, stdout=""),
        ):
            detector._detect_windows_system_updates()
        assert detector.available_updates == []

    def test_error_prefix_logs_warning(self, detector):
        with patch.object(
            detector,
            "_run_windows_update_query",
            return_value=_completed(0, stdout="ERROR: WUApi blew up"),
        ):
            # Doesn't raise; available_updates remains empty.
            detector._detect_windows_system_updates()
        assert detector.available_updates == []

    def test_happy_path_appends_updates(self, detector):
        single = {
            "Title": "KB456",
            "RevisionNumber": 1,
            "Categories": [{"Name": "Security Updates"}],
            "SeverityText": "Critical",
            "Description": "",
            "SizeInBytes": 0,
            "IsDownloaded": False,
            "UpdateID": "u",
        }
        with patch.object(
            detector,
            "_run_windows_update_query",
            return_value=_completed(0, stdout=json.dumps(single)),
        ):
            detector._detect_windows_system_updates()
        assert len(detector.available_updates) == 1

    def test_timeout_logged_silently(self, detector):
        with patch.object(
            detector,
            "_run_windows_update_query",
            side_effect=subprocess.TimeoutExpired(cmd="ps", timeout=120),
        ):
            detector._detect_windows_system_updates()

    def test_unexpected_exception_logged_silently(self, detector):
        with patch.object(
            detector,
            "_run_windows_update_query",
            side_effect=RuntimeError("crash"),
        ):
            detector._detect_windows_system_updates()


# ---------------------------------------------------------------------------
# _run_windows_update_query -- non-Windows path
# ---------------------------------------------------------------------------


class TestRunWindowsUpdateQuery:
    def test_invokes_powershell_with_no_creation_flags_off_windows(self, detector):
        with patch(
            "src.sysmanage_agent.collection.update_detection_windows_system.platform.system",
            return_value="Linux",
        ), patch(
            "src.sysmanage_agent.collection.update_detection_windows_system.run_bounded",
            return_value=_completed(0, stdout="null"),
        ) as run:
            detector._run_windows_update_query()
        # creationflags should be 0 on non-Windows
        assert run.call_args.kwargs.get("creationflags") == 0


# ---------------------------------------------------------------------------
# _detect_windows_version_upgrades
# ---------------------------------------------------------------------------


class TestDetectWindowsVersionUpgrades:
    def test_no_output_returns_silently(self, detector):
        with patch(
            "src.sysmanage_agent.collection.update_detection_windows_system.run_bounded",
            return_value=_completed(0, stdout=""),
        ):
            detector._detect_windows_version_upgrades()
        assert detector.available_updates == []

    def test_subprocess_error_logged_silently(self, detector):
        with patch(
            "src.sysmanage_agent.collection.update_detection_windows_system.run_bounded",
            side_effect=RuntimeError("ps died"),
        ):
            detector._detect_windows_version_upgrades()


# ---------------------------------------------------------------------------
# is_security_update -- what the server stores (lab 2026-12-23)
# ---------------------------------------------------------------------------

# What Windows Update listed on a Windows Server 2022 lab VM (2026-12-23).
_LAB_UPDATES = [
    ("2026-09 Cumulative Update for Microsoft server operating system version"
     " 21H2 for x64-based Systems (KB5122882)",
     [{"Name": "Security Updates", "Id": "0fa1201d-4330-4fa8-8ae9-b877473b6441"}],
     "Unknown", True),
    ("2026-12 Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 (KB5139776)",
     [{"Name": "Microsoft Server operating system-21H2", "Id": "x"},
      {"Name": "Security Updates", "Id": "0fa1201d-4330-4fa8-8ae9-b877473b6441"}],
     "Unknown", True),
    ("Windows Malicious Software Removal Tool x64 - v5.148 (KB890830)",
     [{"Name": "Update Rollups", "Id": "28bc880e-0592-4cbf-8f95-c79b17911d5f"}],
     "Unknown", False),
    ("2022-02 Cumulative Update Preview for .NET Framework 3.5 and 4.8 (KB5010475)",
     [{"Name": "Updates", "Id": "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83"}],
     "Unknown", False),
]  # fmt: skip


@pytest.mark.parametrize("title,categories,severity,expected", _LAB_UPDATES)
def test_lab_updates_classified_by_category(
    detector, title, categories, severity, expected
):
    entry = detector._classify_windows_update(
        {"Title": title, "Categories": categories, "SeverityText": severity}
    )
    assert entry["is_security_update"] is expected
    assert entry["update_type"] == ("security" if expected else "regular")


def test_security_category_id_in_any_language():
    update = {
        "Categories": [
            {"Name": "Sicherheitsupdates", "Id": "0FA1201D-4330-4FA8-8AE9-B877473B6441"}
        ]
    }
    assert is_security_update(update) is True


@pytest.mark.parametrize(
    "update,expected",
    [
        ({"SeverityText": "Critical"}, True),
        ({"SeverityText": "Important"}, True),
        ({"SeverityText": "Unknown"}, False),
        ({"Categories": "Security Updates"}, True),
        ({"Categories": {"Name": "Security Updates"}}, True),
        ({"Categories": ["Drivers"]}, False),
        ({}, False),
        (None, False),
    ],
)
def test_is_security_update_shapes(update, expected):
    assert is_security_update(update) is expected
