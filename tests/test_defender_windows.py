# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Microsoft Defender's status on Windows (defender_windows, 2026-12-20).

The fixtures are real output from a Windows 11 ARM64 host (Defender
platform 4.18.26110.10), with the computer id left out:

* ``SCRIPT_OUTPUT`` is what ``STATUS_SCRIPT`` printed there;
* ``RAW_PS51`` is plain ``Get-MpComputerStatus | ConvertTo-Json`` from
  Windows PowerShell 5.1, which writes times as ``/Date(ms)/`` -- the form
  the old parser could not read.
"""

# pylint: disable=missing-function-docstring

import json
import subprocess
from unittest.mock import Mock

from src.sysmanage_agent.collection import defender_windows as dw

SCRIPT_OUTPUT = (
    '{"AMEngineVersion":"1.1.26110.12","AMProductVersion":"4.18.26110.10",'
    '"AMRunningMode":"Normal","AMServiceEnabled":true,"AntispywareEnabled":true,'
    '"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,'
    '"FullScanAge":4294967295,"QuickScanAge":0,'
    '"AntivirusSignatureVersion":"1.467.95.0","AntivirusSignatureAge":0,'
    '"IsTamperProtected":true,"AntivirusSignatureLastUpdated":"2026-12-20T13:19:36Z",'
    '"FullScanEndTime":null,"QuickScanEndTime":"2026-12-20T00:13:20Z"}\r\n'
)
RAW_PS51 = {
    "AMEngineVersion": "1.1.26110.12",
    "AMProductVersion": "4.18.26110.10",
    "AMRunningMode": "Normal",
    "AMServiceEnabled": True,
    "AntivirusEnabled": True,
    "AntivirusSignatureAge": 0,
    "AntivirusSignatureLastUpdated": "/Date(1797772776000)/",
    "AntivirusSignatureVersion": "1.467.95.0",
    "DeviceControlPoliciesLastUpdated": "/Date(-11644473600000)/",
    "FullScanAge": 4294967295,
    "FullScanEndTime": None,
    "IsTamperProtected": True,
    "QuickScanEndTime": "/Date(1797725600118)/",
    "RealTimeProtectionEnabled": False,
}


def _result(stdout="", returncode=0):
    return Mock(returncode=returncode, stdout=stdout, stderr="")


def test_the_script_output_becomes_the_product():
    runner = Mock(return_value=_result(SCRIPT_OUTPUT))
    found = dw.detect(lambda: True, runner)
    assert found == {
        "product_name": "Microsoft Defender",
        "product_version": "4.18.26110.10",
        "engine_version": "1.1.26110.12",
        "service_enabled": True,
        "antispyware_enabled": True,
        "antivirus_enabled": True,
        "realtime_protection_enabled": True,
        "full_scan_age": 4294967295,
        "quick_scan_age": 0,
        "full_scan_end_time": None,
        "quick_scan_end_time": "2026-12-20T00:13:20+00:00",
        "signature_last_updated": "2026-12-20T13:19:36+00:00",
        "signature_version": "1.467.95.0",
        "tamper_protection_enabled": True,
        "vendor": "defender",
        "mode": "normal",
        "on_demand_scan": True,
    }


def test_one_bounded_call_with_the_fixed_script():
    runner = Mock(return_value=_result(SCRIPT_OUTPUT))
    dw.detect(lambda: False, runner)
    runner.assert_called_once()
    argv = runner.call_args.args[0]
    assert argv[-1] == dw.STATUS_SCRIPT and argv[-2] == "-Command"
    assert runner.call_args.kwargs["timeout"] == dw.TIMEOUT_SECONDS


def test_the_script_has_no_double_quotes_and_reads_every_field():
    # It travels as one command-line argument.
    assert '"' not in dw.STATUS_SCRIPT
    for field in dw.VALUE_FIELDS + dw.TIME_FIELDS:
        assert field in dw.STATUS_SCRIPT
    assert "WinDefend" in dw.STATUS_SCRIPT and "ToUniversalTime" in dw.STATUS_SCRIPT


def test_windows_powershell_51_date_form_is_read():
    found = dw.product(RAW_PS51, False)
    assert found["signature_last_updated"] == "2026-12-20T13:19:36+00:00"
    assert found["quick_scan_end_time"] == "2026-12-20T00:13:20.118000+00:00"
    assert found["realtime_protection_enabled"] is False
    assert found["engine_version"] == "1.1.26110.12"


def test_never_is_not_a_time():
    assert dw.ps_time("/Date(-11644473600000)/") is None
    assert dw.ps_time("0001-01-01T00:00:00Z") is None


def test_ps_time_forms():
    assert dw.ps_time("/Date(1797772776000+0000)/") == "2026-12-20T13:19:36+00:00"
    assert dw.ps_time("01/08/2024 06:15:49 AM") == "2024-01-08T06:15:49"
    assert dw.ps_time("2024-01-08T18:15:49.123456") == "2024-01-08T18:15:49.123456"
    assert dw.ps_time("2024-13-08T18:15:49Z") is None
    assert dw.ps_time("not a time") is None
    assert dw.ps_time("") is None
    assert dw.ps_time(None) is None
    assert dw.ps_time(12345) is None


def test_odd_values_are_dropped_not_passed_on():
    found = dw.product(
        {"AMProductVersion": {"x": 1}, "AntivirusEnabled": "yes",
         "AntivirusSignatureVersion": "  ", "AMRunningMode": "EDR Block Mode"},
        False,
    )  # fmt: skip
    assert found["product_version"] is None
    assert found["antivirus_enabled"] is None
    assert found["signature_version"] is None
    assert found["mode"] == "edr_block"


def test_not_running_and_failures_are_none():
    assert (
        dw.detect(lambda: True, Mock(return_value=_result("NOT_RUNNING\r\n"))) is None
    )
    assert dw.detect(lambda: True, Mock(return_value=_result("", returncode=1))) is None
    assert dw.detect(lambda: True, Mock(return_value=_result("garbage"))) is None
    assert dw.detect(lambda: True, Mock(return_value=_result('"text"'))) is None
    timeout = Mock(side_effect=subprocess.TimeoutExpired("powershell", 45))
    assert dw.detect(lambda: True, timeout) is None
    assert dw.detect(lambda: True, Mock(side_effect=OSError("gone"))) is None


def test_a_banner_before_the_json_is_skipped():
    noisy = "WARNING: something\r\n" + SCRIPT_OUTPUT
    assert dw.parse(noisy)["AMEngineVersion"] == "1.1.26110.12"


def test_parse_round_trips_the_fixture():
    assert dw.parse(SCRIPT_OUTPUT) == json.loads(SCRIPT_OUTPUT)
