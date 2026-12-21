# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Microsoft Defender's status on Windows, from ``Get-MpComputerStatus``.

ONE bounded PowerShell call (2026-12-20; it was three unbounded ones)
checks the WinDefend service and reads the fields SysManage shows: the
product and engine versions, real-time protection, scan ages, and the
security-intelligence (signature) version with the time it was last
updated.  Defender's signature updates are no longer listed as pending
Windows updates (``update_detection_windows_system``); the server shows the
signature age on the host's antivirus details instead and flags it when it
goes stale.

Times: Windows PowerShell 5.1's ``ConvertTo-Json`` writes a DateTime as
``/Date(<ms since 1970>)/``, which the old parser never read, so the
signature time was always empty.  The script now writes each time itself as
UTC ``yyyy-MM-ddTHH:mm:ssZ``; ``ps_time`` still reads the ``/Date()/`` form
and the older local-time strings.
"""

import json
import logging
import platform
import re
import subprocess  # nosec B404
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.core.bounded_subprocess import run_bounded

logger = logging.getLogger(__name__)

POWERSHELL_EXE = "powershell.exe"
TIMEOUT_SECONDS = 45
NOT_RUNNING = "NOT_RUNNING"

# Defender's AMRunningMode, as the server's ``mode`` values.
MODES = {
    "normal": "normal",
    "passive mode": "passive",
    "sxs passive mode": "passive",
    "edr block mode": "edr_block",
}
VALUE_FIELDS = (
    "AMEngineVersion", "AMProductVersion", "AMRunningMode", "AMServiceEnabled",
    "AntispywareEnabled", "AntivirusEnabled", "RealTimeProtectionEnabled",
    "FullScanAge", "QuickScanAge", "AntivirusSignatureVersion",
    "AntivirusSignatureAge", "IsTamperProtected",
)  # fmt: skip
TIME_FIELDS = ("AntivirusSignatureLastUpdated", "FullScanEndTime", "QuickScanEndTime")

# No double quotes: the script goes on the command line as one argument.
STATUS_SCRIPT = (
    "$ErrorActionPreference = 'Stop'; "
    "$svc = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue; "
    "if (-not $svc -or [string]$svc.Status -ne 'Running') "
    f"{{ '{NOT_RUNNING}'; exit 0 }}; "
    "$s = Get-MpComputerStatus; $o = [ordered]@{}; "
    "foreach ($n in @('" + "','".join(VALUE_FIELDS) + "')) { $o[$n] = $s.$n }; "
    "foreach ($n in @('" + "','".join(TIME_FIELDS) + "')) { $v = $s.$n; "
    "if ($v -is [datetime]) { $o[$n] = $v.ToUniversalTime().ToString('s') + 'Z' } "
    "else { $o[$n] = $null } }; "
    "[pscustomobject]$o | ConvertTo-Json -Compress"
)

_MS_DATE = re.compile(r"^/Date\((-?\d+)(?:[+-]\d{4})?\)/\Z")
# Defender reports "never" as the Windows epoch (1601) or year 1.
_EARLIEST = datetime(2000, 1, 1, tzinfo=timezone.utc)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_LOCAL_FORMATS = (
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
)


def _utc(moment: datetime) -> Optional[str]:
    return moment.isoformat() if moment >= _EARLIEST else None


def ps_time(value: Any) -> Optional[str]:
    """An ISO time from one of PowerShell's forms, or None.

    UTC forms (``...Z``, ``/Date(ms)/``) come back with ``+00:00``; the
    older local-time strings come back naive, as before."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    match = _MS_DATE.match(text)
    if match:
        seconds = int(match.group(1)) / 1000
        return _utc(_EPOCH + timedelta(seconds=seconds))
    if text.endswith("Z"):
        try:
            parsed = datetime.strptime(text[:-1], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
        return _utc(parsed.replace(tzinfo=timezone.utc))
    for fmt in _LOCAL_FORMATS:
        try:
            return datetime.strptime(text, fmt).isoformat()
        except ValueError:
            continue
    return None


def _text(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (bool, dict, list)):
        return None
    return str(value).strip() or None


def _flag(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def product(status: Dict[str, Any], on_demand_scan: bool) -> Dict[str, Any]:
    """The product record from ``Get-MpComputerStatus``'s fields."""
    return {
        "product_name": "Microsoft Defender",
        "product_version": _text(status.get("AMProductVersion")),
        "engine_version": _text(status.get("AMEngineVersion")),
        "service_enabled": _flag(status.get("AMServiceEnabled")),
        "antispyware_enabled": _flag(status.get("AntispywareEnabled")),
        "antivirus_enabled": _flag(status.get("AntivirusEnabled")),
        "realtime_protection_enabled": _flag(status.get("RealTimeProtectionEnabled")),
        "full_scan_age": status.get("FullScanAge"),
        "quick_scan_age": status.get("QuickScanAge"),
        "full_scan_end_time": ps_time(status.get("FullScanEndTime")),
        "quick_scan_end_time": ps_time(status.get("QuickScanEndTime")),
        "signature_last_updated": ps_time(status.get("AntivirusSignatureLastUpdated")),
        "signature_version": _text(status.get("AntivirusSignatureVersion")),
        "tamper_protection_enabled": _flag(status.get("IsTamperProtected")),
        "vendor": "defender",
        "mode": MODES.get(str(status.get("AMRunningMode") or "").strip().lower()),
        # The vendor leg runs MpCmdRun (malware_scan_legs).
        "on_demand_scan": on_demand_scan,
    }


def parse(output: str) -> Optional[Dict[str, Any]]:
    """The script's JSON object; None when Defender is not running.
    Raises ``ValueError`` on output that is neither."""
    text = (output or "").strip()
    if not text or text == NOT_RUNNING:
        return None
    data = json.loads(text[text.index("{") :] if "{" in text else text)
    if not isinstance(data, dict):
        raise ValueError("Get-MpComputerStatus did not return an object")
    return data


def detect(
    on_demand_scan: Callable[[], bool], runner: Optional[Callable[..., Any]] = None
) -> Optional[Dict[str, Any]]:
    """Defender's product record, or None when it is not running here or
    its status cannot be read (logged)."""
    try:
        result = (runner or run_bounded)(  # nosec B603
            [
                POWERSHELL_EXE,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                STATUS_SCRIPT,
            ],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
            ),
        )
        if result.returncode != 0:
            logger.error(
                _("Failed to get Microsoft Defender status: %s"), result.stderr
            )
            return None
        status = parse(result.stdout)
        if status is None:
            logger.info("Microsoft Defender service not detected or not running")
            return None
        found = product(status, on_demand_scan())
        logger.info(
            "Detected Microsoft Defender (version: %s, enabled: %s)",
            found["product_version"],
            found["antivirus_enabled"],
        )
        return found
    except ValueError as error:
        logger.error(_("Failed to parse Microsoft Defender status JSON: %s"), error)
    except subprocess.TimeoutExpired:
        logger.error(_("Timeout while querying Microsoft Defender status"))
    except Exception as error:  # pylint: disable=broad-exception-caught
        logger.error(_("Error detecting Microsoft Defender: %s"), error, exc_info=True)
    return None
