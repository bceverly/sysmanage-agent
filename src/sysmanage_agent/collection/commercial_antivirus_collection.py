# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Commercial antivirus detection module for SysManage Agent.

Every commercial product a host runs, not one (2026-12-02): Microsoft
Defender (Windows; Defender for Endpoint ``mdatp`` on macOS and Linux) and,
through ``commercial_av_vendors``, CrowdStrike Falcon, SentinelOne, Sophos,
Trellix / McAfee and Symantec.  A host can run several -- Defender in
passive mode beside CrowdStrike, say -- so the report is a list, the product
protecting the host first; its first entry is also sent in the message's own
fields, which is all a server from before the list reads.  Detection runs
on every host on every collection: never behind a setting.
"""

import json
import logging
import platform
import subprocess  # nosec B404
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.collection import commercial_av_vendors as vendors
from src.sysmanage_agent.collection import malware_scan_legs as scan_legs

POWERSHELL_EXE = "powershell.exe"

# Defender's AMRunningMode, as the server's ``mode`` values.
_DEFENDER_MODES = {
    "normal": "normal",
    "passive mode": "passive",
    "sxs passive mode": "passive",
    "edr block mode": "edr_block",
}
# Every field of one product in the status message, in its order.
FIELDS = (
    "product_name", "product_version", "service_enabled", "antispyware_enabled",
    "antivirus_enabled", "realtime_protection_enabled", "full_scan_age",
    "quick_scan_age", "full_scan_end_time", "quick_scan_end_time",
    "signature_last_updated", "signature_version", "tamper_protection_enabled",
    "vendor", "on_demand_scan", "mode",
)  # fmt: skip


def protecting_first(products: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The product protecting the host first: active before passive, then
    one whose protection is on, keeping the detection order otherwise."""

    def rank(product: Dict[str, Any]) -> tuple:
        return (
            product.get("mode") == "passive",
            product.get("antivirus_enabled") is not True,
        )

    return sorted(products, key=rank)


def status_message(products: List[Dict[str, Any]], hostname: str) -> Dict[str, Any]:
    """The ``commercial_antivirus_status_update`` payload: the first
    product's fields (an older server reads only these; all None when there
    is none, which clears the host's record) and every product in
    ``products``."""
    first = products[0] if products else {}
    message: Dict[str, Any] = {"hostname": hostname}
    message.update({field: first.get(field) for field in FIELDS})
    message["products"] = [
        {field: product.get(field) for field in FIELDS} for product in products
    ]
    return message


class CommercialAntivirusCollector:
    """Collects commercial antivirus software information across different platforms."""

    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.system = platform.system()

    def collect_commercial_antivirus_status(self) -> Optional[Dict[str, Optional[str]]]:
        """
        The product protecting this host (the first of
        ``collect_commercial_antivirus_products``), or None when none is
        detected.
        """
        products = self.collect_commercial_antivirus_products()
        return products[0] if products else None

    def collect_commercial_antivirus_products(self) -> List[Dict[str, Any]]:
        """Every commercial product detected here, the one protecting the
        host first; [] when there is none."""
        self.logger.info("Starting commercial antivirus detection")
        products: List[Dict[str, Any]] = []
        try:
            defender = None
            if self.system == "Windows":
                defender = self._detect_windows_commercial_antivirus()
            elif self.system in ("Darwin", "Linux"):
                defender = self._detect_macos_commercial_antivirus()
            if defender:
                products.append(defender)
        except Exception as error:
            self.logger.error(
                _("Error detecting commercial antivirus: %s"), error, exc_info=True
            )
        try:
            products.extend(vendors.detect(self.system))
        except Exception as error:
            self.logger.error(
                _("Error detecting commercial antivirus: %s"), error, exc_info=True
            )
        return protecting_first(products)

    def _detect_windows_commercial_antivirus(self) -> Optional[Dict]:
        """
        Detect Microsoft Defender on Windows systems using PowerShell.

        Returns:
            dict with commercial antivirus information or None if not detected
        """
        try:
            # Check if Windows Defender service exists and is running
            service_check_cmd = [
                POWERSHELL_EXE,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Status",
            ]

            service_result = subprocess.run(
                service_check_cmd,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )  # nosec B603

            # If service doesn't exist or isn't running, no Microsoft Defender
            if service_result.returncode != 0 or "Running" not in service_result.stdout:
                self.logger.info(
                    "Microsoft Defender service not detected or not running"
                )
                return None

            # Get detailed status from Get-MpComputerStatus
            status_cmd = [
                POWERSHELL_EXE,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-MpComputerStatus | ConvertTo-Json -Compress",
            ]

            status_result = subprocess.run(
                status_cmd, capture_output=True, text=True, timeout=30, check=False
            )  # nosec B603

            if status_result.returncode != 0:
                self.logger.error(
                    _("Failed to get Microsoft Defender status: %s"),
                    status_result.stderr,
                )
                return None

            # Parse the JSON output
            status_data = json.loads(status_result.stdout)

            # Get product version
            version_cmd = [
                POWERSHELL_EXE,
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-MpComputerStatus).AMProductVersion",
            ]

            version_result = subprocess.run(
                version_cmd, capture_output=True, text=True, timeout=10, check=False
            )  # nosec B603

            product_version = (
                version_result.stdout.strip()
                if version_result.returncode == 0
                else None
            )

            # Extract and format the data
            antivirus_info = {
                "product_name": "Microsoft Defender",
                "product_version": product_version,
                "service_enabled": status_data.get("AMServiceEnabled"),
                "antispyware_enabled": status_data.get("AntispywareEnabled"),
                "antivirus_enabled": status_data.get("AntivirusEnabled"),
                "realtime_protection_enabled": status_data.get(
                    "RealTimeProtectionEnabled"
                ),
                "full_scan_age": status_data.get("FullScanAge"),
                "quick_scan_age": status_data.get("QuickScanAge"),
                "full_scan_end_time": self._parse_ps_datetime(
                    status_data.get("FullScanEndTime")
                ),
                "quick_scan_end_time": self._parse_ps_datetime(
                    status_data.get("QuickScanEndTime")
                ),
                "signature_last_updated": self._parse_ps_datetime(
                    status_data.get("AntivirusSignatureLastUpdated")
                ),
                "signature_version": status_data.get("AntivirusSignatureVersion"),
                "tamper_protection_enabled": status_data.get("IsTamperProtected"),
                "vendor": "defender",
                "mode": _DEFENDER_MODES.get(
                    str(status_data.get("AMRunningMode") or "").strip().lower()
                ),
                # The vendor leg runs MpCmdRun (malware_scan_legs).
                "on_demand_scan": scan_legs.find_defender() is not None,
            }

            self.logger.info(
                "Detected Microsoft Defender (version: %s, enabled: %s)",
                product_version,
                antivirus_info["antivirus_enabled"],
            )

            return antivirus_info

        except json.JSONDecodeError as error:
            self.logger.error(
                _("Failed to parse Microsoft Defender status JSON: %s"), error
            )
            return None
        except subprocess.TimeoutExpired:
            self.logger.error(_("Timeout while querying Microsoft Defender status"))
            return None
        except Exception as error:
            self.logger.error(
                _("Error detecting Microsoft Defender: %s"), error, exc_info=True
            )
            return None

    def _parse_ps_datetime(self, ps_datetime_str: Optional[str]) -> Optional[str]:
        """
        Parse PowerShell datetime string and convert to ISO format UTC.

        Args:
            ps_datetime_str: PowerShell datetime string

        Returns:
            ISO format datetime string in UTC or None
        """
        if not ps_datetime_str:
            return None

        try:
            # PowerShell datetime format: "MM/DD/YYYY HH:MM:SS AM/PM"
            # Try to parse various PowerShell date formats
            for fmt in [
                "%m/%d/%Y %I:%M:%S %p",  # 12-hour format
                "%m/%d/%Y %H:%M:%S",  # 24-hour format
                "%Y-%m-%d %H:%M:%S",  # ISO-like format
                "%Y-%m-%dT%H:%M:%S",  # ISO format without timezone
                "%Y-%m-%dT%H:%M:%S.%f",  # ISO format with microseconds
            ]:
                try:
                    parsed_dt = datetime.strptime(ps_datetime_str.strip(), fmt)
                    # Assume local time, convert to UTC (naive)
                    return parsed_dt.isoformat()
                except ValueError:
                    continue

            # If none of the formats worked, log and return None
            self.logger.warning(
                _("Could not parse datetime string: %s"), ps_datetime_str
            )
            return None

        except Exception as error:
            self.logger.error(
                _("Error parsing datetime %s: %s"), ps_datetime_str, error
            )
            return None

    def _parse_mdatp_output(self, output: str) -> Dict:
        """Parse mdatp command output into a dictionary."""
        data = {}
        for line in output.split("\n"):
            line = line.strip()
            if ":" not in line:
                continue

            key, value = line.split(":", 1)
            key = key.strip()
            value = value.strip()

            # Remove [managed] or other bracketed suffixes
            if "[" in value:
                value = value.split("[")[0].strip()

            # Remove quotes if present
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]

            # Convert boolean strings to actual booleans
            if value.lower() == "true":
                value = True
            elif value.lower() == "false":
                value = False

            data[key] = value

        return data

    def _detect_macos_commercial_antivirus(self) -> Optional[Dict]:
        """
        Detect Microsoft Defender for Endpoint on macOS and Linux with its
        ``mdatp`` CLI.

        Returns:
            dict with commercial antivirus information or None if not detected
        """
        try:
            # Check if mdatp command exists
            which_result = subprocess.run(
                ["which", "mdatp"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )  # nosec B603 B607

            if which_result.returncode != 0:
                self.logger.info("Microsoft Defender CLI (mdatp) not found on macOS")
                return None

            # Get health status from mdatp
            health_cmd = ["mdatp", "health"]

            health_result = subprocess.run(
                health_cmd, capture_output=True, text=True, timeout=10, check=False
            )  # nosec B603

            if health_result.returncode != 0:
                self.logger.error(
                    _("Failed to get Microsoft Defender health status: %s"),
                    health_result.stderr,
                )
                return None

            # Parse the health output (key-value pairs)
            health_data = self._parse_mdatp_output(health_result.stdout)

            # Extract version and definitions info from health data
            product_version = health_data.get("app_version")
            signature_version = health_data.get("definitions_version")

            # Parse definitions_updated timestamp
            signature_last_updated = None
            updated_str = health_data.get("definitions_updated")
            if updated_str:
                signature_last_updated = self._parse_macos_datetime(updated_str)

            # Extract relevant fields from health data
            realtime_protection = health_data.get("real_time_protection_enabled")
            if realtime_protection is None:
                realtime_protection = health_data.get("realTimeProtectionEnabled")

            healthy = health_data.get("healthy")
            licensed = health_data.get("licensed")

            # Build the antivirus info dict
            antivirus_info = {
                "product_name": "Microsoft Defender for Endpoint",
                "product_version": product_version,
                "service_enabled": healthy,  # If healthy, service is enabled
                "antispyware_enabled": realtime_protection,  # Defender covers both
                "antivirus_enabled": realtime_protection,
                "realtime_protection_enabled": realtime_protection,
                "full_scan_age": None,  # macOS mdatp doesn't expose scan ages easily
                "quick_scan_age": None,
                "full_scan_end_time": None,
                "quick_scan_end_time": None,
                "signature_last_updated": signature_last_updated,
                "signature_version": signature_version,
                "tamper_protection_enabled": None,  # Not directly exposed in mdatp health
                "vendor": "defender",
                "mode": (
                    "passive"
                    if health_data.get("passive_mode_enabled") is True
                    else "normal"
                ),
                # The vendor leg runs ``mdatp scan custom`` (malware_scan_legs).
                "on_demand_scan": True,
            }

            self.logger.info(
                "Detected Microsoft Defender for Endpoint on macOS (version: %s, enabled: %s, licensed: %s)",
                product_version,
                realtime_protection,
                licensed,
            )

            return antivirus_info

        except subprocess.TimeoutExpired:
            self.logger.error(
                _("Timeout while querying Microsoft Defender status on macOS")
            )
            return None
        except Exception as error:
            self.logger.error(
                _("Error detecting Microsoft Defender on macOS: %s"),
                error,
                exc_info=True,
            )
            return None

    def _parse_macos_datetime(self, datetime_str: Optional[str]) -> Optional[str]:
        """
        Parse macOS datetime string and convert to ISO format.

        Args:
            datetime_str: macOS datetime string

        Returns:
            ISO format datetime string or None
        """
        if not datetime_str:
            return None

        try:
            # Try various common macOS date formats
            for fmt in [
                "%b %d, %Y at %I:%M:%S %p",  # mdatp format: "Oct 10, 2025 at 06:15:49 PM"
                "%Y-%m-%d %H:%M:%S",  # Standard format
                "%Y-%m-%dT%H:%M:%S",  # ISO format
                "%Y-%m-%dT%H:%M:%S.%f",  # ISO with microseconds
                "%a %b %d %H:%M:%S %Y",  # ctime format
                "%Y-%m-%d %H:%M:%S %z",  # With timezone
            ]:
                try:
                    parsed_dt = datetime.strptime(datetime_str.strip(), fmt)
                    return parsed_dt.isoformat()
                except ValueError:
                    continue

            # If parsing failed, try to return as-is if it looks like ISO
            if "T" in datetime_str or "-" in datetime_str:
                return datetime_str.strip()

            self.logger.warning(
                _("Could not parse macOS datetime string: %s"), datetime_str
            )
            return None

        except Exception as error:
            self.logger.error(
                _("Error parsing macOS datetime %s: %s"), datetime_str, error
            )
            return None
