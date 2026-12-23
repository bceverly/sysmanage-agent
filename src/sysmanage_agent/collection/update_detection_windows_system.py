#!/usr/bin/env python3
# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Windows System Update Detection Module for SysManage Agent

This module handles detection of Windows system updates:
- Windows Update (OS patches, security updates, cumulative updates)
- Windows version upgrades (feature updates)
"""

import json
import logging
import platform
import re
import subprocess  # nosec B404

from src.i18n import _
from src.sysmanage_agent.core.bounded_subprocess import run_bounded

logger = logging.getLogger(__name__)

# Microsoft Defender security-intelligence (definition) updates are not
# reported as available updates (Bryan, 2026-12-20).  Microsoft publishes
# several a day and Windows installs them itself, so the list always showed
# the next one: noise.  Their age shows on the host's antivirus details
# instead (commercial antivirus status), flagged when it goes stale.
# Matched by the Windows Update classification "Definition Updates" (its
# category id, the same in every language, or its English name), else by
# the knowledge-base articles Microsoft publishes them under: KB2267602
# (Defender Antivirus), KB2461484 (Security Essentials), KB915597 (the older
# Windows Defender) and KB2310138 (Forefront Endpoint Protection).
DEFINITION_UPDATES_CATEGORY_ID = "e0789628-ce08-4437-be74-2495b842f43b"
DEFINITION_UPDATES_CATEGORY = "definition updates"
_DEFINITION_KB = re.compile(r"\bKB(?:2267602|2461484|915597|2310138)\b", re.IGNORECASE)
_DEFINITION_TITLE = re.compile(
    r"^(?:Security Intelligence|Definition) Update for ", re.IGNORECASE
)


def _definition_category(category) -> bool:
    if not isinstance(category, dict):
        return False
    if str(category.get("Id") or "").strip().lower() == DEFINITION_UPDATES_CATEGORY_ID:
        return True
    return (
        str(category.get("Name") or "").strip().lower() == DEFINITION_UPDATES_CATEGORY
    )


# The Windows Update classification "Security Updates" (the same id in every
# language).  An update is a security update when it is in it, or when the
# Microsoft Security Response Center rated it Critical or Important.  The old
# test also took "kb" or "cumulative" anywhere in the title, which almost
# every update has (the Malicious Software Removal Tool, .NET previews).
SECURITY_UPDATES_CATEGORY_ID = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
_SECURITY_SEVERITIES = ("critical", "important")


def _security_category(category) -> bool:
    if isinstance(category, dict):
        if (
            str(category.get("Id") or "").strip().lower()
            == SECURITY_UPDATES_CATEGORY_ID
        ):
            return True
        category = category.get("Name") or ""
    return str(category).strip().lower() == "security updates"


def is_security_update(update) -> bool:
    """Is this Windows Update entry a security update?"""
    if not isinstance(update, dict):
        return False
    categories = update.get("Categories") or []
    if isinstance(categories, (dict, str)):
        categories = [categories]
    if isinstance(categories, list) and any(map(_security_category, categories)):
        return True
    severity = str(update.get("SeverityText") or "").strip().lower()
    return severity in _SECURITY_SEVERITIES


def is_definition_update(update) -> bool:
    """Is this Windows Update entry a Defender definition update?"""
    if not isinstance(update, dict):
        return False
    categories = update.get("Categories") or []
    if isinstance(categories, dict):
        categories = [categories]
    if isinstance(categories, list) and any(map(_definition_category, categories)):
        return True
    title = str(update.get("Title") or "")
    return bool(_DEFINITION_KB.search(title) or _DEFINITION_TITLE.match(title))


class WindowsSystemDetectorMixin:
    """Mixin class for Windows system update detection."""

    def _detect_windows_system_updates(self):
        """Detect Windows system updates from Windows Update using PowerShell."""
        try:
            logger.debug("Detecting Windows system updates")

            result = self._run_windows_update_query()

            if not (result.returncode == 0 and result.stdout.strip()):
                return

            output = result.stdout.strip()

            if output.startswith("ERROR:"):
                logger.warning(_("Windows Update detection failed: %s"), output[6:])
                return

            self._parse_windows_update_output(output)

        except subprocess.TimeoutExpired:
            logger.warning(_("Windows Update detection timed out"))
        except Exception as error:
            logger.exception(
                _("Failed to detect Windows system updates: %s"), str(error)
            )

    def _run_windows_update_query(self):
        """Run the PowerShell command to query available Windows updates."""
        powershell_cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            """
            try {
                # Import the module for Windows Update
                if (Get-Module -ListAvailable -Name PSWindowsUpdate) {
                    Import-Module PSWindowsUpdate -ErrorAction SilentlyContinue
                    $updates = Get-WUList -MicrosoftUpdate
                } else {
                    # Fallback to WUApiLib COM object
                    $session = New-Object -ComObject Microsoft.Update.Session
                    $searcher = $session.CreateUpdateSearcher()
                    $searchResult = $searcher.Search("IsInstalled=0")
                    $updates = $searchResult.Updates
                }

                $updateList = @()
                foreach($update in $updates) {
                    $categories = @()
                    if ($update.Categories) {
                        foreach($cat in $update.Categories) {
                            $categories += @{ Name = $cat.Name; Id = $cat.CategoryID }
                        }
                    }

                    $updateInfo = @{
                        Title = $update.Title
                        Description = $update.Description
                        Categories = $categories
                        IsDownloaded = $update.IsDownloaded
                        SizeInBytes = $update.MaxDownloadSize
                        SeverityText = if($update.MsrcSeverity) { $update.MsrcSeverity } else { "Unknown" }
                        UpdateID = $update.Identity.UpdateID
                        RevisionNumber = $update.Identity.RevisionNumber
                    }
                    $updateList += $updateInfo
                }

                $updateList | ConvertTo-Json -Depth 3
            } catch {
                Write-Output "ERROR: $($_.Exception.Message)"
            }
            """,
        ]

        return run_bounded(  # nosec B603, B607
            powershell_cmd,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            creationflags=(
                subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
            ),
        )

    def _parse_windows_update_output(self, output):
        """Parse the JSON output from the Windows Update PowerShell query.

        Processes the raw JSON output, classifies each update, and appends
        the results to self.available_updates.
        """
        try:
            updates_data = json.loads(output) if output != "null" else []
            if not isinstance(updates_data, list):
                updates_data = [updates_data] if updates_data else []

            skipped = 0
            for update in updates_data:
                if is_definition_update(update):
                    skipped += 1
                    continue
                update_entry = self._classify_windows_update(update)
                logger.info(
                    "Windows Update detected: '%s' with UpdateID='%s'",
                    update_entry["package_name"],
                    update_entry["update_id"],
                )
                self.available_updates.append(update_entry)

            logger.debug(
                "Found %d Windows system updates (%d Defender definition updates "
                "left out: Windows installs those itself)",
                len(updates_data) - skipped,
                skipped,
            )

        except json.JSONDecodeError as error:
            logger.warning(_("Failed to parse Windows Update output: %s"), str(error))

    def _classify_windows_update(self, update):
        """Classify a single Windows update and return a structured entry.

        Determines the update type (security vs regular) based on categories,
        severity, and title keywords.
        """
        is_security = is_security_update(update)

        return {
            "package_name": update.get("Title", "Unknown Update"),
            "current_version": "installed",
            "available_version": f"Rev.{update.get('RevisionNumber', 'unknown')}",
            "package_manager": "Windows Update",
            "update_type": "security" if is_security else "regular",
            # What the server stores and counts (it never read update_type):
            # every Windows update was an "enhancement" there before
            # (lab, 2026-12-23).
            "is_security_update": is_security,
            "description": update.get("Description", ""),
            "size": self._format_size_mb(update.get("SizeInBytes", 0)),
            "categories": update.get("Categories", ""),
            "severity": update.get("SeverityText", "Unknown"),
            "is_downloaded": update.get("IsDownloaded", False),
            "update_id": update.get("UpdateID", ""),
        }

    @staticmethod
    def _extract_category_text(categories):
        """Extract a lowercase text representation from update categories.

        Handles both list and string formats for the categories field.
        """
        if isinstance(categories, list):
            return " ".join(
                cat.get("Name", "") if isinstance(cat, dict) else str(cat)
                for cat in categories
            ).lower()
        return str(categories).lower()

    def _detect_windows_version_upgrades(self):
        """Detect Windows version upgrades using Windows Update."""
        try:
            # PowerShell command to check for feature updates (major version upgrades)
            powershell_cmd = """
            Get-WUList -MicrosoftUpdate | Where-Object {
                $_.Title -match "Feature update|Version upgrade|Windows 11|Windows 10" -and
                $_.Size -gt 1GB
            } | Select-Object Title, Size | ConvertTo-Json
            """

            result = run_bounded(  # nosec B603, B607
                ["powershell", "-Command", powershell_cmd],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )

            if result.returncode == 0 and result.stdout.strip():
                try:
                    updates = json.loads(result.stdout)
                    if not isinstance(updates, list):
                        updates = [updates]

                    for update in updates:
                        title = update.get("Title", "")
                        size = update.get("Size", 0)

                        # Get current Windows version
                        version_result = run_bounded(  # nosec B603, B607
                            [
                                "powershell",
                                "-Command",
                                "(Get-ComputerInfo).WindowsVersion",
                            ],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            check=False,
                        )
                        current_version = (
                            version_result.stdout.strip()
                            if version_result.returncode == 0
                            else "Unknown"
                        )

                        self.available_updates.append(
                            {
                                "package_name": "windows-feature-update",
                                "current_version": current_version,
                                "available_version": title,
                                "package_manager": "windows-upgrade",
                                "is_security_update": True,  # Always security for OS upgrades
                                "is_system_update": True,
                                "update_size": size,
                                "repository": "windows-update",
                                "requires_reboot": True,
                            }
                        )

                except json.JSONDecodeError:
                    logger.debug("Could not parse Windows upgrade JSON output")

        except Exception as error:
            logger.exception(
                _("Failed to detect Windows version upgrades: %s"), str(error)
            )
