# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Release-upgrade commands that need more than one line (ROADMAP 28.16).

Split out of ``release_upgrade`` for the file-length limit:

* **leapp** (RHEL, Rocky, Alma, Oracle, CentOS Stream): the prerequisites
  are checked before anything runs, and a host that cannot upgrade is told
  why -- leapp goes one major release at a time (7 -> 8 -> 9 -> 10), and on
  anything but RHEL itself it comes from the ELevate project's repository,
  which must be added first.  ``leapp preupgrade`` runs before ``leapp
  upgrade`` so an inhibitor stops the job with a pointer to leapp's report.
* **FreeBSD**: the merge-free copy of freebsd-update.conf.
* **macOS** (Intel only): ``softwareupdate --fetch-full-installer`` and the
  installer's ``startosinstall --nointeraction``.  On Apple Silicon
  ``startosinstall`` needs a volume owner's password (``--user`` /
  ``--stdinpass``): refused with that reason unless the server sent one
  (``macos_volume_owner``, run by ``system_control``).
* **Windows** (client editions): the feature update Windows Update offers,
  through the ``Microsoft.Update.Session`` COM API (no PSWindowsUpdate, no
  automatic reboot from the API; the script schedules one when needed).
  Windows Server has no feature updates.
"""

import base64
import glob
import os
import platform
import re
import shlex
import shutil
from typing import Callable, Dict, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import elevate_shell

MACOS = "macos-startosinstall"
WINDOWS = "windows-feature-update"

# leapp's upgrade paths: from this EL major to the next.
LEAPP_FROM_MAJORS = (7, 8, 9)
# os-release ID -> the ELevate data package (leapp-data-<name>).  RHEL
# gets leapp from its own repositories and needs no data package.
ELEVATE_DATA = {
    "almalinux": "almalinux",
    "alma": "almalinux",
    "rocky": "rocky",
    "ol": "oraclelinux",
    "centos": "centos",
}
YUM_REPOS = "/etc/yum.repos.d"
FREEBSD_CONF_NAME = "freebsd-update-nomerge.conf"
LEAPP_REPORT = "/var/log/leapp/leapp-report.txt"

# The Windows Update classification "Upgrades" (feature updates).
WU_UPGRADES = "3689BDC8-B205-4AF4-8D4B-A63924C5E9D5"


def _major(version: str) -> Optional[int]:
    match = re.match(r"^(\d+)", str(version or ""))
    return int(match.group(1)) if match else None


def elevate_repo_present(repo_dir: Optional[str] = None) -> bool:
    """A yum repository that provides leapp (ELevate, or a vendor's own
    leapp repository) is configured.  A file read only."""
    for path in sorted(glob.glob(os.path.join(repo_dir or YUM_REPOS, "*.repo"))):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read().lower()
        except OSError:
            continue
        if "elevate" in text or "leapp" in text:
            return True
    return False


def leapp_available(
    ident: Dict[str, str],
    lookup: Callable[[str], Optional[str]] = shutil.which,
    repo_dir: Optional[str] = None,
) -> bool:
    """leapp is installed, or this host can install it: RHEL from its own
    repositories (dnf or yum present), the others from ELevate."""
    if lookup("leapp"):
        return True
    if ident.get("id") == "rhel":
        return bool(lookup("dnf") or lookup("yum"))
    return elevate_repo_present(repo_dir)


def leapp_target(ident: Dict[str, str]) -> Optional[str]:
    """The release leapp would upgrade this host to (its next major)."""
    major = _major(ident.get("version", ""))
    if major in LEAPP_FROM_MAJORS:
        return str(major + 1)
    return None


def leapp_problem(
    ident: Dict[str, str],
    to_version: Optional[str],
    lookup: Callable[[str], Optional[str]] = shutil.which,
    repo_dir: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """``(target, None)`` when leapp can run here, else ``(None, reason)``."""
    current = ident.get("version", "")
    major = _major(current)
    if major is not None and major not in LEAPP_FROM_MAJORS:
        return (
            None,
            _("leapp has no in-place upgrade from release %s of this distribution")
            % current,
        )
    target = str(to_version) if to_version else leapp_target(ident)
    wanted = _major(target or "")
    if major is not None and wanted is not None and wanted != major + 1:
        return None, _(
            "leapp upgrades only to the next major release (%(next)s), not %(target)s"
        ) % {"next": major + 1, "target": target}
    if not leapp_available(ident, lookup, repo_dir):
        return None, _(
            "leapp is not installed and no repository provides it; add the "
            "ELevate repository (https://wiki.almalinux.org/elevate/) first"
        )
    return target, None


def leapp_command(ident: Dict[str, str], target: Optional[str]) -> str:
    """Install leapp when needed, preupgrade (stop on an inhibitor), upgrade,
    reboot into the upgrade environment.  A bare major (``"9"``) lets leapp
    choose that release's default minor; ``9.6`` is passed as ``--target``."""
    packages = "leapp-upgrade"
    data = ELEVATE_DATA.get(ident.get("id", ""))
    if data:
        packages += f" leapp-data-{data}"
    installer = "dnf" if shutil.which("dnf") else "yum"
    install = elevate_shell(f"{installer} -y install {packages}")
    option = ""
    if target and "." in str(target):
        option = f" --target {shlex.quote(str(target))}"
    refusal = _("leapp found problems that block the upgrade; see %s") % LEAPP_REPORT
    return " && ".join(
        [
            f"(command -v leapp >/dev/null 2>&1 || {install})",
            "(PAGER=cat "
            + elevate_shell(f"leapp preupgrade{option}")
            + f" || {{ echo {shlex.quote(refusal)} >&2; exit 1; }})",
            "PAGER=cat " + elevate_shell(f"leapp upgrade{option}"),
            elevate_shell("shutdown -r +1"),
        ]
    )


def freebsd_conf_path() -> str:
    """The merge-free freebsd-update.conf, in the agent's state directory."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import backup_operations

    return os.path.join(backup_operations.default_state_dir(), FREEBSD_CONF_NAME)


def freebsd_conf_command(conf: str) -> str:
    """Write ``conf``: /etc/freebsd-update.conf with its MergeChanges lines
    replaced by one that matches no file, so nothing is merged."""
    target = shlex.quote(conf)
    return (
        f"sed '/^[[:space:]]*MergeChanges/d' /etc/freebsd-update.conf > {target}"
        f" && echo 'MergeChanges /nonexistent-sysmanage-nomerge/' >> {target}"
    )


def macos_refusal(machine: Optional[str] = None) -> Optional[str]:
    """Why this Mac cannot upgrade unattended, or None."""
    if (machine or platform.machine()) == "arm64":
        return _(
            "macOS upgrades on Apple Silicon need a volume owner's password; "
            "set it in SysManage (Set volume owner password) and try again"
        )
    return None


def _macos_command(to_version: Optional[str]) -> str:
    fetch = "softwareupdate --fetch-full-installer"
    if to_version:
        fetch += f" --full-installer-version {shlex.quote(str(to_version))}"
    return " && ".join(
        [
            fetch,
            'app="$(ls -dt /Applications/Install\\ macOS*.app | head -n 1)"',
            '"$app/Contents/Resources/startosinstall" --agreetolicense '
            "--nointeraction --forcequitapps",
        ]
    )


def windows_refusal(edition: Optional[str] = None) -> Optional[str]:
    """Why this Windows cannot take a feature update, or None."""
    if edition is None:
        edition = getattr(platform, "win32_edition", lambda: "")() or ""
    if "server" in edition.lower():
        return _(
            "Windows Server has no feature updates; an in-place upgrade needs "
            "the installation media"
        )
    return None


def windows_script(
    to_version: Optional[str], title: Optional[str] = None, reboot: bool = True
) -> str:
    """The PowerShell that searches, downloads and installs the offered
    feature update and schedules a reboot when it needs one.

    ``title``: install exactly the update of that title (the apply path
    passes the row the update scan reported, 28.16 A20); ``reboot=False``
    leaves the reboot to the caller (apply_updates reports it instead)."""
    title_filter = ""
    if title:
        exact = str(title).replace("'", "''")
        title_filter = f" | Where-Object {{ $_.Title -eq '{exact}' }}"
    elif to_version:
        version = str(to_version).replace("'", "")
        title_filter = f" | Where-Object {{ $_.Title -like '*{version}*' }}"
    reboot_line = (
        "if ($result.RebootRequired) { shutdown.exe /r /t 60 /c "
        "'SysManage: feature update' }"
        if reboot
        else "if ($result.RebootRequired) { Write-Output 'Reboot required' }"
    )
    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            "$session = New-Object -ComObject Microsoft.Update.Session",
            "$session.ClientApplicationID = 'SysManage'",
            "$query = \"IsInstalled=0 and Type='Software' and CategoryIDs contains "
            f"'{WU_UPGRADES}'\"",
            "$found = @($session.CreateUpdateSearcher().Search($query).Updates)"
            + title_filter,
            "if ($found.Count -eq 0) { Write-Output 'Windows Update offers no "
            "feature update to this host'; exit 3 }",
            "$updates = New-Object -ComObject Microsoft.Update.UpdateColl",
            "foreach ($u in $found) { if (-not $u.EulaAccepted) { $u.AcceptEula() };"
            " [void]$updates.Add($u); Write-Output ('Feature update: ' + $u.Title) }",
            "$downloader = $session.CreateUpdateDownloader()",
            "$downloader.Updates = $updates",
            "[void]$downloader.Download()",
            "$installer = $session.CreateUpdateInstaller()",
            "$installer.Updates = $updates",
            "$installer.ForceQuiet = $true",
            "$result = $installer.Install()",
            "Write-Output ('Result code: ' + $result.ResultCode)",
            "if ($result.ResultCode -ne 2 -and $result.ResultCode -ne 3) { exit 1 }",
            reboot_line,
        ]
    )


def windows_encoded(script: str) -> str:
    """``-EncodedCommand``'s argument: the script, UTF-16LE, base64."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def _windows_command(to_version: Optional[str]) -> str:
    encoded = windows_encoded(windows_script(to_version)).encode("ascii")
    return (
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        f"-EncodedCommand {encoded.decode('ascii')}"
    )


def desktop_command(
    method: str,
    to_version: Optional[str],
    machine: Optional[str] = None,
    edition: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """(command, error) for macOS and Windows."""
    if method == MACOS:
        refusal = macos_refusal(machine)
        return (None, refusal) if refusal else (_macos_command(to_version), None)
    refusal = windows_refusal(edition)
    return (None, refusal) if refusal else (_windows_command(to_version), None)
