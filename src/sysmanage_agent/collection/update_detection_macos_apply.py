# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Applying updates on macOS (2026-11-23).

The macOS detector had no ``apply_updates`` at all, so EVERY update applied
to a Mac -- Homebrew included -- failed inside the agent with an
AttributeError.  This adds it, and the managers it routes to:

* ``homebrew`` and ``macos-upgrade`` -- the existing appliers;
* ``mac_app_store`` -- what ``softwareupdate --list`` reports (Safari, macOS
  point releases, Command Line Tools): ``softwareupdate --install <label>``,
  the label carried in ``bundle_id`` (and looked up again by title when an
  older agent's report has none);
* ``macports`` -- ``port -N upgrade <ports>``;
* ``mas`` -- App Store apps through the ``mas`` command-line tool:
  ``mas outdated`` to detect, ``mas upgrade <app id>`` to apply.
"""

import logging
import platform
import re
import subprocess  # nosec B404
from typing import Dict, List, Optional, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.operations import macos_volume_owner as volume_owner
from src.i18n import _

from .update_apply_batch import run_batch

logger = logging.getLogger(__name__)


# The macOS updates softwareupdate installs (point releases and upgrades).
_OS_MANAGERS = ("mac_app_store", "macos-upgrade")


def owner_password_refusal(error: str, machine: Optional[str] = None) -> bool:
    """softwareupdate stopped at a password prompt on an Apple Silicon Mac:
    installing macOS there needs a volume owner's password (or an MDM
    server's authorization), even as root.  macbookair, 2026-12-03: the
    download and preparation ran for 12 minutes, then the install asked
    "Password:" and quit, and that prompt was all the server was told."""
    machine = machine if machine is not None else platform.machine()
    return machine == "arm64" and "password" in (error or "").lower()


def explain_owner_password(
    results: Dict, machine: Optional[str] = None, problem: Optional[str] = None
) -> None:
    """Replace a bare password prompt in a failed macOS update with what it
    means and what to do.  ``problem``: why a volume owner password the
    server sent could not be used."""
    for entry in results.get("failed_packages") or []:
        if entry.get("reason") == volume_owner.REASON_REFUSED:
            continue
        if entry.get("package_manager") in _OS_MANAGERS and owner_password_refusal(
            entry.get("error", ""), machine
        ):
            if problem:
                entry["reason"] = volume_owner.REASON_UNAVAILABLE
                entry["error"] = problem
                continue
            entry["reason"] = "needs_volume_owner"
            entry["error"] = _(
                "This Mac needs a volume owner's password to install macOS "
                "updates. Set it on the host's page in SysManage (Set volume "
                "owner password), or install the update from System Settings > "
                "General > Software Update on the Mac."
            )


def _mas_line(line: str) -> Optional[Tuple[str, str, str, str]]:
    """``497799835 Xcode (15.0 -> 15.1)`` -> (id, name, current, available).
    String splitting, not a regex: no backtracking on odd lines."""
    start = line.rfind(" (")
    if not line.endswith(")") or start < 0:
        return None
    head = line[:start].split(None, 1)
    if len(head) != 2:
        return None
    app_id, name = head
    inner = line[start + 2 : -1]
    versions = [part.strip() for part in inner.split("->")]
    if (
        not app_id.isdigit()
        or not name.strip()
        or len(versions) != 2
        or not all(versions)
    ):
        return None
    if any(" " in v for v in versions):
        return None
    return app_id, name.strip(), versions[0], versions[1]


def parse_mas_outdated(output: str) -> List[Dict]:
    """App Store updates from ``mas outdated``."""
    updates = []
    for line in (output or "").splitlines():
        found = _mas_line(line.strip())
        if found:
            app_id, name, current, available = found
            updates.append({
                "package_name": name,
                "bundle_id": app_id,
                "current_version": current,
                "available_version": available,
                "package_manager": "mas",
                "is_security_update": False,
                "is_system_update": False,
            })  # fmt: skip
    return updates


def _as_root(argv: List[str]) -> List[str]:
    return elevate(argv)


class MacOSApplyMixin:
    """``apply_updates`` for the macOS detector."""

    # The encrypted volume owner password the command carried (set by
    # operations/update_operations), opened only while the batch installs.
    volume_owner = None
    _volume_owner_credential = None

    def _detect_mas_updates(self):
        try:
            result = subprocess.run(  # nosec B603, B607
                ["mas", "outdated"], capture_output=True, text=True, timeout=120,
                check=False,
            )  # fmt: skip
            if result.returncode == 0:
                self.available_updates.extend(parse_mas_outdated(result.stdout))
        except Exception as error:  # pylint: disable=broad-exception-caught
            logger.exception(_("Failed to detect App Store updates: %s"), str(error))

    def _softwareupdate_labels(self) -> Dict[str, str]:
        """{title: label} from a fresh ``softwareupdate --list``."""
        labels: Dict[str, str] = {}
        try:
            out = subprocess.run(  # nosec B603, B607
                ["softwareupdate", "--list"], capture_output=True, text=True,
                timeout=120, check=False,
            ).stdout  # fmt: skip
        except (OSError, subprocess.SubprocessError):
            return labels
        label: Optional[str] = None
        for line in out.splitlines():
            found = re.match(r"\s*+\*\s++Label:\s(.+)", line)
            if found:
                label = found.group(1).strip()
                continue
            title = re.match(r"\s*+Title:\s([^,]+)", line)
            if title and label:
                labels[title.group(1).strip()] = label
                label = None
        return labels

    def _apply_softwareupdate_updates(self, packages: List[Dict], results: Dict):
        known = None
        for package in packages:
            label = package.get("bundle_id") or package.get("label")
            if not label:
                known = known if known is not None else self._softwareupdate_labels()
                label = known.get(package["package_name"])
            if not label:
                results["failed_packages"].append({
                    "package_name": package["package_name"],
                    "package_manager": "mac_app_store",
                    "error": _("Software Update no longer lists this update."),
                })  # fmt: skip
                continue
            if self._volume_owner_credential is not None:
                self._install_as_owner(dict(package, bundle_id=label), label,
                                       results, "mac_app_store")  # fmt: skip
                continue
            run_batch("mac_app_store",
                      [_as_root(["softwareupdate", "--install", label, "--agree-to-license"])],
                      [package], results, timeout=3600)  # fmt: skip

    def _install_as_owner(self, package: Dict, label: str, results: Dict, manager: str):
        """One macOS update as the volume owner (Apple Silicon)."""
        installed, error = volume_owner.install_label(
            label, self._volume_owner_credential, timeout=7200
        )
        if installed:
            results["updated_packages"].append({
                "package_name": package["package_name"],
                "old_version": package.get("current_version"),
                "new_version": package.get("available_version"),
                "package_manager": manager,
            })  # fmt: skip
            return
        entry = {"package_name": package["package_name"],
                 "package_manager": manager, "error": error}  # fmt: skip
        if error == volume_owner.refused_text():
            entry["reason"] = volume_owner.REASON_REFUSED
        results["failed_packages"].append(entry)

    def _apply_with_volume_owner(
        self, packages: List[Dict], results: Dict, manager: str
    ):
        """``macos-upgrade`` rows: the version is the softwareupdate label."""
        for package in packages:
            label = package.get("available_version") or package.get("package_name")
            self._install_as_owner(package, str(label), results, manager)

    def _apply_macports_updates(self, packages: List[Dict], results: Dict):
        names = [p["package_name"] for p in packages]
        run_batch("macports", [_as_root(["port", "-N", "upgrade", *names])],
                  packages, results)  # fmt: skip

    def _apply_mas_updates(self, packages: List[Dict], results: Dict):
        ids = [p.get("bundle_id") or p["package_name"] for p in packages]
        run_batch("mas", [["mas", "upgrade", *ids]], packages, results, timeout=3600)

    @staticmethod
    def _by_manager(packages: List[Dict]) -> Dict[str, List[Dict]]:
        grouped: Dict[str, List[Dict]] = {}
        for pkg in packages:
            if "package_name" not in pkg and "name" in pkg:
                pkg = {**pkg, "package_name": pkg["name"]}
            grouped.setdefault(pkg.get("package_manager", "unknown"), []).append(pkg)
        return grouped

    @staticmethod
    def _fail_all(results: Dict, manager: str, pkg_list: List[Dict], error: str):
        for pkg in pkg_list:
            results["failed_packages"].append({
                "package_name": pkg.get("package_name"),
                "package_manager": manager, "error": error,
            })  # fmt: skip

    def _refuse_os_updates(self, packages: List[Dict], results: Dict, problem: str):
        rest = []
        for manager, pkg_list in self._by_manager(packages).items():
            if manager not in _OS_MANAGERS:
                rest.extend(pkg_list)
                continue
            for pkg in pkg_list:
                results["failed_packages"].append({
                    "package_name": pkg.get("package_name"), "package_manager": manager,
                    "error": problem, "reason": volume_owner.REASON_UNAVAILABLE,
                })  # fmt: skip
        return rest

    def _run_managers(self, dispatch: Dict, packages: List[Dict], results: Dict):
        for manager, pkg_list in self._by_manager(packages).items():
            handler = dispatch.get(manager)
            if handler is None:
                self._fail_all(results, manager, pkg_list,
                               f"Unsupported package manager: {manager}")  # fmt: skip
                continue
            try:
                handler(pkg_list, results)
            except Exception as error:  # pylint: disable=broad-exception-caught
                logger.exception(
                    _("Failed to apply %s updates: %s"), manager, str(error)
                )
                self._fail_all(results, manager, pkg_list, str(error))

    @staticmethod
    def _needs_reboot(packages: List[Dict]) -> bool:
        return any(p.get("package_manager") in ("mac_app_store", "macos-upgrade")
                   and p.get("requires_restart") for p in packages)  # fmt: skip

    def apply_updates(self, packages: List[Dict] = None) -> Dict:
        """Apply the requested updates, grouped by package manager."""
        packages = packages or []
        results: Dict = {"updated_packages": [], "failed_packages": [],
                         "requires_reboot": False, "timestamp": ""}  # fmt: skip
        dispatch = {
            "homebrew": self._apply_homebrew_updates,
            "macos-upgrade": self._apply_macos_upgrade_updates,
            "mac_app_store": self._apply_softwareupdate_updates,
            "macports": self._apply_macports_updates,
            "mas": self._apply_mas_updates,
        }
        envelope, self.volume_owner = self.volume_owner, None
        credential, problem = volume_owner.credential_from(
            {volume_owner.PARAMETER: envelope}
        )
        self._volume_owner_credential = credential
        if problem:
            # Sent but unusable: say why now, not after a 12-minute download
            # that stops at the password prompt.
            packages = self._refuse_os_updates(packages, results, problem)
        try:
            self._run_managers(dispatch, packages, results)
        finally:
            if credential is not None:
                credential.wipe()
            self._volume_owner_credential = None
        explain_owner_password(results, problem=problem)
        results["requires_reboot"] = self._needs_reboot(packages)
        return results
