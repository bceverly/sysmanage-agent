# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Is this host's package manager able to install anything, and if not, fix it
(server: the hosts grid's "Package manager needs repair", 2026-11-13).

Production, 2026-11-13: an update that stopped the agent mid-upgrade left
dpkg interrupted on eight hosts, and from then on every update sent to them
failed with "dpkg was interrupted, you must manually run 'sudo dpkg
--configure -a'" -- while the hosts looked healthy.  So each update scan
also says whether the package manager needs repairing, and why:

* dpkg (Debian, Ubuntu): an interrupted run (``/var/lib/dpkg/updates`` holds
  files) or packages ``dpkg --audit`` reports half-installed or unconfigured.
  Repair: ``dpkg --configure -a``, then ``apt-get install -f``.
* dnf (Fedora, EL): ``dnf check`` reports broken dependencies or duplicates.
  Reported, not repaired: which package to keep is the operator's call.
* pkg (FreeBSD): ``pkg check -d`` reports missing dependencies.
  Repair: ``pkg check -d -y`` installs them.
* pacman (Arch, 28.16 C20): a lock file left by a pacman that is no longer
  running blocks every install.  Repair: remove that lock.  ``pacman -Dk``
  (database consistency) is reported, not repaired.
* apk (Alpine): ``apk fix --simulate`` lists packages left in error.
  Repair: ``apk fix``.
* zypper (openSUSE, SLES, 28.16 C20): ``zypper verify --dry-run`` reports
  installed packages whose dependencies are not satisfied.  Reported, not
  repaired: zypper settles a conflict by removing packages, which is the
  operator's call, as for dnf.  (``rpm -Va`` is not used: it flags every
  configuration file an administrator edited, which is not breakage.)
* pkg_add (OpenBSD): ``pkg_check -I -n -x`` checks the package database
  against the installed files without changing anything.  Reported only:
  ``pkg_check``'s fixes delete packages and files.
* pkgsrc (NetBSD): ``pkg_admin check`` verifies every installed file's
  checksum against the package database.  Reported only: a changed file is
  repaired by reinstalling its package, the operator's call.

The dpkg, dnf, pkg, pacman and apk checks run unprivileged and only read; the
zypper, pkg_check and pkg_admin checks read through sudo (doas on OpenBSD),
because they read files and locks only root may, by rules the package grants
for exactly those commands.  Only the repairs change anything.  Elsewhere
(macOS, Windows) there is no package database and nothing is reported as
wrong, and ``repair_package_manager`` is not advertised wherever there is no
repair (dnf, zypper and the BSDs' base tools included).
"""

import os
import platform
import re
import shutil
import subprocess  # nosec B404
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.core import root_files
from src.sysmanage_agent.core.agent_privileges import elevate
from src.i18n import _

DPKG_UPDATES = "/var/lib/dpkg/updates"
DPKG_STATUS = "/var/lib/dpkg/status"
PACMAN_LOCK = "/var/lib/pacman/db.lck"
# dpkg states that mean a package is part-way installed or removed.
_DPKG_UNFINISHED = ("half-installed", "unpacked", "half-configured",
                    "triggers-awaited", "triggers-pending")  # fmt: skip
CHECK_SECONDS = 120
# pkg_check and pkg_admin read every installed file's checksum.
VERIFY_SECONDS = 900
REPAIR_SECONDS = 1800
ZYPPER_SATISFIED = "Dependencies of all installed packages are satisfied"
ZYPPER_LOCKED = "System management is locked"
# Lines pkg_check and pkg_admin print about a damaged package (C locale).
_BSD_PROBLEM = re.compile(
    r"\b(missing|bogus|corrupt\w*|wrong|inconsistent|mismatch\w*|fails?|"
    r"not on filesystem|does not exist|doesn't exist|not found|error)\b",
    re.IGNORECASE,
)

Run = Callable[[List[str], int], Tuple[int, str]]


def _run(argv: List[str], timeout: int) -> Tuple[int, str]:
    try:
        # The C locale: the checks read the tools' English messages (sudo
        # keeps LC_ALL through its default env_keep).
        done = subprocess.run(  # nosec B603
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=dict(os.environ, LC_ALL="C"),
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)
    return done.returncode, (done.stdout or "") + (done.stderr or "")


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:240]
    return ""


def _manager(
    which: Callable = shutil.which, system: Optional[str] = None
) -> Optional[str]:
    system = system or platform.system()
    if system in _BSD_TOOLS:
        manager, tool = _BSD_TOOLS[system]
        return manager if which(tool) or os.path.exists(f"/usr/sbin/{tool}") else None
    if system != "Linux":
        return None
    for manager in ("dpkg", "dnf", "pacman", "apk", "zypper"):
        if which(manager):
            return manager
    return None


# OS -> (manager name reported, the program its check needs).
_BSD_TOOLS = {
    "FreeBSD": ("pkg", "pkg"),
    "OpenBSD": ("pkg_add", "pkg_check"),
    "NetBSD": ("pkgsrc", "pkg_admin"),
}


def check(
    run: Run = _run,
    which: Callable = shutil.which,
    listdir: Callable = os.listdir,
    system: Optional[str] = None,
) -> Dict[str, Any]:
    """``{"manager", "needs_repair", "reason", "repairable"}``; ``manager``
    None where nothing is checked."""
    manager = _manager(which, system)
    found: Dict[str, Any] = {
        "manager": manager,
        "needs_repair": False,
        "reason": None,
        "repairable": repair_steps(manager) is not None,
    }
    reason = _PROBES[manager](run, listdir) if manager in _PROBES else None
    if reason:
        found.update(needs_repair=True, reason=reason)
    return found


def _dpkg_problem(run: Run, listdir: Callable) -> Optional[str]:
    try:
        interrupted = bool(listdir(DPKG_UPDATES))
    except OSError:
        interrupted = False
    if interrupted:
        return _("dpkg was interrupted")
    code, out = run(["dpkg", "--audit"], CHECK_SECONDS)
    if code == 0:
        return _first_line(out) if out.strip() else None
    # dpkg 1.22 (Ubuntu 26.04) refuses --audit without root ("unable to check
    # lock file"), and the agent runs unprivileged: the check found nothing,
    # whatever was half-installed (26.1 lab, 2026-11-16).  The status file
    # says the same thing and anyone may read it.
    unfinished = _dpkg_unfinished(DPKG_STATUS)
    if unfinished:
        return _("Packages not fully installed: %s") % ", ".join(unfinished[:5])
    return None


def _dpkg_unfinished(path: str) -> List[str]:
    """Packages dpkg's status file shows part-way installed or removed."""
    found, name = [], None
    try:
        with open(path, encoding="utf-8", errors="replace") as status:
            for line in status:
                if line.startswith("Package: "):
                    name = line[9:].strip()
                elif line.startswith("Status: ") and name:
                    if line.split()[-1] in _DPKG_UNFINISHED:
                        found.append(name)
    except OSError:
        return []
    return found


def unfinished_packages(path: str = DPKG_STATUS) -> List[str]:
    """dpkg's part-way installed or removed packages (collection/
    boot_safety.py asks whether any of them is part of booting)."""
    return _dpkg_unfinished(path)


def _dnf_problem(run: Run, _listdir: Callable) -> Optional[str]:
    code, out = run(["dnf", "-q", "check"], CHECK_SECONDS)
    return _first_line(out) if code != 0 and out.strip() else None


def _pkg_problem(run: Run, _listdir: Callable) -> Optional[str]:
    code, out = run(["pkg", "check", "-d", "-n"], CHECK_SECONDS)
    if (code != 0 or "missing" in out.lower()) and out.strip():
        return _first_line(out)
    return None


def _pacman_running(listdir: Callable) -> bool:
    """Is a pacman process alive (``/proc/<pid>/comm``)?"""
    try:
        pids = [name for name in listdir("/proc") if name.isdigit()]
    except OSError:
        return True  # cannot tell: never call a live lock stale
    for pid in pids:
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8") as comm:
                if comm.read().strip() == "pacman":
                    return True
        except OSError:
            continue
    return False


def _pacman_problem(run: Run, listdir: Callable) -> Optional[str]:
    if os.path.exists(PACMAN_LOCK) and not _pacman_running(listdir):
        return _(
            "pacman's lock file was left behind by a pacman that is no longer running"
        )
    code, out = run(["pacman", "-Dk"], CHECK_SECONDS)
    return _first_line(out) if code != 0 and out.strip() else None


def _apk_problem(run: Run, _listdir: Callable) -> Optional[str]:
    code, out = run(["apk", "fix", "--simulate"], CHECK_SECONDS)
    actions = [line for line in out.splitlines() if line.startswith("(")]
    if actions:
        return _("Packages need fixing: %s") % _first_line("\n".join(actions))
    return _first_line(out) if code != 0 and out.strip() else None


def _zypper_problem(run: Run, _listdir: Callable) -> Optional[str]:
    code, out = run(
        elevate(["zypper", "--non-interactive", "--no-refresh", "verify", "--dry-run"]),
        CHECK_SECONDS,
    )
    if ZYPPER_SATISFIED in out or ZYPPER_LOCKED in out:
        # Locked: another zypper (or PackageKit) is busy -- not breakage.
        return None
    for line in out.splitlines():
        text = line.strip()
        if text.startswith("Problem") or "nothing provides" in text:
            return text[:240]
    if "going to be" in out:
        return _("Installed packages have unmet dependencies")
    return _first_line(out) if code != 0 and out.strip() else None


# pkg_check / pkg_admin check read every installed file's checksum: on t480
# (OpenBSD) about 11 minutes, and it ran inside every hourly update check, so
# each update report reached the server 11 minutes late (2026-12-20).  Their
# answer is kept for a day, and asked again at once when the package
# database changes (an install, upgrade or removal).
VERIFY_CACHE_SECONDS = 24 * 3600
_PKG_DBS = {"pkg_check": "/var/db/pkg", "pkg_admin": "/usr/pkg/pkgdb"}
_verified: Dict[str, Tuple[float, float, Optional[str]]] = {}


def _db_stamp(tool: str) -> float:
    try:
        return os.stat(_PKG_DBS.get(tool, "/nonexistent")).st_mtime
    except OSError:
        return 0.0


def _bsd_problem(
    run: Run, argv: List[str], now: Callable[[], float] = time.monotonic
) -> Optional[str]:
    """The first line pkg_check / pkg_admin print about a damaged package
    (kept for VERIFY_CACHE_SECONDS while the package database is unchanged)."""
    tool, stamp = argv[0], _db_stamp(argv[0])
    kept = _verified.get(tool)
    if kept and kept[1] == stamp and now() - kept[0] < VERIFY_CACHE_SECONDS:
        return kept[2]
    reason = _bsd_verify(run, argv)
    _verified[tool] = (now(), stamp, reason)
    return reason


def _bsd_verify(run: Run, argv: List[str]) -> Optional[str]:
    code, out = run(elevate(argv), VERIFY_SECONDS)
    for line in out.splitlines():
        if _BSD_PROBLEM.search(line):
            return line.strip()[:240]
    return _first_line(out) if code != 0 and out.strip() else None


def _pkg_check_problem(run: Run, _listdir: Callable) -> Optional[str]:
    # -I: never ask; -n: change nothing; -x: no progress meter.
    return _bsd_problem(run, ["pkg_check", "-I", "-n", "-x"])


def _pkg_admin_problem(run: Run, _listdir: Callable) -> Optional[str]:
    return _bsd_problem(run, ["pkg_admin", "check"])


# What is wrong with each manager, or None: run, listdir -> reason.
_PROBES: Dict[str, Callable[[Run, Callable], Optional[str]]] = {
    "dpkg": _dpkg_problem,
    "dnf": _dnf_problem,
    "pkg": _pkg_problem,
    "pacman": _pacman_problem,
    "apk": _apk_problem,
    "zypper": _zypper_problem,
    "pkg_add": _pkg_check_problem,
    "pkgsrc": _pkg_admin_problem,
}


def _sudo(argv: List[str]) -> List[str]:
    return elevate(argv)


def repair_steps(manager: Optional[str]) -> Optional[List[List[str]]]:
    """What fixes it, or None where this agent does not repair it."""
    if manager == "dpkg":
        return [
            ["dpkg", "--configure", "-a"],
            ["apt-get", "install", "-f", "-y"],
        ]
    if manager == "pkg":
        return [["pkg", "check", "-d", "-y"]]
    if manager == "pacman":
        return [["rm", "-f", PACMAN_LOCK]]
    if manager == "apk":
        return [["apk", "fix"]]
    return None


def _repair_step(run: Run, argv: List[str]) -> Tuple[int, str]:
    """One repair step.  pacman's stale lock goes through the root helper
    where the agent elevates (no rm through sudo since 28.24)."""
    if argv == ["rm", "-f", PACMAN_LOCK] and root_files.use_helper():
        error = root_files.remove_file_sync(PACMAN_LOCK)
        return (1, error) if error else (0, "")
    return run(_sudo(argv), REPAIR_SECONDS)


def repair(run: Run = _run, **probe) -> Dict[str, Any]:
    """Repair the package manager, then check it again.  ``{"success",
    "health", "output"}``; ``reason`` ``not_repairable`` where there is no
    safe automatic repair (dnf) or nothing to check here."""
    before = check(run=run, **probe)
    steps = repair_steps(before["manager"])
    if steps is None:
        return {
            "success": False,
            "reason": "not_repairable",
            "health": before,
            "output": "",
        }
    # Every step runs, whatever the one before it said: ``dpkg --configure
    # -a`` stops at "dependency problems" when what an interrupted run was
    # installing is missing, and ``apt-get install -f`` is what fetches it
    # and finishes the job (lab, 2026-11-19).  The check afterwards decides.
    steps_log, failed = [], False
    for argv in steps:
        code, out = _repair_step(run, argv)
        steps_log.append(f"$ {' '.join(argv)}\n{out.strip()}")
        failed = failed or code != 0
    after = check(run=run, **probe)
    if not after["needs_repair"]:
        reason = None
    else:
        reason = "repair_failed" if failed else "still_broken"
    return {
        "success": not after["needs_repair"],
        "reason": reason,
        "health": after,
        "output": "\n".join(steps_log)[-2000:],
    }


def unavailable_reason(
    lookup: Optional[Callable] = None, system: Optional[str] = None
) -> Optional[str]:
    """Where this agent can repair the package manager: dpkg, FreeBSD pkg,
    pacman and apk.  dnf (which package to keep is the operator's call),
    zypper and every other OS have no automatic repair (GAP-A17)."""
    if (system or platform.system()) not in ("Linux", "FreeBSD"):
        return "wrong_platform"
    if repair_steps(_manager(lookup or shutil.which, system)) is None:
        return "wrong_platform"
    return None
