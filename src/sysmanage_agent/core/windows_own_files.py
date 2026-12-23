# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own files on Windows: SYSTEM and Administrators only (28.3).

The agent runs as LocalSystem.  Three directories decide what it does:

* ``%ProgramData%\\SysManage``        its configuration (command_policy,
  script execution, enrollment token), database, logs, client key and
  certificate pins;
* ``%ProgramData%\\sysmanage-agent``  its backup state and keys, and the
  tools it downloads and then RUNS (cloud backup);
* ``%ProgramFiles%\\SysManage Agent``  its code and Python.

``%ProgramData%`` lets every local user read what is created under it and
create files and folders in it, and a user who creates a file owns it (and so
may change its permissions).  The installer locks the first and last down;
the agent made the second at run time with ProgramData's defaults, so any
local user could read the backup keys or drop a file the agent would run.

At every start (``AgentLifecycleMixin``) each directory is made if missing
and, unless it already is private (protected DACL, only SYSTEM and
Administrators allowed, owned by one of them), it is handed to Administrators
and its permissions are replaced, recursively.  Well-known SIDs, so this works
in every Windows language.  A failure is logged, never fatal.

Nothing outside these directories is ever changed: the database and log
paths a configuration names elsewhere are left alone (the installer's are in
``%ProgramData%\\SysManage``), and the install directory only when it is the
installer's ``SysManage Agent`` folder (never a source checkout).
"""

import logging
import ntpath
import os
import platform
import re
import subprocess  # nosec B404 # fixed argv of icacls / powershell, no shell
from typing import Callable, List, Mapping, Optional, Sequence

from src.i18n import _
from src.sysmanage_agent.backup import restate_paths, windows_backup

logger = logging.getLogger(__name__)

SYSTEM_SID = "S-1-5-18"
ADMINS_SID = "S-1-5-32-544"
# SDDL's aliases for the two trusted accounts.
_TRUSTED = {"SY", "BA", SYSTEM_SID, ADMINS_SID}
INSTALL_FOLDER = "SysManage Agent"
_ACE = re.compile(r"\(([A-Z]+);([A-Z]*);[^;]*;[^;]*;[^;]*;([^;)]+)\)")
_TIMEOUT = 120

Runner = Callable[..., subprocess.CompletedProcess]


def own_directories(
    environ: Optional[Mapping[str, str]] = None, install_dir: Optional[str] = None
) -> List[str]:
    """The directories that must be SYSTEM's and Administrators' alone."""
    data = restate_paths.program_data(environ)
    dirs = [ntpath.join(data, "SysManage"), windows_backup.state_dir(environ)]
    if install_dir and ntpath.basename(ntpath.normpath(install_dir)) == INSTALL_FOLDER:
        dirs.append(ntpath.normpath(install_dir))
    return dirs


def is_private(sddl: Optional[str]) -> bool:
    """True for a security descriptor that only SYSTEM and Administrators
    can use: owned by one of them, a protected DACL, no inherited entry, and
    every allow entry for one of them."""
    if not sddl:
        return False
    owner = re.match(r"O:([A-Z]{2}|S-[0-9-]+)", sddl)
    if not owner or owner.group(1) not in _TRUSTED:
        return False
    dacl = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl)
    if not dacl or "P" not in dacl.group(1):
        return False
    aces = _ACE.findall(dacl.group(2))
    if not aces:
        return False
    for kind, flags, trustee in aces:
        if "ID" in flags:
            return False
        if kind.startswith("A") and trustee not in _TRUSTED:
            return False
    return True


# The whole DACL, replaced in one step: protected, SYSTEM and Administrators
# only.  icacls cannot do that (/grant:r leaves other accounts' explicit
# entries -- a squatter's "Everyone: Full control" -- in place).
PRIVATE_DACL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
_GET = "(Get-Acl -LiteralPath $env:SYSMANAGE_ACL_PATH).Sddl"
_SET = (
    "$a = Get-Acl -LiteralPath $env:SYSMANAGE_ACL_PATH; "
    f"$a.SetSecurityDescriptorSddlForm('{PRIVATE_DACL}', 'Access'); "
    "Set-Acl -LiteralPath $env:SYSMANAGE_ACL_PATH -AclObject $a"
)


def _powershell(command: str, path: str, run: Runner) -> subprocess.CompletedProcess:
    # The path travels in the environment, never inside the command text.
    env = dict(os.environ, SYSMANAGE_ACL_PATH=path)
    return run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=_TIMEOUT, env=env, check=False,
    )  # fmt: skip


def _sddl(path: str, run: Runner) -> Optional[str]:
    done = _powershell(_GET, path, run)
    return done.stdout.strip() if done.returncode == 0 else None


def _icacls(args: Sequence[str], run: Runner) -> bool:
    done = run(
        ["icacls.exe", *args], capture_output=True, text=True,
        timeout=_TIMEOUT, check=False,
    )  # fmt: skip
    return done.returncode == 0


def secure_directory(path: str, run: Runner = subprocess.run) -> str:
    """Make ``path`` (created if missing) SYSTEM's and Administrators'
    alone.  Returns "ok" (already private), "fixed" or "failed"."""
    os.makedirs(path, exist_ok=True)
    if is_private(_sddl(path, run)):
        return "ok"
    # Owner first: whoever owns a file may change its permissions back.
    _icacls([path, "/setowner", f"*{ADMINS_SID}", "/T", "/C", "/Q"], run)
    _powershell(_SET, path, run)
    if os.listdir(path):
        # What is inside keeps only what it inherits from here.
        _icacls([ntpath.join(path, "*"), "/reset", "/T", "/C", "/Q"], run)
    return "fixed" if is_private(_sddl(path, run)) else "failed"


def secure_own_files(
    log: Optional[logging.Logger] = None,
    run: Runner = subprocess.run,
    system: Optional[str] = None,
    install_dir: Optional[str] = None,
) -> List[str]:
    """At agent start: secure every directory of :func:`own_directories`.
    Returns the directories that could not be made private (none off
    Windows)."""
    if (system or platform.system()) != "Windows":
        return []
    log = log or logger
    if install_dir is None:
        install_dir = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))))  # fmt: skip
    failed = []
    for path in own_directories(install_dir=install_dir):
        try:
            result = secure_directory(path, run)
        except (OSError, subprocess.SubprocessError) as error:
            result = f"failed ({error})"
        if result == "fixed":
            log.info("Restricted %s to SYSTEM and Administrators", path)
        elif result != "ok":
            failed.append(path)
            log.warning(
                _("Could not restrict %s to SYSTEM and Administrators: %s"),
                path,
                result,
            )
    return failed
