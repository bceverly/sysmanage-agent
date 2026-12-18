# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Accounts the server may never delete or hand out (ROADMAP 28.2).

``account_validation`` checks that a name is a name.  This module checks
WHICH account it is, mirroring the root helper's create-path rules:

* a delete never touches a system account or group (uid / gid below 1000,
  500 on macOS), root, nobody, the agent's own account or group, nor a group
  whose members hold administrative power (sudo, wheel, adm, admin ...);
  on Windows never a built-in account or group;
* a new user never gets one of those administrative groups as its primary
  group;
* on the paths that do not go through the helper (root agents: Alpine,
  OpenBSD, macOS, any agent run as root) a new user's shell must be listed
  in /etc/shells (or be a nologin shell) and its home must sit under one of
  the helper's home roots, as the helper itself requires.

pwd and grp are imported inside the functions: Windows has neither.
"""

import getpass
import os
from typing import Any, Dict, Optional

from src.i18n import _

# Groups whose members are root or can read what root reads.
PRIVILEGED_GROUPS = frozenset(
    {
        "root",
        "wheel",
        "sudo",
        "admin",
        "adm",
        "shadow",
        "disk",
        "kmem",
        "operator",
        "docker",
        "lxd",
        "sysmanage-agent",
    }
)
PROTECTED_USERS = frozenset({"root", "toor", "nobody", "nfsnobody", "sysmanage-agent"})
WINDOWS_PROTECTED_USERS = frozenset(
    {
        "administrator",
        "guest",
        "defaultaccount",
        "wdagutilityaccount",
        "system",
        "krbtgt",
    }
)
WINDOWS_PROTECTED_GROUPS = frozenset(
    {
        "administrators",
        "users",
        "guests",
        "power users",
        "remote desktop users",
        "remote management users",
        "backup operators",
        "network configuration operators",
        "cryptographic operators",
        "distributed com users",
        "event log readers",
        "hyper-v administrators",
        "iis_iusrs",
        "performance log users",
        "performance monitor users",
        "replicator",
        "access control assistance operators",
        "device owners",
        "openssh users",
    }
)
NOLOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false")
HOME_ROOTS = ("/home", "/usr/home", "/var/home", "/export/home")
MACOS_HOME_ROOTS = ("/Users",)
SHELLS = "/etc/shells"
FIRST_ID = 1000
MACOS_FIRST_ID = 500
_NOBODY_IDS = frozenset({65534, 65535, 4294967294})


def _first_id(system: str) -> int:
    return MACOS_FIRST_ID if system == "Darwin" else FIRST_ID


def _refusal(message: str) -> Dict[str, Any]:
    return {"success": False, "error": message}


def _own_user() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError):
        return ""


def _own_group() -> str:
    try:
        import grp  # pylint: disable=import-outside-toplevel

        return grp.getgrgid(os.getgid()).gr_name
    except (ImportError, KeyError, AttributeError, OSError):
        return ""


def _uid_of(name: str) -> Optional[int]:
    try:
        import pwd  # pylint: disable=import-outside-toplevel

        return pwd.getpwnam(name).pw_uid
    except (ImportError, KeyError):
        return None


def _gid_of(name: str) -> Optional[int]:
    try:
        import grp  # pylint: disable=import-outside-toplevel

        return grp.getgrnam(name).gr_gid
    except (ImportError, KeyError):
        return None


def _group_name_of(gid: int) -> Optional[str]:
    try:
        import grp  # pylint: disable=import-outside-toplevel

        return grp.getgrgid(gid).gr_name
    except (ImportError, KeyError, OverflowError):
        return None


def _system_id(number: Optional[int], system: str) -> bool:
    if number is None:
        return False
    return number < _first_id(system) or number in _NOBODY_IDS


def user_protected(name: str, system: str) -> bool:
    """Whether the account ``name`` is one the agent never deletes."""
    own = _own_user()
    if system == "Windows":
        return name.lower() in WINDOWS_PROTECTED_USERS or name.lower() == own.lower()
    if name in PROTECTED_USERS or name == own:
        return True
    return _system_id(_uid_of(name), system)


def group_protected(name: str, system: str) -> bool:
    """Whether the group ``name`` is one the agent never deletes."""
    if system == "Windows":
        return name.lower() in WINDOWS_PROTECTED_GROUPS
    if name in PRIVILEGED_GROUPS or name == _own_group():
        return True
    return _system_id(_gid_of(name), system)


def check_delete_user(name: str, system: str) -> Optional[Dict[str, Any]]:
    """The refusal for a ``delete_host_user`` of a protected account."""
    if user_protected(name, system):
        return _refusal(_("Refused: a system, administrative or agent account"))
    return None


def check_delete_group(name: str, system: str) -> Optional[Dict[str, Any]]:
    """The refusal for a ``delete_host_group`` of a protected group."""
    if group_protected(name, system):
        return _refusal(_("Refused: a system, administrative or agent group"))
    return None


def _privileged_primary(value: str) -> bool:
    if value.isdigit():
        gid = int(value)
        name = _group_name_of(gid)
        return gid == 0 or (name is not None and name in PRIVILEGED_GROUPS)
    return value in PRIVILEGED_GROUPS or _gid_of(value) == 0


def check_primary_group(parameters: Dict[str, Any], system: str) -> Optional[Dict]:
    """The refusal for a new user whose primary group is administrative."""
    value = parameters.get("primary_group")
    if system == "Windows" or not isinstance(value, str) or not value:
        return None
    if _privileged_primary(value):
        return _refusal(_("Refused: not a valid primary group"))
    return None


def _listed_shells() -> list:
    try:
        with open(SHELLS, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip().startswith("/")]


def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _home_ok(value: str, system: str) -> bool:
    if not os.path.isabs(value) or "\x00" in value:
        return False
    roots = HOME_ROOTS + (MACOS_HOME_ROOTS if system == "Darwin" else ())
    path = os.path.normpath(value)
    real = os.path.realpath(path)
    return any(
        _within(path, r) and _within(real, os.path.realpath(r)) and path != r
        for r in roots
    )


def check_direct_user(parameters: Dict[str, Any], system: str) -> Optional[Dict]:
    """The helper's shell and home rules for a create the agent runs itself."""
    shell = parameters.get("shell")
    if shell and (
        not isinstance(shell, str) or shell not in _listed_shells() + list(NOLOGIN)
    ):
        return _refusal(_("Refused: the shell is not listed in /etc/shells"))
    home = parameters.get("home_directory")
    if home and (not isinstance(home, str) or not _home_ok(home, system)):
        return _refusal(_("Refused: the home directory is not under a home root"))
    return None
