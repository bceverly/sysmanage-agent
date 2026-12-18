# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which file a quarantine request may move, opened without following links.

The path comes from the server, so (ROADMAP 28.2):

* it must be absolute and already normalized (no ``..``, no doubled
  separators), never ``/`` or a Windows device or network path;
* the agent's own files (install, state, logs, configuration, sudoers /
  doas rules, the root helper and its rules) and /proc, /sys, /dev, /run
  are never moved: a server that could quarantine the agent or its rules
  could take the host over (POSIX_ALWAYS below);
* system locations (/etc, /usr, /bin, /lib*, /boot, C:\\Windows, ...) are
  refused unless the host's own agent configuration says
  ``quarantine.allow_system_paths: true`` -- set on the host, never by the
  server -- since a web shell in /usr/bin is still a web shell, but
  removing a system file can break the host (POSIX_SYSTEM; the root helper
  keeps the same lists and reads the opt-in from its own root-owned rules);
* no symlink is followed, except one that root owns in a directory only
  root can change (FreeBSD's /home -> /usr/home), and never the file
  itself.  On POSIX the walk opens each directory with O_NOFOLLOW relative
  to the one before, so nothing can swap a directory for a link midway;
* the file is opened once (O_NOFOLLOW) and everything after -- the type
  check, the hash, the copy into quarantine -- uses that open file.

Windows has no ``dir_fd``: each component is checked with lstat for a
symlink or junction, the file is opened, and its identity is compared with
what lstat saw before and after.
"""

import errno
import os
import re
import stat
import sys
from pathlib import Path
from typing import Iterable, Optional, Tuple

_MAX_PATH = 4096
_HOPS = 16

# System locations: refused unless the host's own agent configuration says
# ``quarantine.allow_system_paths: true`` (and, where the agent elevates
# through the root helper, the helper's root-owned rules say the same).
# The root helper's lists (installer/common/agent-helper-files) are the same.
POSIX_SYSTEM = (
    "/etc",
    "/private/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/System",
    "/bsd",
    "/bsd.rd",
    "/bsd.mp",
    "/bsd.sp",
    "/netbsd",
)
# Home directories that live under /usr (FreeBSD) are not system locations.
POSIX_ALLOW = ("/usr/home",)
# /lib, /lib32, /lib64, /libx32, /libexec ...
_POSIX_LIB = re.compile(r"^/lib[^/]*(?:/|$)")
# Never quarantined, whatever the configuration: the kernel's and the
# runtime's file systems, and the agent's own install, state, logs,
# configuration, sudoers / doas rules, root helper and its rules.
POSIX_ALWAYS = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/private/var/run",
    "/opt/sysmanage-agent",
    "/var/lib/sysmanage-agent",
    "/var/db/sysmanage-agent",
    "/var/log/sysmanage-agent",
    "/var/lib/sysmanage-agent-helper",
    "/var/db/sysmanage-agent-helper",
    "/etc/sysmanage-agent.yaml",
    "/etc/sysmanage-agent-helper.json",
    "/usr/local/etc/sysmanage-agent-helper.json",
    "/usr/pkg/etc/sysmanage-agent-helper.json",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/private/etc/sudoers",
    "/private/etc/sudoers.d",
    "/usr/local/etc/sudoers",
    "/usr/local/etc/sudoers.d",
    "/usr/pkg/etc/sudoers",
    "/usr/pkg/etc/sudoers.d",
    "/etc/doas.conf",
    "/etc/doas.d",
    "/usr/local/etc/doas.conf",
)
# In the system locations and these root-only trees, anything named for
# SysManage is the agent's (its helper, scanners, unit and rc scripts,
# configuration, libexec and library directories, swap): never quarantined.
POSIX_AGENT_TREES = ("/opt", "/var/lib", "/var/db", "/var/log", "/var/snap", "/snap")
AGENT_NAME = re.compile(r"/(?:sysmanage|org\.sysmanage\.)")
WINDOWS_SYSTEM = ("C:\\Windows",)
WINDOWS_ALWAYS = (
    "C:\\Program Files\\SysManage Agent",
    "C:\\ProgramData\\SysManage",
)

_OPEN_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_OPEN_FILE = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)
# O_NOFOLLOW on a symlink: ELOOP (Linux, macOS), EMLINK (FreeBSD), EFTYPE (NetBSD).
_SYMLINK_ERRNOS = {
    errno.ELOOP,
    errno.EMLINK,
    errno.ENOTDIR,
    getattr(errno, "EFTYPE", errno.ELOOP),
}
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT


class PathRefused(Exception):
    """A refusal with the machine code the server shows translated."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _windows() -> bool:
    return os.name == "nt"


def check_path(path) -> str:
    """``path`` when it is absolute and normalized, else ``bad_path``."""
    if not isinstance(path, str) or not path or "\0" in path or len(path) > _MAX_PATH:
        raise PathRefused("bad_path")
    if _windows():
        good = (
            os.path.isabs(path)
            and not path.startswith("\\\\")
            and os.path.normpath(path) == path
            and os.path.splitdrive(path)[1] not in ("", "\\")
        )
    else:
        # POSIX normpath keeps a leading "//", so "//etc/shadow" passed as
        # normalized and missed every "/etc" denial (28.2 fuzz).
        good = (
            os.path.isabs(path)
            and os.path.normpath(path) == path
            and path != "/"
            and not path.startswith("//")
        )
    if not good:
        raise PathRefused("bad_path")
    return path


def _agent_own() -> Tuple[str, ...]:
    """The agent's code and state: never quarantined."""
    code_root = Path(__file__).resolve().parents[3]
    state = Path(os.path.expanduser("~")) / ".sysmanage-agent"
    return (str(code_root), str(state))


def _under(path: str, bases: Iterable[str], sep: str) -> bool:
    for base in bases:
        base = base.rstrip(sep)
        if base and (path == base or path.startswith(base + sep)):
            return True
    return False


def system_path(path: str) -> bool:
    """POSIX: whether ``path`` lies in a system location (the opt-in set)."""
    path = _fold(path)
    if _under(path, _folded(POSIX_ALLOW), "/"):
        return False
    return bool(_POSIX_LIB.match(path)) or _under(path, _folded(POSIX_SYSTEM), "/")


def always_denied(path: str, extra: Iterable[str] = ()) -> bool:
    """POSIX: whether ``path`` is one quarantine never touches."""
    folded = _fold(path)
    if _under(folded, _folded(_agent_own() + tuple(extra) + POSIX_ALWAYS), "/"):
        return True
    named = AGENT_NAME.search(folded) is not None
    return named and (
        system_path(path) or _under(folded, _folded(POSIX_AGENT_TREES), "/")
    )


def _fold(path: str) -> str:
    """macOS file systems ignore case: /ETC/passwd is /etc/passwd."""
    return path.lower() if sys.platform == "darwin" else path


def _folded(bases: Iterable[str]) -> Tuple[str, ...]:
    return tuple(_fold(base) for base in bases)


def denied(path: str, extra: Iterable[str] = (), allow_system: bool = False) -> bool:
    """Whether ``path`` lies in a location quarantine does not touch:
    always the agent's own files and the runtime file systems, and the
    system locations unless ``allow_system`` (the host's own opt-in)."""
    if _windows():
        low = os.path.normcase(path)
        system_root = os.environ.get("SystemRoot") or "C:\\Windows"
        always = WINDOWS_ALWAYS + _agent_own() + tuple(extra)
        if _under(low, [os.path.normcase(b) for b in always], "\\"):
            return True
        system = [os.path.normcase(b) for b in WINDOWS_SYSTEM + (system_root,)]
        return not allow_system and _under(low, system, "\\")
    if always_denied(path, extra):
        return True
    return not allow_system and system_path(path)


def _trusted_link(info, dir_fd: int) -> bool:
    """A symlink root owns, in a directory only root can change."""
    parent = os.fstat(dir_fd)
    return (
        info.st_uid == 0
        and parent.st_uid == 0
        and not parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    )


def _step(fd: int, name: str, walked: list, parts: list, hops: int):
    """One directory of the walk: ``(fd, hops)`` after entering ``name``."""
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        if hops <= 0 or not _trusted_link(info, fd):
            raise PathRefused("symlink")
        target = os.readlink(name, dir_fd=fd)
        parts[:0] = [p for p in target.split("/") if p]
        if target.startswith("/"):
            os.close(fd)
            walked.clear()
            return os.open("/", _OPEN_DIR), hops - 1
        return fd, hops - 1
    if name == "..":
        raise PathRefused("bad_path")
    new_fd = os.open(name, _OPEN_DIR, dir_fd=fd)
    os.close(fd)
    walked.append(name)
    return new_fd, hops


def open_parent(path: str) -> Tuple[int, str, str]:
    """POSIX: ``(fd of the parent directory, final name, canonical path)``."""
    parts = [p for p in path.split("/") if p]
    fd, walked, hops = os.open("/", _OPEN_DIR), [], _HOPS
    try:
        while len(parts) > 1:
            name = parts.pop(0)
            if name != ".":
                fd, hops = _step(fd, name, walked, parts, hops)
        return fd, parts[0], "/" + "/".join(walked + parts)
    except PathRefused:
        os.close(fd)
        raise
    except FileNotFoundError as error:
        os.close(fd)
        raise PathRefused("not_found") from error
    except OSError as error:
        os.close(fd)
        if error.errno in _SYMLINK_ERRNOS:
            raise PathRefused("symlink") from error
        raise PathRefused(os_code(error)) from error


def os_code(error: OSError) -> str:
    if isinstance(error, PermissionError):
        return "permission_denied"
    if isinstance(error, FileNotFoundError):
        return "not_found"
    return "move_failed"


def open_file_at(parent: int, name: str) -> Tuple[int, os.stat_result]:
    """POSIX: the file ``name`` in ``parent``, opened without following a
    link; refused unless it is a regular file with no other hard link."""
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=parent)
    except OSError as error:
        if error.errno in _SYMLINK_ERRNOS:
            raise PathRefused("not_regular_file") from error
        raise PathRefused(os_code(error)) from error
    return fd, _checked(fd)


def _checked(fd: int) -> os.stat_result:
    info = os.fstat(fd)
    problem: Optional[str] = None
    if not stat.S_ISREG(info.st_mode):
        problem = "not_regular_file"
    elif info.st_nlink > 1:
        problem = "hard_linked"  # moving one name leaves the file in place
    if problem:
        os.close(fd)
        raise PathRefused(problem)
    return info


def _windows_link(info) -> bool:
    attributes = getattr(info, "st_file_attributes", 0) or 0
    return stat.S_ISLNK(info.st_mode) or bool(attributes & _REPARSE_POINT)


def open_file_windows(path: str) -> Tuple[int, os.stat_result]:
    """Windows: no component may be a symlink or junction; the open file
    must be the one lstat saw."""
    try:
        drive, rest = os.path.splitdrive(path)
        current = drive + "\\"
        for part in [p for p in rest.split("\\") if p]:
            current = os.path.join(current, part)
            if _windows_link(os.lstat(current)):
                raise PathRefused("symlink")
        before = os.lstat(path)
        fd = os.open(path, _OPEN_FILE)
    except OSError as error:
        raise PathRefused(os_code(error)) from error
    info = _checked(fd)
    if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
        os.close(fd)
        raise PathRefused("file_changed")
    return fd, info
