# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What the server's deployments may never change on this host (ROADMAP 28.2).

``deploy_files``, a deployment plan's files and commands, and a command
sequence's ``deploy_file`` steps write as root (or SYSTEM) on root agents and
Windows, and through the root helper on sudo hosts.  Without a limit, one of
them could rewrite ``/etc/sysmanage-agent.yaml`` and turn the host's own
switches (``script_execution.enabled``, ``config_management.enabled``,
``security.require_signed_commands``) back on, or replace the pinned server
keys.  So every path in ``backup/agent_trust.deploy_protected`` (the agent's
settings, certificate store, sudo or doas rules, the helper's rules, state
and programs, and the agent's database and state) is refused, together with
the database the agent has open.  The root helper refuses the same list on its
own (its ``AGENT_TRUST`` copy).

A plan command's argv is checked for the paths it names: an absolute path
(also as ``--option=/path``) that is, or is under, a protected one; and, for
the tools that change whole trees or place files into a directory, a
directory above a protected path.  What a shell string, a relative path, an
archive or a program's own logic does is not parseable in general: that is
ROADMAP 28.3 (least privilege on the host).
"""

import contextlib
import ntpath
import os
import platform
import posixpath
from typing import Iterable, List, Optional, Sequence

from src.i18n import _
from src.sysmanage_agent.backup import agent_trust

_ESCALATORS = ("sudo", "doas")
# Tools that change a whole tree (recursively) or extract into one: naming
# any directory above a protected path is refused.
TREE_TOOLS = frozenset(
    {"chmod", "chown", "chgrp", "rm", "find", "tar", "cpio", "unzip", "setfacl"}
    | {"chattr", "chflags", "rmdir"}
)
# Tools that place a file into a destination directory under its own name.
PLACE_TOOLS = frozenset({"cp", "mv", "install", "ln", "rsync"})


def _windows(system: Optional[str]) -> bool:
    return (system or platform.system()) == "Windows"


def _fold(system: Optional[str]) -> bool:
    """macOS (case-insensitive by default) and Windows compare folded."""
    return (system or platform.system()) in ("Darwin", "Windows")


def _absolute(path: str, system: Optional[str]) -> bool:
    if _windows(system):
        return len(path) > 2 and path[1] == ":" and path[2] in "\\/"
    return path.startswith("/")


def _key(path: str, system: Optional[str]) -> str:
    """``path`` normalized for comparison on ``system``."""
    if _windows(system):
        return ntpath.normcase(ntpath.normpath(path))
    key = "/" + posixpath.normpath(path).lstrip("/")
    return key.lower() if _fold(system) else key


def _sep(system: Optional[str]) -> str:
    return "\\" if _windows(system) else "/"


def _within(path: str, root: str, sep: str) -> bool:
    return path == root or path.startswith(root.rstrip(sep) + sep)


def protected_list(system: Optional[str] = None) -> List[str]:
    """The protected entries on ``system`` (this one by default), with the
    database this agent has open when it is this host."""
    paths = agent_trust.deploy_protected(system)
    if system is None:
        try:
            from src.database.base import (  # pylint: disable=import-outside-toplevel
                current_database_path,
            )

            database = current_database_path()
        except ImportError:  # pragma: no cover - always importable in the agent
            database = None
        if database and _absolute(database, system):
            stem = os.path.basename(database)
            directory = os.path.dirname(database)
            paths += [os.path.join(directory, stem + s) for s in ("", "-wal", "-shm")]
            paths.append(os.path.join(directory, stem + "-journal"))
    return paths


def _candidates(path: str, system: Optional[str]) -> List[str]:
    """``path`` and, on this host, the same name under its parent's real
    location (a symlinked parent cannot hide a protected file)."""
    found = [path]
    if system is None:
        # An unresolvable parent leaves only the path as given.
        with contextlib.suppress(OSError, ValueError):
            parent = os.path.realpath(os.path.dirname(path))
            found.append(os.path.join(parent, os.path.basename(path)))
    return found


def protected_path(
    path: object,
    system: Optional[str] = None,
    protected: Optional[Sequence[str]] = None,
) -> Optional[str]:
    """The protected entry ``path`` is or is under, or None (also for a
    relative path or a non-string)."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return None
    if not _absolute(path, system):
        return None
    sep = _sep(system)
    entries = protected if protected is not None else protected_list(system)
    for candidate in _candidates(path, system):
        key = _key(candidate, system)
        for entry in entries:
            if _within(key, _key(entry, system), sep):
                return entry
    return None


def _ancestor_of(key: str, entries: Iterable[str], system: Optional[str]) -> List[str]:
    """The protected entries strictly below the directory ``key``."""
    sep = _sep(system)
    root = key.rstrip(sep) + sep
    found = []
    for entry in entries:
        entry_key = _key(entry, system)
        if entry_key != key and entry_key.startswith(root):
            found.append(entry_key)
    return found


def _program_and_args(argv: Sequence[object]) -> tuple:
    """The program's base name (folded, no ``.exe``) and its arguments,
    past a leading ``sudo`` / ``doas`` and their ``-n``."""
    args = [a for a in argv if isinstance(a, str)]
    while args and (os.path.basename(args[0]) in _ESCALATORS or args[0] == "-n"):
        args = args[1:]
    if not args:
        return "", []
    name = ntpath.basename(posixpath.basename(args[0])).lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name, args[1:]


def _arg_paths(arg: str, system: Optional[str]) -> List[str]:
    """The absolute paths one argument names: itself, ``--opt=/path`` and
    a short option glued to its path (``-o/path``)."""
    found = [arg]
    if "=" in arg:
        found.append(arg.split("=", 1)[1])
    if not _windows(system) and arg.startswith("-") and "/" in arg:
        found.append(arg[arg.index("/") :])
    return [p for p in found if p and _absolute(p, system)]


def _tool_refusal(
    program: str, paths: List[str], names: set, entries: List[str], system
) -> Optional[str]:
    """A directory above a protected path, named to a tree or place tool."""
    sep = _sep(system)
    for path in paths:
        key = _key(path, system)
        below = _ancestor_of(key, entries, system)
        if not below:
            continue
        if program in TREE_TOOLS:
            return below[0]
        if program in PLACE_TOOLS:
            root = key.rstrip(sep) + sep
            for entry_key in below:
                child = entry_key[len(root) :].split(sep, 1)[0]
                if child in names:
                    return entry_key
    return None


def argv_refusal(argv: object, system: Optional[str] = None) -> Optional[str]:
    """The protected path a command's argv would change, or None."""
    if not isinstance(argv, (list, tuple)):
        return None
    program, args = _program_and_args(argv)
    entries = protected_list(system)
    paths: List[str] = []
    for arg in args:
        paths += _arg_paths(arg, system)
    for path in paths:
        hit = protected_path(path, system, entries)
        if hit:
            return hit
    fold = _fold(system)
    names = {
        ntpath.basename(posixpath.basename(a.rstrip("/\\")))
        for a in args
        if a.rstrip("/\\")
    }
    if fold:
        names = {n.lower() for n in names}
    return _tool_refusal(program, paths, names, entries, system)


def refusal_message(path: str) -> str:
    """The fixed, translated refusal for a protected path."""
    return (
        _(
            "A deployment may not change the agent's own configuration, "
            "rules or state: %s"
        )
        % path
    )
