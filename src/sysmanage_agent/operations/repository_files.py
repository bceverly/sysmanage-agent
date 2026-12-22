# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Replacing a root-owned repository file from an unprivileged agent.

A root agent writes the new content to a private temporary file and moves it
into place with ``install -m 0644``; an agent that elevates through sudo
hands it to its root helper (``repo_file_write``, signed).  Writing the file
directly failed with "Permission denied" on FreeBSD (GAP-A14).
"""

import logging
import os
import posixpath
import re
import subprocess  # nosec B404
import tempfile
from typing import Optional

from src.i18n import N_, _
from src.sysmanage_agent.core import root_files, root_helper
from src.sysmanage_agent.core.agent_privileges import elevate

logger = logging.getLogger(__name__)

# Where a repository file may be written or removed as root -- the same
# places the root helper allows (installer/common/agent-helper-ops
# REPO_DIRS / REPO_FILES / REPO_FILE).  The path comes from the server
# (``file_path``), and a root agent without the helper ran ``rm -f`` or
# ``install -m 0644`` on whatever it named (28.2).
REPO_DIRS = ("/etc/apt/sources.list.d", "/etc/yum.repos.d", "/etc/zypp/repos.d",
             "/usr/local/etc/pkg/repos")  # fmt: skip
REPO_FILES = ("/etc/pacman.conf", "/etc/apk/repositories",
              "/usr/pkg/etc/pkgin/repositories.conf")  # fmt: skip
_REPO_FILE = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9_.:+@~-]{0,200}\.(?:list|sources|repo|conf)\Z"
)
_REFUSED = N_("Not a repository file this agent may change")


def repository_path_problem(path: object) -> Optional[str]:
    """None when ``path`` is a repository file the agent may change as root,
    else the reason (for the log and the answer)."""
    if not isinstance(path, str) or path != posixpath.normpath(path):
        return _REFUSED
    if path in REPO_FILES:
        return None
    directory, name = posixpath.split(path)
    if directory not in REPO_DIRS or not _REPO_FILE.match(name):
        return _REFUSED
    if os.path.islink(path):
        return _REFUSED
    return None


def read_text(path: str) -> str:
    """The file's text, or "" when it does not exist."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


def write_root_file(
    path: str, content: str, system: Optional[str] = None
) -> Optional[str]:
    """Replace ``path`` with ``content`` (mode 0644).  None on success, else
    the error text.  Blocking: call it in a thread.

    An agent that elevates through sudo asks its root helper (there is no
    install through sudo since 28.24): it writes only a repository file the
    server's signed repository command names (or pacman.conf, apk's and
    pkgin's lists), and only lines that command accounts for.  Call it while
    that command is being handled (asyncio's to_thread keeps the context)."""
    if root_files.use_helper():
        payload = {"op": "repo_file_write", "path": path, "content": content,
                   **root_helper.signed_fields()}  # fmt: skip
        answer = root_helper.request_sync(payload)
        return None if answer.get("ok") else root_helper.reason(answer)
    problem = repository_path_problem(path)
    if problem:
        logger.warning("Refused to write %r: %s", path, problem)
        return _(_REFUSED)
    handle, temporary = tempfile.mkstemp(prefix="sysmanage-repo-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(content)
        # Package manager repository files are world-readable (0644) by
        # design: unprivileged tools read them.  They hold no secrets.
        # codeql[py/overly-permissive-file] a package repository file, 0644 by design: unprivileged tools read it and it holds no secret
        os.chmod(temporary, 0o644)  # NOSONAR - repository files are 0644
        steps = []
        directory = os.path.dirname(path)
        if directory and not os.path.isdir(directory):
            steps.append(["install", "-d", "-m", "0755", directory])
        steps.append(["install", "-m", "0644", temporary, path])
        for argv in steps:
            done = subprocess.run(  # nosec B603 # fixed argv
                elevate(argv, system),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if done.returncode != 0:
                return (done.stderr or done.stdout or "install failed").strip()
        return None
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)
    finally:
        try:
            os.unlink(temporary)
        except OSError:
            pass


def remove_root_file(path: str, system: Optional[str] = None) -> Optional[str]:
    """Delete ``path``.  None on success, else the error text.

    An agent that elevates through sudo asks its root helper (there is no rm
    through sudo since 28.24): it removes only a repository list file the
    server's signed command names, in a package manager's sources
    directory.  Call it while that command is being handled (asyncio's
    to_thread keeps the context)."""
    if root_files.use_helper():
        return root_files.remove_repository_file(path)
    problem = repository_path_problem(path)
    if problem:
        logger.warning("Refused to remove %r: %s", path, problem)
        return _(_REFUSED)
    try:
        done = subprocess.run(  # nosec B603 # fixed argv
            elevate(["rm", "-f", path], system),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)
    if done.returncode != 0:
        return (done.stderr or done.stdout or "rm failed").strip()
    return None
