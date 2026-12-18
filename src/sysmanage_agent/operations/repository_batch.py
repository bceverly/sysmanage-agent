# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Check a whole delete / enable / disable repository request first (28.2).

Each entry of ``delete_third_party_repositories`` (and enable, disable) was
checked only when its turn came, so a request of three good entries and one
bad one changed the three and refused the fourth: half-applied.  The fuzz
harness (tests/fuzz) found it.  ``batch_problem`` applies, to every entry
before the first one runs, the same input checks the per-entry operations
apply on the way in (repository_input, repository_files, and each OS's
name grammar).  What can only be known by trying -- a repository that is
not there -- still fails per entry.

Returns None when every entry may run, else a fixed English reason for the
log; the caller answers with its own translated message.
"""

import os
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.operations import repository_files, repository_input
from src.sysmanage_agent.operations.bsd_repository_changes import (
    _NAME as _FREEBSD_NAME,
)
from src.sysmanage_agent.operations.windows_repository_operations import (
    _SOURCE_NAME as _WINDOWS_SOURCE,
)

MAX_FIELD = 4096
_FIELDS = ("name", "file_path", "type")


def _field_problem(repo: Dict[str, Any]) -> Optional[str]:
    """``name``, ``file_path`` and ``type`` are absent or one line of text."""
    for key in _FIELDS:
        value = repo.get(key)
        if value is None:
            continue
        if not isinstance(value, str) or len(value) > MAX_FIELD:
            return f"repository {key} is not text"
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            return f"repository {key} has control characters"
    if not repo.get("name") and not repo.get("file_path"):
        return "repository has neither a name nor a file"
    return None


def _existing_file(repo: Dict[str, Any]) -> str:
    path = repo.get("file_path") or ""
    return path if path and os.path.exists(path) else ""


def _debian_problem(repo: Dict[str, Any], action: str) -> Optional[str]:
    path = _existing_file(repo)
    if path:
        return repository_files.repository_path_problem(path)
    name = repo.get("name") or ""
    if action == "delete" and name.startswith("ppa:"):
        return repository_input.apt_repository_problem(name)
    return None


def _rhel_problem(repo: Dict[str, Any], action: str) -> Optional[str]:
    name = repo.get("name") or ""
    if action != "delete":
        return repository_input.repo_id_problem(name)
    if "copr" in (repo.get("type") or "").lower() or "copr" in name.lower():
        return repository_input.copr_problem(name) and repository_input.repo_id_problem(
            name
        )
    path = _existing_file(repo)
    return repository_files.repository_path_problem(path) if path else None


def _linux_problem(
    family: Optional[str], repo: Dict[str, Any], action: str
) -> Optional[str]:
    if family == distro_family.DEBIAN:
        return _debian_problem(repo, action)
    if family == distro_family.RHEL:
        return _rhel_problem(repo, action)
    if family == distro_family.SUSE:
        return repository_input.repo_id_problem(repo.get("name") or "")
    return None


def entry_problem(
    system: str, family: Optional[str], repo: Dict[str, Any], action: str
) -> Optional[str]:
    """Why one entry may not run on this OS, or None."""
    problem = _field_problem(repo)
    if problem:
        return problem
    name = repo.get("name") or ""
    if system == "Linux":
        return _linux_problem(family, repo, action)
    if system == "FreeBSD" and not _FREEBSD_NAME.match(name):
        return "not a FreeBSD repository name"
    if system == "Windows" and not _WINDOWS_SOURCE.match(name.strip()):
        return "not a Windows package source name"
    if system == "Darwin" and action == "delete":
        return repository_input.tap_problem(name)
    return None


def batch_problem(
    system: str, family: Optional[str], repositories: List[Dict[str, Any]], action: str
) -> Optional[str]:
    """Why the request may not start, or None when every entry may run."""
    for repo in repositories:
        problem = entry_problem(system, family, repo, action)
        if problem:
            return problem
    return None
