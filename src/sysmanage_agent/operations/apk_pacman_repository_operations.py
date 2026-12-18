# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Third-party repositories on Alpine (apk) and Arch (pacman).

Neither had a handler: the repository commands answered "Unsupported
distribution" and the periodic repository report was always empty there
(ROADMAP 28.16, GAP-A11).

* Alpine: one repository per line of ``/etc/apk/repositories``, an optional
  ``@tag`` first; a leading ``#`` disables it.  The official
  ``*.alpinelinux.org`` mirrors are not third-party and are not listed.
* Arch: a ``[name]`` section of ``/etc/pacman.conf`` with ``Server =`` /
  ``Include =`` lines; commented out entirely, it is disabled.  The
  official repositories (core, extra, multilib and their testing
  variants) and ``[options]`` are not listed.

Edits rewrite the file through ``repository_files.write_root_file``.
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from src.i18n import N_, _
from src.sysmanage_agent.operations import repository_files

logger = logging.getLogger(__name__)

APK_REPOSITORIES = "/etc/apk/repositories"
PACMAN_CONF = "/etc/pacman.conf"

_OFFICIAL_PACMAN = frozenset(
    {"options", "core", "extra", "multilib", "community", "testing",
     "core-testing", "extra-testing", "multilib-testing", "community-testing",
     "gnome-unstable", "kde-unstable"}
)  # fmt: skip
_NAME = re.compile(r"\A[A-Za-z0-9._+-]+\Z")
# One URL (or local path), nothing that could become a second line.  \Z,
# not $: a trailing newline is a second line (28.2).  No brace, quote or
# backslash: the root helper accounts for no line that holds one.
_URL_OK = re.compile(r"\A(https?://|/)[^\s#\[\]{}\"\\]+\Z")
_TAG_OK = re.compile(r"\A@[A-Za-z0-9._-]+\Z")
# What pacman may ``Include``: a mirror list in its own root-owned
# directory.  Any other local file (one the agent account can write) could
# set ``SigLevel = Never`` for the section (28.2).
# re.ASCII: \w is A-Za-z0-9_ only (Unicode letters and digits otherwise).
_PACMAN_INCLUDE = re.compile(r"\A/etc/pacman\.d/\w[A-Za-z0-9._+-]*\Z", re.ASCII)

_NOT_FOUND = N_("Repository not found: %s")
_URL_REQUIRED = N_("Repository URL is required")
_ALREADY = N_("Repository already exists: %s")
_REFUSED_URL = N_("Invalid repository URL")


# ---------------------------------------------------------------- Alpine ---


def line_entry(line: str) -> Optional[Tuple[bool, str, str]]:
    """(enabled, tag, url) of one repositories line, or None."""
    text = line.strip()
    enabled = not text.startswith("#")
    text = text.lstrip("#").strip()
    words = text.split()
    if not words:
        return None
    tag = words[0] if words[0].startswith("@") else ""
    rest = words[1:] if tag else words
    if len(rest) != 1 or not ("://" in rest[0] or rest[0].startswith("/")):
        return None
    return enabled, tag, rest[0]


def _apk_official(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host == "alpinelinux.org" or host.endswith(".alpinelinux.org")


def parse_apk(content: str) -> List[Dict[str, Any]]:
    """The third-party repositories in an ``/etc/apk/repositories`` text."""
    repositories = []
    for line in content.splitlines():
        entry = line_entry(line)
        if entry is None or _apk_official(entry[2]):
            continue
        enabled, tag, url = entry
        repositories.append(
            {"name": tag or url, "type": "apk", "url": url, "enabled": enabled,
             "file_path": APK_REPOSITORIES}
        )  # fmt: skip
    return repositories


def _apk_matches(entry, name: str) -> bool:
    return entry is not None and name in (entry[1], entry[2]) and bool(name)


def apk_edit(content: str, name: str, action: str) -> Optional[str]:
    """``content`` with repository ``name`` deleted / enabled / disabled;
    None when no line names it."""
    lines, found = [], False
    for line in content.splitlines():
        entry = line_entry(line)
        if not _apk_matches(entry, name):
            lines.append(line)
            continue
        found = True
        text = " ".join(part for part in (entry[1], entry[2]) if part)
        if action == "enable":
            lines.append(text)
        elif action == "disable":
            lines.append("#" + text)
    return "\n".join(lines) + "\n" if found else None


def apk_add(content: str, url: str, tag: str = "") -> Optional[str]:
    """``content`` with ``url`` appended; None when it is already there."""
    if any(_apk_matches(line_entry(line), url) for line in content.splitlines()):
        return None
    line = f"{tag} {url}" if tag else url
    return content.rstrip("\n") + ("\n" if content.strip() else "") + line + "\n"


# ------------------------------------------------------------------ Arch ---


def _section_name(line: str) -> Optional[str]:
    """The name in a ``[name]`` (or commented ``# [name]``) header line, as
    written, or None.  String operations, not a regex: ``^\\s*#?\\s*\\[``
    backtracks super-linearly on a long run of blanks."""
    body = line.strip()
    if body.startswith("#"):
        body = body[1:].lstrip()
    if len(body) < 3 or body[0] != "[" or body[-1] != "]":
        return None
    name = body[1:-1]
    return None if "]" in name else name


def _sections(content: str) -> List[Tuple[str, bool, List[str]]]:
    """(name, enabled, lines) per section; the lines before the first
    header are one nameless section."""
    sections: List[Tuple[str, bool, List[str]]] = [("", True, [])]
    for line in content.splitlines():
        header = _section_name(line)
        if header is not None:
            sections.append((header.strip(), not line.lstrip().startswith("#"), [line]))
        else:
            sections[-1][2].append(line)
    return sections


def _pacman_url(lines: List[str]) -> str:
    for line in lines[1:]:
        key, _sep, value = line.lstrip("#").partition("=")
        if key.strip() in ("Server", "Include") and value.strip():
            return value.strip()
    return ""


def parse_pacman(content: str) -> List[Dict[str, Any]]:
    """The third-party repositories in a ``pacman.conf`` text.  A commented
    header counts only with a commented Server/Include under it (pacman.conf
    ships commented examples of the official ones)."""
    repositories = []
    for name, enabled, lines in _sections(content):
        if not name or name in _OFFICIAL_PACMAN:
            continue
        url = _pacman_url(lines)
        if not url:
            continue
        repositories.append(
            {"name": name, "type": "pacman", "url": url, "enabled": enabled,
             "file_path": PACMAN_CONF}
        )  # fmt: skip
    return repositories


def _toggle(lines: List[str], enable: bool) -> List[str]:
    result = []
    for line in lines:
        bare = line.lstrip()
        if enable:
            result.append(bare[1:].lstrip() if bare.startswith("#") else line)
        else:
            result.append(line if not bare or bare.startswith("#") else "#" + line)
    return result


def pacman_edit(content: str, name: str, action: str) -> Optional[str]:
    """``content`` with section ``name`` deleted / enabled / disabled."""
    out, found = [], False
    for section, _enabled, lines in _sections(content):
        if section != name or section in _OFFICIAL_PACMAN:
            out.extend(lines)
            continue
        found = True
        if action != "delete":
            out.extend(_toggle(lines, action == "enable"))
    return "\n".join(out) + "\n" if found else None


def pacman_add(content: str, name: str, url: str) -> Optional[str]:
    """``content`` with ``[name]`` / ``Server = url`` appended; None when a
    section by that name exists."""
    if any(section == name for section, _e, _l in _sections(content)):
        return None
    key = "Include" if url.startswith("/") else "Server"
    return content.rstrip("\n") + f"\n\n[{name}]\n{key} = {url}\n"


def _pacman_refusal(name: str, url: str) -> Optional[Dict[str, Any]]:
    """The answer refusing a pacman section, or None when it may be added."""
    if not _NAME.match(name):
        return {"success": False, "error": _("Invalid repository name: %s") % name}
    if url.startswith("/") and not _PACMAN_INCLUDE.match(url):
        logger.warning("Refused a pacman Include outside /etc/pacman.d")
        return {"success": False, "error": _(_REFUSED_URL)}
    return None


# ------------------------------------------------------------ operations ---


class ApkPacmanRepositoryOperations:
    """List / add / delete / enable / disable for apk and pacman."""

    def __init__(self, agent_instance):
        self.agent_instance = agent_instance
        self.logger = logger

    @staticmethod
    def _path(kind: str) -> str:
        return APK_REPOSITORIES if kind == "apk" else PACMAN_CONF

    async def list_repositories(self, kind: str) -> list:
        """Third-party repositories (``kind`` is ``apk`` or ``pacman``)."""
        try:
            content = await asyncio.to_thread(
                repository_files.read_text, self._path(kind)
            )
        except OSError as error:
            self.logger.error(_("Error listing %s repositories: %s"), kind, error)
            return []
        return parse_apk(content) if kind == "apk" else parse_pacman(content)

    async def _rewrite(self, kind: str, new_content: Optional[str], name: str,
                       done: str) -> Dict[str, Any]:  # fmt: skip
        if new_content is None:
            return {"success": False, "error": _(_NOT_FOUND) % name}
        error = await asyncio.to_thread(
            repository_files.write_root_file, self._path(kind), new_content
        )
        if error:
            return {"success": False, "error": error}
        return {"success": True, "result": done}

    async def change(self, kind: str, name: str, action: str) -> Dict[str, Any]:
        """Delete, enable or disable repository ``name``."""
        content = await asyncio.to_thread(repository_files.read_text, self._path(kind))
        edit = apk_edit if kind == "apk" else pacman_edit
        done = {
            "delete": _("Repository removed successfully"),
            "enable": _("Repository enabled successfully"),
            "disable": _("Repository disabled successfully"),
        }[action]
        return await self._rewrite(kind, edit(content, name, action), name, done)

    async def add(self, kind: str, identifier: str, url: str) -> Dict[str, Any]:
        """Add a repository: apk takes the URL (``identifier`` may be the URL
        itself, or an ``@tag``); pacman needs a section name and a URL."""
        identifier = (identifier or "").strip()
        url = (url or "").strip()
        if kind == "apk" and not url and "://" in identifier:
            url = identifier
        if not url:
            return {"success": False, "error": _(_URL_REQUIRED)}
        if not _URL_OK.match(url):
            return {"success": False, "error": _("Invalid repository URL: %s") % url}
        content = await asyncio.to_thread(repository_files.read_text, self._path(kind))
        if kind == "apk":
            tag = identifier if _TAG_OK.match(identifier) else ""
            new_content = apk_add(content, url, tag)
        else:
            refusal = _pacman_refusal(identifier, url)
            if refusal:
                return refusal
            new_content = pacman_add(content, identifier, url)
        if new_content is None:
            return {"success": False, "error": _(_ALREADY) % (url or identifier)}
        return await self._rewrite(kind, new_content, identifier,
                                   _("Repository added successfully"))  # fmt: skip
