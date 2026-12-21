# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Third-party repositories on FreeBSD, NetBSD and macOS, beyond listing.

Delete, enable and disable refused every OS but Linux, although listing and
adding worked on FreeBSD, NetBSD and macOS -- the UI could add a repository
it could never remove (ROADMAP 28.16, GAP-A12).  Adding was broken too:

* FreeBSD wrote ``/usr/local/etc/pkg/repos/<name>.conf`` as the
  unprivileged agent user ("Permission denied", GAP-A14).  The file now goes
  in through ``repository_files.write_root_file``; ``enabled: yes|no`` in it
  is what enable / disable change, and delete removes it.
* NetBSD cloned a pkgsrc source tree with git into ``/usr/pkgsrc`` -- not a
  binary repository at all, and unwritable for the agent (GAP-A15).  pkgin
  reads its repositories from ``/usr/pkg/etc/pkgin/repositories.conf``, one
  URL per line, ``#`` to disable: that file is what list / add / delete /
  enable / disable now change, then ``pkgin update``.  The official
  ``*.netbsd.org`` repositories are not third-party and are not listed.
* Signatures (28.6, 2026-12-20): a repository is added only with
  ``signature_type`` ``pubkey`` or ``fingerprints`` and the root-owned key
  file or fingerprints directory pkg checks it with, unless the request says
  ``allow_unsigned: true`` for an internal repository (written as
  ``signature_type: "none"``, and the UI warns).  pkg's default is no
  signature check at all.  pkgin has no per-repository signature setting
  (NetBSD checks package signatures globally, pkg_install.conf), so NetBSD
  is unchanged.
* macOS: ``brew untap`` removes a tap.  Homebrew taps cannot be disabled
  (not applicable; capability_probes says so).
"""

import asyncio
import logging
import os
import posixpath
import re
import shlex
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from src.i18n import _
from src.sysmanage_agent.core.agent_privileges import elevate_shell
from src.sysmanage_agent.operations import repository_files, repository_input
from src.sysmanage_agent.operations.apk_pacman_repository_operations import (
    apk_add,
    apk_edit,
    line_entry,
)

logger = logging.getLogger(__name__)

FREEBSD_REPOS_DIR = "/usr/local/etc/pkg/repos"
PKGIN_REPOSITORIES = "/usr/pkg/etc/pkgin/repositories.conf"

# \A ... \Z: ``$`` let a trailing newline through into the file (28.2).
_NAME = re.compile(r"\A[A-Za-z0-9._-]+\Z")
# A network repository only: ``file://`` made a local, agent-writable
# directory a root-trusted package source (28.2).  No backslash either: in
# the UCL string ``url: "..."`` a final one escaped the closing quote, and
# pkg could read no repository configuration at all.
# HTTPS only (28.6, 2026-12-20): an unsigned FreeBSD repository is still
# allowed on request and pkgin packages are not signed either, so plain
# http or ftp let anyone on the path swap the packages root then installs.
_URL_OK = re.compile(r"\A(https|pkg\+https)://[^\s\"#{}\\]+\Z")
# FreeBSD's own repositories (/etc/pkg/FreeBSD.conf and its kmods / base
# siblings): a repos/<name>.conf of that name would replace their url.
_OFFICIAL_FREEBSD = re.compile(r"\Afreebsd(?:[-_].*)?\Z", re.IGNORECASE)
# The key pkg trusts must be a root-owned file: one the agent user could
# write would let that user sign packages root installs.  Absolute, under
# /etc, /usr/local/etc or /usr/share/keys, no ``..`` and nothing that ends
# the UCL string.
_KEY_PATH = re.compile(
    r"\A/(?:etc|usr/local/etc|usr/share/keys)(?:/[A-Za-z0-9._+-]+)+\Z"
)
SIGNATURE_TYPES = ("pubkey", "fingerprints")
_ENABLED = re.compile(r"(\benabled\s*:\s*)(\"?)(yes|no|true|false|on|off)\2", re.I)


def _done(message: str) -> Dict[str, Any]:
    return {"success": True, "result": message}


def _failed(error: str) -> Dict[str, Any]:
    return {"success": False, "error": error}


# ---------------------------------------------------------------- FreeBSD ---


def freebsd_config(name: str, url: str, signature: Optional[tuple] = None) -> str:
    """A pkg repository configuration file.  ``signature`` is
    ``(signature_type, path)``; None writes an unsigned repository."""
    if signature:
        kind, path = signature
        check = f'  signature_type: "{kind}",\n  {kind}: "{path}",\n'
    else:
        check = '  signature_type: "none",\n'
    return f'{name}: {{\n  url: "{url}",\n{check}  enabled: yes\n}}\n'


def freebsd_signature(parameters: Optional[Dict[str, Any]]):
    """``(signature_type, path)`` from the request, None for an explicitly
    unsigned repository, or an error message."""
    parameters = parameters or {}
    kind = parameters.get("signature_type") or ""
    path = parameters.get("signature_path") or ""
    if not kind and parameters.get("allow_unsigned") is True:
        return None
    if kind not in SIGNATURE_TYPES:
        return _(
            "A FreeBSD repository needs a signature type (pubkey or fingerprints) "
            "and a key path, or must be explicitly marked as an unsigned "
            "internal repository"
        )
    if ".." in path.split("/") or not _KEY_PATH.match(path):
        return _(
            "Invalid signature key path: it must be an absolute path under "
            "/etc, /usr/local/etc or /usr/share/keys"
        )
    return (kind, path)


def freebsd_toggle(content: str, enable: bool) -> str:
    """``content`` with its ``enabled:`` set (added when absent)."""
    value = "yes" if enable else "no"
    if _ENABLED.search(content):
        return _ENABLED.sub(lambda m: f"{m.group(1)}{value}", content, count=1)
    head, brace, tail = content.rpartition("}")
    if not brace:
        return content
    return f"{head.rstrip()}\n  enabled: {value}\n}}{tail}"


def _freebsd_path(name: str) -> Optional[str]:
    if not _NAME.match(name or ""):
        return None
    # posixpath: a FreeBSD path, the same on every host that builds it.
    return posixpath.join(FREEBSD_REPOS_DIR, f"{name}.conf")


async def freebsd_add(
    name: str, url: str, parameters: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Write ``<name>.conf`` as root.  ``parameters``: ``signature_type``,
    ``signature_path``, ``allow_unsigned`` (see freebsd_signature)."""
    if not url:
        return _failed(_("Repository URL is required for FreeBSD pkg"))
    path = _freebsd_path(name)
    if path is None or not _URL_OK.match(url) or _OFFICIAL_FREEBSD.match(name):
        logger.warning("Refused a FreeBSD repository name or URL")
        return _failed(_("Invalid repository name or URL"))
    signature = freebsd_signature(parameters)
    if isinstance(signature, str):
        logger.warning("Refused a FreeBSD repository without a usable signature")
        return _failed(signature)
    if signature is None:
        logger.warning("Adding FreeBSD repository %s UNSIGNED, as requested", name)
    error = await asyncio.to_thread(
        repository_files.write_root_file,
        path,
        freebsd_config(name, url, signature),
        "FreeBSD",
    )
    return _failed(error) if error else _done(_("Repository added successfully"))


async def freebsd_change(name: str, action: str) -> Dict[str, Any]:
    """Delete, enable or disable ``<name>.conf``."""
    path = _freebsd_path(name)
    if path is None or not os.path.isfile(path):
        return _failed(_("Repository not found: %s") % name)
    if action == "delete":
        error = await asyncio.to_thread(
            repository_files.remove_root_file, path, "FreeBSD"
        )
        return _failed(error) if error else _done(_("Repository removed successfully"))
    content = await asyncio.to_thread(repository_files.read_text, path)
    error = await asyncio.to_thread(
        repository_files.write_root_file,
        path,
        freebsd_toggle(content, action == "enable"),
        "FreeBSD",
    )
    if error:
        return _failed(error)
    return _done(
        _("Repository enabled successfully")
        if action == "enable"
        else _("Repository disabled successfully")
    )


# ----------------------------------------------------------------- NetBSD ---


def _netbsd_official(url: str) -> bool:
    host = urlparse(url).hostname or ""
    return host == "netbsd.org" or host.endswith(".netbsd.org")


def parse_pkgin(content: str) -> list:
    """The third-party repositories in ``repositories.conf``."""
    repositories = []
    for line in content.splitlines():
        entry = line_entry(line)
        if entry is None or _netbsd_official(entry[2]):
            continue
        repositories.append(
            {"name": entry[2], "type": "pkgin", "url": entry[2],
             "enabled": entry[0], "file_path": PKGIN_REPOSITORIES}
        )  # fmt: skip
    return repositories


async def netbsd_list() -> list:
    """pkgin's third-party repositories."""
    content = await asyncio.to_thread(repository_files.read_text, PKGIN_REPOSITORIES)
    return parse_pkgin(content)


async def netbsd_change(name: str, action: str, url: str = "") -> Dict[str, Any]:
    """Add (``url``), delete, enable or disable a pkgin repository."""
    content = await asyncio.to_thread(repository_files.read_text, PKGIN_REPOSITORIES)
    if action == "add":
        url = url or name
        if not _URL_OK.match(url or ""):
            return _failed(_("Repository URL is required for NetBSD pkgin"))
        new_content = apk_add(content, url)
        if new_content is None:
            return _failed(_("Repository already exists: %s") % url)
    else:
        new_content = apk_edit(content, name, action)
        if new_content is None:
            return _failed(_("Repository not found: %s") % name)
    error = await asyncio.to_thread(
        repository_files.write_root_file, PKGIN_REPOSITORIES, new_content, "NetBSD"
    )
    if error:
        return _failed(error)
    messages = {
        "add": _("Repository added successfully"),
        "delete": _("Repository removed successfully"),
        "enable": _("Repository enabled successfully"),
        "disable": _("Repository disabled successfully"),
    }
    return _done(messages[action])


# ------------------------------------------------------------------ macOS ---


async def homebrew_untap(agent_instance, tap: str) -> Dict[str, Any]:
    """``brew untap <tap>`` as the Homebrew owner."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.bsd_macos_repository_operations import (
        brew_command,
    )

    if repository_input.tap_problem(tap):
        return _failed(_("Invalid tap format. Use 'user/repo' format"))
    brew = brew_command()
    if brew is None:
        return _failed(_("Homebrew is not installed"))
    result = await agent_instance.system_ops.execute_shell_command(
        {"command": f"{brew} untap {shlex.quote(tap)}"}
    )
    if result.get("success"):
        return _done(_("Tap removed successfully"))
    return _failed(
        (result.get("result") or {}).get("stderr") or result.get("error", "")
    )


def pkgin_update_command() -> str:
    """Refresh pkgin's catalog after a repository change."""
    return elevate_shell("pkgin -y update")
