# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Make this OS trust the CA certificates a deploy just wrote (ROADMAP 28.2).

The Professional+ secrets engine deploys a CA certificate with
``deploy_files`` into the OS's directory of local trust anchors and then
used to ask for the trust store to be rebuilt with shell steps of
``execute_command_sequence``.  Shell steps are server-supplied code, refused
while ``script_execution.enabled`` is off, so with scripts off certificates
arrived but were never trusted.

``refresh_ca_trust`` replaces those shell steps.  The server sends only the
anchor file paths; the AGENT picks the command for its own OS from the fixed
table below, so the server cannot choose a program or an argument:

* every path must be an absolute, normalized path DIRECTLY inside this OS's
  anchor directory, an existing regular file (not a link, no link on the
  way), its name not starting with ``-`` or ``.``; one bad path refuses the
  whole command and nothing runs;
* the command is a fixed argv (never a shell), elevated with ``sudo -n``
  through the package's sudoers rule where the agent is not root.  Tools that
  trust one file at a time (macOS ``security``, Windows ``certutil``) get each
  validated path as one argv element of its own.

OpenBSD and NetBSD keep one CA bundle file and no directory for local
anchors; the server refuses CA deploys there and so does this command.
"""

from __future__ import annotations

import logging
import ntpath
import os
import platform
import posixpath
import stat
import subprocess  # nosec B404  # fixed argvs, no shell
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.core.agent_privileges import elevate

_LOGGER = logging.getLogger(__name__)

COMMAND = "refresh_ca_trust"
MAX_ANCHORS = 64
MAX_PATH = 4096
TIMEOUT_SECONDS = 120


@dataclass(frozen=True)
class TrustLayout:
    """Where this OS keeps local CA anchors and how it is told to trust them."""

    anchors: str
    command: Tuple[str, ...]
    # True: the command takes one anchor file (appended as its last argv
    # element) and runs once per file.  False: it rebuilds the store from the
    # whole directory and runs once.
    per_file: bool = False
    windows: bool = False


def _certutil() -> str:
    root = os.environ.get("SystemRoot") or "C:\\Windows"
    return ntpath.join(root, "System32", "certutil.exe")


_UPDATE_CA_CERTIFICATES = ("/usr/sbin/update-ca-certificates",)
_UPDATE_CA_TRUST = ("/usr/bin/update-ca-trust", "extract")

# Must match the Pro+ secrets engine's secrets_trust.pxi _TRUST_LAYOUT
# (the directory it writes anchors into).
_LAYOUTS: Dict[str, TrustLayout] = {
    "debian": TrustLayout("/usr/local/share/ca-certificates", _UPDATE_CA_CERTIFICATES),
    "alpine": TrustLayout("/usr/local/share/ca-certificates", _UPDATE_CA_CERTIFICATES),
    "rhel": TrustLayout("/etc/pki/ca-trust/source/anchors", _UPDATE_CA_TRUST),
    "suse": TrustLayout("/etc/pki/trust/anchors", _UPDATE_CA_CERTIFICATES),
    "arch": TrustLayout("/etc/ca-certificates/trust-source/anchors", _UPDATE_CA_TRUST),
    "freebsd": TrustLayout("/usr/local/etc/ssl/certs", ("/usr/sbin/certctl", "rehash")),
    "macos": TrustLayout(
        "/Library/Application Support/SysManage/ca",
        ("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
         "-k", "/Library/Keychains/System.keychain"),
        per_file=True,
    ),
    "windows": TrustLayout(
        "C:\\ProgramData\\SysManage\\ca", ("certutil", "-addstore", "-f", "Root"),
        per_file=True, windows=True,
    ),
}  # fmt: skip

_SYSTEMS = {"FreeBSD": "freebsd", "Darwin": "macos", "Windows": "windows"}


def platform_key(system: Optional[str] = None) -> Optional[str]:
    """This host's key in the layout table, or None (OpenBSD, NetBSD, an
    unknown Linux distribution)."""
    system = system or platform.system()
    if system == "Linux":
        return distro_family.family()
    return _SYSTEMS.get(system)


def layout_for(key: Optional[str]) -> Optional[TrustLayout]:
    """The layout for a platform key, or None."""
    return _LAYOUTS.get(key) if key else None


def _same(left: str, right: str, layout: TrustLayout) -> bool:
    if layout.windows:
        return ntpath.normcase(left) == ntpath.normcase(right)
    return left == right


def _shape_problem(path: Any, layout: TrustLayout) -> Optional[str]:
    """Why ``path`` is not a well-formed anchor path, or None."""
    pathmod = ntpath if layout.windows else posixpath
    if not isinstance(path, str) or not path or len(path) > MAX_PATH:
        return _("not a path")
    if "\x00" in path or "\n" in path or "\r" in path:
        return _("not a path")
    if not pathmod.isabs(path) or pathmod.normpath(path) != path:
        return _("not an absolute, normalized path")
    if not _same(pathmod.dirname(path), layout.anchors, layout):
        return _("not in this host's CA anchor directory")
    name = pathmod.basename(path)
    if not name or name[0] in "-.":
        return _("not an acceptable file name")
    return None


def _file_problem(path: str, layout: TrustLayout) -> Optional[str]:
    """Why the file at a well-formed ``path`` cannot be trusted, or None."""
    try:
        info = os.lstat(path)
    except OSError:
        return _("no such file")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return _("not a regular file")
    # A link anywhere on the way (the anchor directory itself) would let the
    # file be somewhere else entirely.
    if not _same(os.path.realpath(path), path, layout):
        return _("a directory on its path is a link")
    return None


def anchor_problem(path: Any, layout: TrustLayout) -> Optional[str]:
    """Why ``path`` is not an anchor this agent may trust, or None."""
    return _shape_problem(path, layout) or _file_problem(path, layout)


def _refused(message: str) -> Dict[str, Any]:
    _LOGGER.warning(_("CA trust refresh refused: %s"), message)
    return {"success": False, "error": message}


def _validated(parameters: Any, layout: TrustLayout) -> Tuple[List[str], str]:
    """(anchor paths, "") when every one is acceptable, else ([], reason)."""
    paths = parameters.get("anchor_paths") if isinstance(parameters, dict) else None
    if not isinstance(paths, list) or not paths:
        return [], _("No CA anchor files were named.")
    if len(paths) > MAX_ANCHORS:
        return [], _("Too many CA anchor files were named.")
    for path in paths:
        problem = anchor_problem(path, layout)
        if problem:
            return [], _("CA anchor file %s was refused: %s.") % (
                str(path)[:200],
                problem,
            )
    return list(dict.fromkeys(paths)), ""


def trust_argvs(layout: TrustLayout, paths: List[str]) -> List[List[str]]:
    """The argvs that make the OS trust ``paths`` (already validated)."""
    base = list(layout.command)
    if layout.windows:
        base[0] = _certutil()
    if layout.per_file:
        return [base + [path] for path in paths]
    return [base]


def _run_one(argv: List[str], run: Callable) -> bool:
    try:
        result = run(
            elevate(argv),
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        _LOGGER.warning(_("CA trust command %s could not run: %s"), argv[0], error)
        return False
    if result.returncode != 0:
        _LOGGER.warning(
            _("CA trust command %s failed (exit %s): %s"),
            argv[0],
            result.returncode,
            (result.stderr or "").strip()[:500],
        )
        return False
    return True


def refresh_ca_trust(
    parameters: Dict[str, Any],
    key: Optional[str] = None,
    run: Callable = subprocess.run,
) -> Dict[str, Any]:
    """Validate the anchor paths, then run this OS's trust command(s)."""
    key = key or platform_key()
    layout = layout_for(key)
    if layout is None:
        return _refused(
            _(
                "This operating system has no directory for local CA anchors, "
                "so SysManage does not change its trust store."
            )
        )
    paths, problem = _validated(parameters, layout)
    if problem:
        return _refused(problem)
    for argv in trust_argvs(layout, paths):
        if not _run_one(argv, run):
            return {
                "success": False,
                "error": _("The operating system's CA trust command failed."),
            }
    _LOGGER.info(_("Trusted CA anchor files: %d"), len(paths))
    return {"success": True, "trusted": paths}
