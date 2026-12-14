# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Install Homebrew on a Mac, unattended (ROADMAP 28.16 A16).

"Enable Homebrew" used to answer "requires manual intervention".  Homebrew
belongs to a person -- its prefix (/opt/homebrew, /usr/local on Intel) is
theirs -- so it is installed for the person logged in at the screen
(core/macos_console), from Homebrew's own macOS installer package:

1. ``Homebrew.pkg`` from the latest release on GitHub, over HTTPS.
2. Accepted only when ``pkgutil --check-signature`` says it is signed with a
   Developer ID Installer certificate of Homebrew's team (HOMEBREW_TEAM_ID)
   and notarized by Apple -- unlike the install.sh script, which Homebrew
   publishes with no checksum or signature.
3. Installed as root with ``installer -pkg``; the package's own scripts
   give the prefix to the console user.

The first version ran install.sh as the console user with a temporary
sudoers drop-in granting chmod, chown, rm, install ... with any arguments:
for up to an hour anything running as that person could become root.  No
sudoers change is made now.

Refused when nobody is logged in (there is no one to install it for) and
when the agent is not root (``installer`` needs root).
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess  # nosec B404  # fixed argvs, no shell
import tempfile
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.core import macos_console

PACKAGE_URL = "https://github.com/Homebrew/brew/releases/latest/download/Homebrew.pkg"
# The Developer ID Installer team that signs Homebrew.pkg (checked on a real
# Mac 2026-12-14: "Developer ID Installer: Patrick Linnane (927JGANW46)").
HOMEBREW_TEAM_ID = "927JGANW46"
PACKAGE_MAX_BYTES = 512 * 1024 * 1024
BREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")
INSTALL_SECONDS = 3600


def installed_brew() -> Optional[str]:
    """brew's path, or None (root's PATH lacks Homebrew's bin directories)."""
    found = shutil.which("brew")
    return found or next((p for p in BREW_PATHS if os.path.exists(p)), None)


def _download() -> str:
    """Homebrew.pkg in a fresh root-only directory; its path."""
    request = urllib.request.Request(
        PACKAGE_URL, headers={"User-Agent": "sysmanage-agent"}
    )
    folder = tempfile.mkdtemp(prefix="sysmanage-brew-")  # 0700, root's
    path = os.path.join(folder, "Homebrew.pkg")
    try:
        _fetch(request, path)
    except Exception:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return path


def _fetch(request: urllib.request.Request, path: str) -> None:
    total = 0
    # A fixed https:// URL; urllib checks the certificate.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urllib.request.urlopen(request, timeout=60) as response, open(  # nosec B310
        path, "wb"
    ) as handle:
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > PACKAGE_MAX_BYTES:
                raise ValueError(
                    _("The Homebrew installer package is unexpectedly large")
                )
            handle.write(chunk)


def signature_problem(output: str, returncode: int) -> Optional[str]:
    """Why ``pkgutil --check-signature`` output is not Homebrew's notarized
    package, or None when it is."""
    lines = [line.strip() for line in output.splitlines()]
    leaf = next((line for line in lines if line.startswith("1. ")), "")
    if returncode != 0:
        return output.strip() or "pkgutil --check-signature failed"
    if not (leaf.startswith("1. Developer ID Installer:")
            and leaf.endswith(f"({HOMEBREW_TEAM_ID})")):  # fmt: skip
        return leaf or "no certificate chain"
    if not any(line.startswith("Notarization: trusted") for line in lines):
        return "not notarized"
    return None


def _check_signature(path: str) -> None:
    check = subprocess.run(  # nosec B603 B607
        ["pkgutil", "--check-signature", path], capture_output=True, text=True,
        timeout=120, check=False,
    )  # fmt: skip
    problem = signature_problem(check.stdout + check.stderr, check.returncode)
    if problem:
        raise ValueError(
            _("The Homebrew installer package is not signed by Homebrew: %s") % problem
        )


async def _run_as(argv: List[str], cwd: str) -> Tuple[int, str]:
    process = await asyncio.create_subprocess_exec(  # nosec B603
        *argv,
        cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        output, _err = await asyncio.wait_for(
            process.communicate(), timeout=INSTALL_SECONDS
        )
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        return -1, _("The Homebrew installer timed out")
    return process.returncode, (output or b"").decode(errors="replace")


def _refusal(user: Optional[Tuple[str, int]]) -> Optional[str]:
    if user is None:
        return _(
            "No one is logged in at this Mac's screen; Homebrew is installed for "
            "that person, so it can be installed once someone logs in."
        )
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or geteuid() != 0:
        return _("Installing Homebrew needs an agent running as root.")
    return None


async def install(user: Optional[Tuple[str, int]] = None) -> Dict[str, Any]:
    """Install Homebrew for the console user; the command's result dict."""
    user = user or macos_console.console_user()
    refusal = _refusal(user)
    if refusal:
        return {"success": False, "error": refusal}
    loop = asyncio.get_running_loop()
    package = None
    try:
        package = await loop.run_in_executor(None, _download)
        await loop.run_in_executor(None, _check_signature, package)
        code, output = await _run_as(
            ["installer", "-pkg", package, "-target", "/"], cwd="/"
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"success": False, "error": str(error)}
    finally:
        if package:
            shutil.rmtree(os.path.dirname(package), ignore_errors=True)
    if code != 0 or not installed_brew():
        return {"success": False,
                "error": output.strip()[-2000:] or _("Installation failed")}  # fmt: skip
    return {"success": True, "message": _("Homebrew installed successfully"),
            "user": user[0]}  # fmt: skip
