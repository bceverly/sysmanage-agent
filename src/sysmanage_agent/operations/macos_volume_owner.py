# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""macOS updates and upgrades with a volume owner's password (2026-12-20).

An Apple Silicon Mac installs macOS only with a volume owner's credentials,
even as root: ``softwareupdate --install`` and the installer's
``startosinstall`` take ``--user USER --stdinpass`` and read the password on
standard input.  The server keeps the password in OpenBAO and sends it only
inside the signed command that installs macOS, encrypted to this host's own
certificate key (``src/security/volume_owner_crypto``).  Here:

* it is opened at the moment of use and given to the tool on its STANDARD
  INPUT -- never on the command line, which ``ps`` shows to every user;
* it is never logged, and any output the tool prints is searched for it and
  redacted before it is kept or sent back;
* the bytearray holding it is zeroed when the install ends;
* before using it, the account is checked to be a volume owner of the boot
  volume (``dscl`` for its GeneratedUID, ``diskutil apfs listUsers /``),
  when those tools answer;
* a refused password gives a reason the operator can act on.

The agent runs as root on macOS (a LaunchDaemon with no UserName), so there
is no sudo rule to widen; ``elevate`` leaves the argv as it is there.
"""

import glob
import logging
import os
import re
import subprocess  # nosec B404
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.security.volume_owner_crypto import (
    CredentialError,
    VolumeOwnerCredential,
    open_credential,
)
from src.sysmanage_agent.core.agent_privileges import elevate

logger = logging.getLogger(__name__)

# The command parameter the server fills (sysmanage
# backend/services/volume_owner_dispatch.py PARAMETER).
PARAMETER = "volume_owner"
REASON_REFUSED = "volume_owner_refused"
REASON_NOT_OWNER = "volume_owner_not_owner"
REASON_UNAVAILABLE = "volume_owner_unavailable"
# ASCII only: \w would also match non-ASCII letters (str patterns are Unicode).
_USERNAME = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}\Z"  # NOSONAR - \w is not ASCII
)
_UUID = re.compile(r"[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")
REDACTED = b"[redacted]"
INSTALLERS = "/Applications/Install macOS*.app"
# What softwareupdate / startosinstall print when the password is wrong.
_REFUSED_MARKERS = (
    "authenticat",
    "password",
    "not authorized",
    "credential",
)


def unavailable_text(code: str) -> str:
    """Why the credential in the command could not be used."""
    if code in (
        "no_host_certificate",
        "host_certificate_expired",
        "host_certificate_not_agent_key",
    ):
        return _(
            "The server holds a volume owner password for this Mac but did not "
            "send it: this host has no current client certificate to encrypt it to"
        )
    if code in ("no_host_key", "wrong_host_key"):
        return _(
            "The volume owner password could not be opened with this host's key "
            "(its certificate changed after the command was queued); try again"
        )
    if code in ("vault_unavailable", "vault_empty", "foreign_tenant"):
        return _("The server could not read the volume owner password from OpenBAO")
    return _("The volume owner password in the command could not be read")


def refused_text() -> str:
    return _("The volume owner password was refused; set it again")


def not_owner_text(username: str) -> str:
    return (
        _(
            "%s is not a volume owner of this Mac; set the password of an account that is"
        )
        % username
    )


def credential_from(
    parameters: Optional[Dict[str, Any]], key_path: Optional[str] = None
) -> Tuple[Optional[VolumeOwnerCredential], Optional[str]]:
    """``(credential, None)``, ``(None, why)`` when one was sent but cannot
    be used, or ``(None, None)`` when the command carries none."""
    envelope = (parameters or {}).get(PARAMETER)
    if envelope is None:
        return None, None
    try:
        credential = open_credential(envelope, key_path)
    except CredentialError as error:
        # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure -- logs only a fixed reason code, never the password
        logger.warning("Volume owner credential not usable: %s", error.code)
        return None, unavailable_text(error.code)
    if not _USERNAME.match(credential.username):
        credential.wipe()
        return None, unavailable_text("malformed")
    return credential, None


def redact(data: Optional[bytes], credential: Optional[VolumeOwnerCredential]) -> str:
    """``data`` as text with the password replaced wherever it appears."""
    data = data or b""
    if credential is not None and credential.password:
        data = data.replace(bytes(credential.password), REDACTED)
    return data.decode("utf-8", errors="replace")


def run_with_password(
    argv: List[str], credential: VolumeOwnerCredential, timeout: int
) -> Tuple[int, str, str]:
    """Run ``argv`` with the password on its standard input; ``(returncode,
    stdout, stderr)`` with the password redacted from both."""
    with subprocess.Popen(  # nosec B603  # fixed argv; the password goes to stdin
        elevate(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        try:
            process.stdin.write(credential.password)
            process.stdin.write(b"\n")
        except BrokenPipeError:
            pass  # the tool quit before reading; its output says why
        finally:
            try:
                process.stdin.close()
            except BrokenPipeError:
                # close() flushed into a pipe the tool already closed; the
                # pipe is shut either way and the tool's output says why.
                pass
            # communicate() must not touch the closed pipe: Python 3.11
            # flushes it and raises "flush of closed file" (CI, 2026-12-21).
            process.stdin = None
        try:
            out, err = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
            return (
                -1,
                redact(out, credential),
                _("Timed out after %d seconds") % timeout,
            )
    return process.returncode, redact(out, credential), redact(err, credential)


def _read(argv: List[str]) -> Optional[str]:
    try:
        result = subprocess.run(  # nosec B603, B607  # fixed argv
            argv, capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _generated_uid(username: str) -> Optional[str]:
    text = _read(["dscl", ".", "-read", f"/Users/{username}", "GeneratedUID"])
    found = _UUID.search(text or "")
    return found.group(0).upper() if found else None


def _owner_flag(listing: str, uid: str) -> Optional[bool]:
    """``Volume Owner: Yes/No`` of ``uid`` in ``diskutil apfs listUsers``."""
    blocks = re.split(r"\+--\s*", listing)[1:]
    for block in blocks:
        if block[:36].upper() != uid:
            continue
        if re.search(r"Volume Owner:\s*Yes", block, re.IGNORECASE):
            return True
        if re.search(r"Volume Owner:\s*No", block, re.IGNORECASE):
            return False
        return None
    return False if blocks else None


def is_volume_owner(username: str) -> Optional[bool]:
    """True / False when the tools tell; None when they cannot (the install
    then decides)."""
    if not _USERNAME.match(username):
        return False
    uid = _generated_uid(username)
    if uid is None:
        return None if _read(["dscl", ".", "-list", "/Users"]) is None else False
    listing = _read(["diskutil", "apfs", "listUsers", "/"])
    if listing is None:
        return None
    return _owner_flag(listing, uid)


def owner_problem(credential: VolumeOwnerCredential) -> Optional[str]:
    """The reason not to try this account, or None."""
    if is_volume_owner(credential.username) is False:
        return not_owner_text(credential.username)
    return None


def was_refused(returncode: int, output: str) -> bool:
    lowered = (output or "").lower()
    return returncode != 0 and any(marker in lowered for marker in _REFUSED_MARKERS)


def failure_text(returncode: int, out: str, err: str) -> str:
    text = (err or out or "")[-2000:]
    if was_refused(returncode, f"{out}\n{err}"):
        return refused_text()
    return text or _("The installer exited with status %d") % returncode


def softwareupdate_argv(label: str, credential: VolumeOwnerCredential) -> List[str]:
    return [
        "softwareupdate",
        "--install",
        label,
        "--agree-to-license",
        "--user",
        credential.username,
        "--stdinpass",
    ]


def install_label(
    label: str, credential: VolumeOwnerCredential, timeout: int
) -> Tuple[bool, str]:
    """``softwareupdate --install <label>`` as the volume owner:
    ``(installed, error)``."""
    problem = owner_problem(credential)
    if problem:
        return False, problem
    code, out, err = run_with_password(
        softwareupdate_argv(label, credential), credential, timeout
    )
    return (True, "") if code == 0 else (False, failure_text(code, out, err))


def _newest_installer() -> Optional[str]:
    found = sorted(glob.glob(INSTALLERS), key=os.path.getmtime, reverse=True)
    return found[0] if found else None


def _fetch_installer(to_version: Optional[str], timeout: int) -> Optional[str]:
    """Download the full installer; None, or the error."""
    argv = ["softwareupdate", "--fetch-full-installer"]
    if to_version:
        argv += ["--full-installer-version", str(to_version)]
    try:
        result = subprocess.run(  # nosec B603  # fixed argv, validated version
            elevate(argv), capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        return str(error)
    if result.returncode != 0:
        return (result.stderr or result.stdout or "")[-2000:] or _(
            "softwareupdate could not download the installer"
        )
    return None


def release_upgrade(
    to_version: Optional[str], parameters: Dict[str, Any], timeout: int
) -> Dict[str, Any]:
    """Download the macOS installer and run ``startosinstall`` as the volume
    owner.  The result the command answers with."""
    credential, problem = credential_from(parameters)
    if credential is None:
        return {"success": False, "error": problem or unavailable_text("malformed"),
                "reason": REASON_UNAVAILABLE}  # fmt: skip
    with credential:
        problem = owner_problem(credential)
        if problem:
            return {"success": False, "error": problem, "reason": REASON_NOT_OWNER}
        error = _fetch_installer(to_version, timeout)
        if error:
            return {"success": False, "error": error}
        app = _newest_installer()
        if app is None:
            return {"success": False,
                    "error": _("No macOS installer was found in /Applications")}  # fmt: skip
        argv = [
            os.path.join(app, "Contents", "Resources", "startosinstall"),
            "--agreetolicense",
            "--nointeraction",
            "--forcequitapps",
            "--user",
            credential.username,
            "--stdinpass",
        ]
        code, out, err = run_with_password(argv, credential, timeout)
    if code == 0:
        return {"success": True, "result": out[-2000:]}
    answer = {"success": False, "error": failure_text(code, out, err)}
    if was_refused(code, f"{out}\n{err}"):
        answer["reason"] = REASON_REFUSED
    return answer
