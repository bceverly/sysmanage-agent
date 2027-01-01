# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Authenticode checks on Windows (ROADMAP 28.6).

Windows code signing goes through SignPath's open-source program (decided
2026-12-27): the release job signs the MSI (build-and-release.yml, build-
windows, skipped until the SignPath settings exist).  Besides the published
checksums, the agent's self-upgrade then refuses an MSI whose Authenticode
signature Windows does not report as ``Valid`` (WinVerifyTrust: intact,
chain trusted, not revoked), or that a publisher other than the expected one
signed.

Built now and OFF: ``REQUIRE_AUTHENTICODE`` stays False until signed
releases exist, as ``ACCEPT_UNSIGNED_RESTATE_PKG`` was for restate's macOS
package.  Turn it on in the first release AFTER the first signed one, so an
agent never refuses the release it is upgrading to merely because that one
is the first to be signed.

PowerShell's ``Get-AuthenticodeSignature`` does the check (no ctypes, no
WinVerifyTrust binding to maintain).  The path travels in the environment,
never inside the command text (as core/windows_own_files does).
"""

import json
import ntpath
import os
import subprocess  # nosec B404  # fixed argv of powershell, no shell
from typing import Callable, Dict, Mapping, Optional

# OFF until SignPath-signed releases exist (decision 2026-12-27).
REQUIRE_AUTHENTICODE = False

# The publisher SignPath's open-source program signs with: its certificates
# are issued to the SignPath Foundation, not to the project.  Each name in
# the certificate's subject must be there with this value.  Confirm against
# the first signed release (its build log prints the signer) before turning
# REQUIRE_AUTHENTICODE on, and change it if SignPath issues the certificate
# in another name.
EXPECTED_PUBLISHER: Dict[str, str] = {
    "CN": "SignPath Foundation",
    "O": "SignPath Foundation",
}

PATH_VARIABLE = "SYSMANAGE_SIGNED_FILE"
SCRIPT = (
    "$s = Get-AuthenticodeSignature -LiteralPath $env:" + PATH_VARIABLE + "; "
    "$c = $s.SignerCertificate; "
    "[pscustomobject]@{Status = [string]$s.Status; "
    "Subject = $(if ($c) { $c.Subject } else { '' }); "
    "Thumbprint = $(if ($c) { $c.Thumbprint } else { '' })} "
    "| ConvertTo-Json -Compress"
)
TIMEOUT = 120


def powershell(environ: Optional[Mapping[str, str]] = None) -> str:
    """Windows PowerShell by its full path (the service's PATH may lag)."""
    env = os.environ if environ is None else environ
    root = env.get("SystemRoot") or "C:\\Windows"
    return ntpath.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def argv(environ: Optional[Mapping[str, str]] = None) -> list:
    return [powershell(environ), "-NoProfile", "-NonInteractive", "-Command", SCRIPT]


def subject_names(subject: str) -> Dict[str, str]:
    """``CN=SignPath Foundation, O=SignPath Foundation, C=US`` as a dict.
    Quoted values (``O="A, Inc."``) keep their commas."""
    names: Dict[str, str] = {}
    word, quoted = "", False
    parts = []
    for char in subject or "":
        if char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            parts.append(word)
            word = ""
            continue
        word += char
    parts.append(word)
    for part in parts:
        key, sep, value = part.strip().partition("=")
        if sep and key.strip() and key.strip().upper() not in names:
            names[key.strip().upper()] = value.strip().strip('"')
    return names


def verdict(code: int, output: str,
            publisher: Optional[Mapping[str, str]] = None) -> Optional[str]:  # fmt: skip
    """None when PowerShell's answer (``code``, its JSON) shows a Valid
    signature by ``publisher`` (default EXPECTED_PUBLISHER), else why not."""
    wanted = EXPECTED_PUBLISHER if publisher is None else publisher
    try:
        answer = json.loads((output or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        answer = None
    if code != 0 or not isinstance(answer, dict):
        return "the Authenticode signature could not be read"
    status = str(answer.get("Status") or "")
    if status == "NotSigned":
        return "the installer is not signed"
    if status != "Valid":
        return f"the installer's Authenticode signature is {status or 'unknown'}, not Valid"
    names = subject_names(str(answer.get("Subject") or ""))
    for key, value in wanted.items():
        if names.get(key) != value:
            return (
                f"the installer is signed by {answer.get('Subject')!s}, "
                f"not by {', '.join(f'{k}={v}' for k, v in wanted.items())}"
            )
    return None


def problem(path: str, run: Callable = subprocess.run,
            environ: Optional[Mapping[str, str]] = None) -> Optional[str]:  # fmt: skip
    """None when ``path`` carries a Valid Authenticode signature of the
    expected publisher, else the reason (English, for the operator)."""
    env = dict(os.environ if environ is None else environ)
    env[PATH_VARIABLE] = path
    try:
        done = run(argv(env), capture_output=True, text=True, timeout=TIMEOUT,
                   env=env, check=False)  # fmt: skip  # nosec B603  # fixed argv
    except (OSError, subprocess.SubprocessError) as error:
        return f"the Authenticode signature could not be checked: {error}"
    return verdict(done.returncode, done.stdout or "")
