# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Apple Developer ID checks on a Mac (ROADMAP 28.17).

SysManage's macOS packages are signed with the Developer ID of BCE
Associates, Inc. (Team ID ``M2M9W5M6KG``; scripts/macos-sign.sh), and so is
restate.  Besides the published checksums, a Mac installs nothing that this
team did not sign:

* ``pkg_problem``: ``pkgutil --check-signature`` must say the package is
  signed with a Developer ID Installer certificate of the team, issued by
  Apple for distribution (the agent's self-upgrade, and restate's release
  package before Equip installs it);
  and notarized by Apple (pkgutil's "Notarization:" line, else
  ``spctl --assess --type install``: "source=Notarized Developer ID");
* ``code_problem``: ``codesign --verify --strict`` against the designated
  requirement ``identifier "<id>" and anchor apple generic and certificate
  leaf[subject.OU] = "<team>"`` (restate and restate-proxy inside restate's
  package).

Each returns None when the signature is the team's, else the reason in
English (shown to the operator with the command's result).  Fixed argv
lists, never a shell.
"""

import re
from typing import Callable, Dict, Optional, Tuple

TEAM_ID = "M2M9W5M6KG"
PKGUTIL = "/usr/sbin/pkgutil"
CODESIGN = "/usr/bin/codesign"
SPCTL = "/usr/sbin/spctl"

_DISTRIBUTION = "signed by a developer certificate issued by Apple for distribution"
# The leaf of the chain pkgutil prints first ("1. Developer ID Installer: ...").
_LEAF = re.compile(
    r"^\s*1\.\s+Developer ID Installer: .+ \(([A-Z0-9]{10})\)\s*$", re.MULTILINE
)
# pkgutil prints this line for a package whose notarization ticket it found
# (stapled, as SysManage's and restate's releases are); older macOS releases
# print no Notarization line at all, so spctl answers instead.
_NOTARIZED = "Notarization: trusted by the Apple notary service"
_SPCTL_SOURCE = "source=Notarized Developer ID"
_SPCTL_ORIGIN = re.compile(
    r"^origin=Developer ID Installer: .+ \(([A-Z0-9]{10})\)\s*$", re.MULTILINE
)
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,127}\Z", re.ASCII)


def requirement(identifier: str, team: str = TEAM_ID) -> str:
    """The code requirement a SysManage or restate program must meet."""
    if not _IDENTIFIER.match(identifier):
        raise ValueError(f"not a code signing identifier: {identifier!r}")
    return (
        f'identifier "{identifier}" and anchor apple generic and '
        f'certificate leaf[subject.OU] = "{team}"'
    )


# restate's exact designated requirements, as ``codesign -d -r-`` printed them
# on the signed restate 6.0.0.12 binaries (restate session, 2026-12-28;
# ROADMAP 28.17), with codesign's "/* exists */" comments left out.  Their
# identifiers are restate's bundle-style ones, not the file names, so the
# identifier + Team ID fallback (``requirement``) would refuse them.
DESIGNATED_REQUIREMENTS: Dict[str, Optional[str]] = {
    "restate": (
        'identifier "com.github.bceverly.restate.restate" and anchor apple generic and '
        "certificate 1[field.1.2.840.113635.100.6.2.6] and "
        "certificate leaf[field.1.2.840.113635.100.6.1.13] and "
        "certificate leaf[subject.OU] = M2M9W5M6KG"
    ),
    "restate-proxy": (
        'identifier "com.github.bceverly.restate.restate-proxy" and anchor apple generic and '
        "certificate 1[field.1.2.840.113635.100.6.2.6] and "
        "certificate leaf[field.1.2.840.113635.100.6.1.13] and "
        "certificate leaf[subject.OU] = M2M9W5M6KG"
    ),
}


def designated_requirement(identifier: str) -> str:
    """The requirement ``codesign --verify -R`` checks for ``identifier``:
    restate's own designated requirement once it is filled in above, else
    identifier + Team ID."""
    exact = DESIGNATED_REQUIREMENTS.get(identifier)
    return exact if exact else requirement(identifier)


def pkg_argv(package: str) -> list:
    return [PKGUTIL, "--check-signature", package]


def code_argv(path: str, identifier: str) -> list:
    return [CODESIGN, "--verify", "--strict", f"-R={designated_requirement(identifier)}",
            path]  # fmt: skip


def spctl_argv(package: str) -> list:
    return [SPCTL, "--assess", "--type", "install", "-vv", package]


def pkg_notarized(output: str) -> bool:
    """True when ``pkgutil --check-signature`` itself says Apple's notary
    service trusts the package."""
    return _NOTARIZED in (output or "")


def spctl_verdict(code: int, output: str, team: str = TEAM_ID) -> Optional[str]:
    """None when ``spctl --assess --type install -vv`` accepted the package
    as notarized and signed by the team's Developer ID Installer.  A Mac with
    Gatekeeper's assessments turned off answers "override=security disabled"
    with no source: that is not a notarization, so it is refused too."""
    text = output or ""
    origin = _SPCTL_ORIGIN.search(text)
    if code == 0 and _SPCTL_SOURCE in text and origin and origin.group(1) == team:
        return None
    detail = " ".join(text.split())[-300:]
    return f"the package is not notarized by Apple: {detail}".rstrip(": ")


def pkg_verdict(code: int, output: str, team: str = TEAM_ID) -> Optional[str]:
    """None when ``pkgutil --check-signature``'s answer (``code``, its
    output) shows the team's Developer ID Installer signature."""
    text = output or ""
    if code != 0 or "Status: no signature" in text:
        return "the package is not signed with a Developer ID"
    if _DISTRIBUTION not in text:
        return (
            "the package is not signed with a Developer ID certificate issued by Apple"
        )
    leaf = _LEAF.search(text)
    if leaf is None:
        return "the package is not signed with a Developer ID Installer certificate"
    if leaf.group(1) != team:
        return f"the package is signed by Team ID {leaf.group(1)}, not {team}"
    return None


def pkg_unsigned(output: str) -> bool:
    """True only when ``pkgutil --check-signature`` found no signature at all
    (not a broken, expired or foreign one: those stay refusals)."""
    return "Status: no signature" in (output or "")


def code_verdict(code: int, output: str, path: str, identifier: str) -> Optional[str]:
    """None when ``codesign --verify -R`` accepted ``path``."""
    if code == 0:
        return None
    detail = " ".join((output or "").split())[-300:]
    return (
        f"{path} does not meet the code requirement of {identifier} "
        f"(Team ID {TEAM_ID}): {detail}"
    ).rstrip(": ")


def pkg_problem(package: str, run: Callable[[list], Tuple[int, str]]) -> Optional[str]:
    """``run(argv) -> (exit code, output)``, synchronous."""
    try:
        code, output = run(pkg_argv(package))
    except OSError as error:
        return f"the package signature could not be checked: {error}"
    problem = pkg_verdict(code, output)
    if problem or pkg_notarized(output):
        return problem
    try:
        code, output = run(spctl_argv(package))
    except OSError as error:
        return f"the package notarization could not be checked: {error}"
    return spctl_verdict(code, output)
