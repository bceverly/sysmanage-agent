# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The releases a Fedora, Alpine, FreeBSD, NetBSD or Ubuntu host can upgrade to.

ROADMAP 28.16 (wave 5 follow-up): those four release-upgrade methods need
the target release named (``release_upgrade_probe.NEEDS_TARGET``), and the
host alone cannot tell what its vendor has published since, so the server's
target picker was empty and an operator had to type a version.  The update
scan (which may use the network) asks each vendor's own release index:

* Fedora -- ``fedoraproject.org/releases.json`` (numbered releases only, no
  Beta)
* Alpine -- the mirror the host already uses (``/etc/apk/repositories``),
  ``latest-stable/releases/<arch>/latest-releases.yaml``
* FreeBSD -- the ``N.M-RELEASE/`` directories on download.freebsd.org
* NetBSD -- the ``NetBSD-N.M/`` directories on cdn.netbsd.org
* Ubuntu -- the meta-release file ``do-release-upgrade`` itself reads
  (changelogs.ubuntu.com ``meta-release-lts`` for ``Prompt=lts``,
  ``meta-release`` for ``Prompt=normal``, nothing for ``Prompt=never``):
  the next supported release only, as the tool goes one release (one LTS)
  at a time.  The host asks its own OS vendor, as its update-notifier does;
  the upgrader's announcement file is often empty (production 2026-12-20)

The newer releases are kept in a small file in the agent's state directory,
which ``release_upgrade_probe`` reads for the capability report (a file
read: probes never touch the network).  Each also gets an update-scan row
(``fedora-release`` / ``alpine-release`` / ``freebsd-upgrade`` /
``netbsd-upgrade``), the shape the server counts as an OS upgrade.  Fail soft: an unreachable index keeps the last answer.
"""

import json
import logging
import os
import platform
import re
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.collection import ubuntu_release_policy

logger = logging.getLogger(__name__)

CACHE_NAME = "release-targets.json"
TIMEOUT = 15
MAX_BYTES = 2 * 1024 * 1024
# The server keeps at most ten targets.
MAX_TARGETS = 10

FEDORA_INDEX = "https://fedoraproject.org/releases.json"
ALPINE_MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
ALPINE_REPOSITORIES = "/etc/apk/repositories"
FREEBSD_INDEX = "https://download.freebsd.org/releases/{arch}/"
NETBSD_INDEX = "https://cdn.netbsd.org/pub/NetBSD/"
UBUNTU_INDEX = {
    ubuntu_release_policy.LTS: "https://changelogs.ubuntu.com/meta-release-lts",
    ubuntu_release_policy.NORMAL: "https://changelogs.ubuntu.com/meta-release",
}
_ALPINE_BRANCH = re.compile(r"v(\d+\.\d+)")
# One stripped line of /etc/apk/repositories naming a branch's main repo.
_ALPINE_MAIN = re.compile(r"(https?://\S+?)/v\d+\.\d+/main")
_FREEBSD_RELEASE_MARK = "-RELEASE/"

# The release-upgrade method names (operations/release_upgrade.METHODS).
FEDORA = "dnf-system-upgrade"
ALPINE = "apk-branch"
FREEBSD = "freebsd-update"
NETBSD = "netbsd-sysupgrade"
UBUNTU = "do-release-upgrade"
# OpenBSD's newest release is read from openbsd.org by the update scan
# (update_detection_bsd), which saves it here for the capability report.
OPENBSD = "openbsd-sysupgrade"

# FreeBSD's download tree nests arm64 under its MACHINE_ARCH.
_FREEBSD_ARCH = {"arm64": "arm64/aarch64", "aarch64": "arm64/aarch64"}

Opener = Callable[..., Any]


def version_key(version: str) -> tuple:
    """``"14.3"`` -> ``(14, 3)``; the numeric prefix of each part."""
    key = []
    for part in str(version).split("."):
        match = re.match(r"\d+", part)
        if not match:
            break
        key.append(int(match.group(0)))
    return tuple(key)


def newer(versions: List[str], current: str, width: int = 2) -> List[str]:
    """The distinct ``versions`` above ``current``, oldest first, compared
    on their first ``width`` numbers (Alpine's 3.21.2 is branch 3.21)."""
    floor = version_key(current)[:width]
    found = {v for v in versions if floor and version_key(v)[:width] > floor}
    return sorted(found, key=version_key)[-MAX_TARGETS:]


def target_of(text: Optional[str]) -> Optional[str]:
    """``"Fedora 43"`` -> ``"43"``, ``"14.3"`` -> ``"14.3"``: the version in
    a row's ``available_version`` (the server reads it the same way)."""
    match = re.search(r"\d[\w.\-]*", str(text or ""))
    return match.group(0) if match else None


def fedora_versions(text: str) -> List[str]:
    """Numbered releases in releases.json ("43", never "43 Beta")."""
    try:
        entries = json.loads(text)
    except ValueError:
        return []
    if not isinstance(entries, list):
        return []
    return [
        str(entry.get("version"))
        for entry in entries
        if isinstance(entry, dict) and str(entry.get("version", "")).isdigit()
    ]


def alpine_versions(text: str) -> List[str]:
    """The ``branch: v3.21`` of latest-releases.yaml, as ``3.21``.  Line by
    line, not one multi-line regex: ``^\\s*-?\\s*`` backtracks
    super-linearly on a long run of blanks."""
    found = []
    for line in text.split("\n"):
        body = line.strip()
        if body.startswith("-"):
            body = body[1:].lstrip()
        key, colon, value = body.partition(":")
        if colon and key == "branch":
            match = _ALPINE_BRANCH.fullmatch(value.lstrip())
            if match:
                found.append(match.group(1))
    return found


def freebsd_versions(text: str) -> List[str]:
    """``14.3-RELEASE/`` directory names, as ``14.3``.  String operations,
    not a regex: ``(\\d+\\.\\d+)-RELEASE/`` rescans a long run of digits
    from every digit.  Same matches as that regex (digits are Unicode
    decimals, like ``\\d``): the whole digit run before the dot, and the
    digits between the last dot and the marker."""
    found = []
    for piece in text.split(_FREEBSD_RELEASE_MARK)[:-1]:
        head, dot, minor = piece.rpartition(".")
        if not dot or not minor.isdecimal():
            continue
        start = len(head)
        while start and head[start - 1].isdecimal():
            start -= 1
        if start < len(head):
            found.append(f"{head[start:]}.{minor}")
    return list(dict.fromkeys(found))


def netbsd_versions(text: str) -> List[str]:
    """``NetBSD-10.1/`` directory names (no RC or beta), as ``10.1``."""
    return list(dict.fromkeys(re.findall(r"NetBSD-(\d+\.\d+)/", text)))


def ubuntu_versions(text: str) -> List[str]:
    """The supported releases of a meta-release file (``Version: 26.04.1
    LTS`` with ``Supported: 1``), as ``26.04``.  Stanzas are separated by a
    blank line; parsed line by line."""
    found = []
    for stanza in text.replace("\r\n", "\n").split("\n\n"):
        fields = {}
        for line in stanza.split("\n"):
            key, colon, value = line.partition(":")
            if colon:
                fields[key.strip()] = value.strip()
        match = re.match(r"(\d+\.\d+)", fields.get("Version", ""))
        if match and fields.get("Supported") == "1":
            found.append(match.group(1))
    return list(dict.fromkeys(found))


def _next_only(targets: List[str]) -> List[str]:
    """``do-release-upgrade`` offers the next release only (22.04 -> 24.04,
    never straight to 26.04)."""
    return targets[:1]


def alpine_mirror(repositories: str) -> str:
    """The mirror the host's own ``/etc/apk/repositories`` names (an air-
    gapped host's local one), else the public CDN."""
    for line in repositories.split("\n"):
        # Line by line, stripped: a multi-line ``^\s*...\s*$`` backtracked
        # over long runs of blanks.  Same first match as before.
        match = _ALPINE_MAIN.fullmatch(line.strip())
        if match:
            return match.group(1)
    return ALPINE_MIRROR


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return ""


def _fetch(url: str, opener: Opener) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "sysmanage-agent"})
    with opener(request, timeout=TIMEOUT) as response:  # nosec B310 # https only
        return response.read(MAX_BYTES).decode("utf-8", errors="replace")


def plan(system: str, ident: Dict[str, str], machine: str = "") -> Optional[Dict]:
    """``{method, current, url, parse, width}`` for this host, or None when
    its method finds its own target (or there is none)."""
    machine = machine or platform.machine()
    if system == "Linux" and ident.get("id") == "fedora":
        return {"method": FEDORA, "current": ident.get("version", ""),
                "url": FEDORA_INDEX, "parse": fedora_versions, "width": 1}  # fmt: skip
    if system == "Linux" and ident.get("id") == "alpine":
        base = alpine_mirror(_read(ALPINE_REPOSITORIES))
        url = f"{base}/latest-stable/releases/{machine}/latest-releases.yaml"
        return {"method": ALPINE, "current": ident.get("version", ""),
                "url": url, "parse": alpine_versions, "width": 2}  # fmt: skip
    if system == "FreeBSD":
        arch = _FREEBSD_ARCH.get(machine, machine)
        return {"method": FREEBSD, "current": platform.release().split("-")[0],
                "url": FREEBSD_INDEX.format(arch=arch),
                "parse": freebsd_versions, "width": 2}  # fmt: skip
    if system == "NetBSD":
        return {"method": NETBSD, "current": platform.release(),
                "url": NETBSD_INDEX, "parse": netbsd_versions, "width": 2}  # fmt: skip
    if system == "Linux" and ident.get("id") == "ubuntu":
        url = UBUNTU_INDEX.get(ubuntu_release_policy.prompt())
        if url is None:  # Prompt=never: no release upgrade is wanted
            return None
        return {"method": UBUNTU, "current": ident.get("version", ""), "url": url,
                "parse": ubuntu_versions, "width": 2, "select": _next_only}  # fmt: skip
    return None


def discover(
    system: str, ident: Dict[str, str], opener: Optional[Opener] = None
) -> Optional[Dict[str, Any]]:
    """``{method, current, targets, checked_at}`` from the vendor's index;
    None when this host has no such method or the index cannot be read."""
    found = plan(system, ident)
    if found is None or not found["current"]:
        return None
    try:
        text = _fetch(found["url"], opener or urllib.request.urlopen)
    except Exception as error:  # pylint: disable=broad-except
        logger.warning(
            _("Could not read the release index %s: %s"), found["url"], error
        )
        return None
    targets = newer(found["parse"](text), found["current"], found["width"])
    return {
        "method": found["method"],
        "current": found["current"],
        "targets": found.get("select", list)(targets),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def _state_dir() -> str:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import backup_operations

    return backup_operations.default_state_dir()


def save(found: Dict[str, Any], state_dir: Optional[str] = None) -> None:
    """Keep ``found`` for the capability report."""
    path = os.path.join(state_dir or _state_dir(), CACHE_NAME)
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(found, handle)
        os.replace(path + ".tmp", path)
    except OSError as error:
        logger.warning(_("Could not save the release targets: %s"), error)


def _saved(method: str, current: str, state_dir: Optional[str]) -> Optional[Dict]:
    """The saved answer for ``method`` while the host still runs the release
    it was found for (after an upgrade it is stale), else None."""
    try:
        with open(
            os.path.join(state_dir or _state_dir(), CACHE_NAME), "r", encoding="utf-8"
        ) as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("method") != method:
        return None
    if version_key(data.get("current", "")) != version_key(current):
        return None
    return data


def cached(method: str, current: str, state_dir: Optional[str] = None) -> List[str]:
    """The saved targets for ``method`` (none when nothing is saved)."""
    data = _saved(method, current, state_dir) or {}
    return [str(t) for t in data.get("targets") or [] if isinstance(t, str)]


def known(method: str, current: str, state_dir: Optional[str] = None) -> bool:
    """Whether the vendor's index has been read for this release: an empty
    :func:`cached` then means nothing is newer, not "never asked"."""
    return _saved(method, current, state_dir) is not None


# Systems whose branches get point releases that supersede the last one.
_BRANCHED = (FREEBSD, NETBSD)


def row_target(found: Dict[str, Any]) -> str:
    """The release the update-scan row names: on FreeBSD and NetBSD the
    newest point release of the host's own branch when there is one (it
    supersedes the host's release, and software is built for it -- restate
    5.6.0.10 was built for NetBSD 10.2 and 11.1, not 10.1; production
    2026-12-20), else the newest release.  The target picker offers all."""
    targets = found["targets"]
    if found.get("method") in _BRANCHED:
        branch = str(found.get("current", "")).split(".", 1)[0]
        same = [t for t in targets if str(t).split(".", 1)[0] == branch]
        if same:
            return same[-1]
    return targets[-1]


def row(found: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The update-scan row for the newest target, in the shape the server
    counts as an OS upgrade (backend/api/updates/constants.py); None when
    nothing is newer."""
    if not found.get("targets"):
        return None
    target = row_target(found)
    if found["method"] == FEDORA:
        name, manager, shown = (
            "Fedora Release Upgrade",
            "fedora-release",
            f"Fedora {target}",
        )
    elif found["method"] == FREEBSD:
        name, manager, shown = "FreeBSD Release Upgrade", "freebsd-upgrade", target
    elif found["method"] == ALPINE:
        name, manager, shown = "Alpine Release Upgrade", "alpine-release", target
    elif found["method"] == NETBSD:
        name, manager, shown = "NetBSD Release Upgrade", "netbsd-upgrade", target
    elif found["method"] == UBUNTU:
        name, manager, shown = "Ubuntu Release Upgrade", "ubuntu-release", target
    else:
        return None
    return {
        "package_name": name,
        "current_version": found["current"],
        "available_version": shown,
        "package_manager": manager,
        "is_security_update": False,
        "is_system_update": True,
        "is_release_upgrade": True,
        "requires_reboot": True,
    }


def refresh(
    system: Optional[str] = None,
    ident: Optional[Dict[str, str]] = None,
    opener: Optional[Opener] = None,
    state_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Ask the vendor, keep the answer, return the update-scan rows."""
    system = system or platform.system()
    if ident is None:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations.release_upgrade import host_identity

        ident = host_identity()
    found = discover(system, ident, opener)
    if found is None:
        return []
    save(found, state_dir)
    one = row(found)
    return [one] if one else []
