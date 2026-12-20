# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate and restate-proxy updates where no package manager reports them
(2026-12-04).

Ubuntu (restate's PPA), Fedora (its COPR) and macOS (its Homebrew tap) list a
newer restate with every other update.  Everywhere Equip installs restate from
its GitHub release -- Windows, the BSDs, RHEL and its rebuilds, openSUSE,
Alpine, Debian (``backup/equip_release.py``) -- nothing does: the package was
installed from a file, so no repository offers its next version (production,
2026-12-04: netbsd and t480 on 3.5.0.3, x13s on 4.1.0.4, with 4.1.0.5 out).

So on those hosts the update scan compares the installed versions with
restate's newest release and lists what is behind as ``restate-release``
updates, and applying one runs Equip's upgrade -- the same as "Repair or
upgrade restate", from the same checked release.  The newest release is
looked up at most every ``LATEST_TTL``.

An update is listed only when that release has a package for this host: a
release built for other OS releases is not offered, since applying it could
only fail (production, netbsd on NetBSD 10.1, 2026-12-20: restate 5.6.0.10
was built for NetBSD 10.2 and 11.1 only, and "Update" failed with
no_release three days running).
"""

import logging
import platform
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.backup import restate_probe

logger = logging.getLogger(__name__)

MANAGER = "restate-release"
LATEST_TTL = 6 * 3600
# (package name, tool_versions key)
TOOLS = (("restate", "restate"), ("restate-proxy", "restate_proxy"))

_latest: Dict[str, Any] = {"version": None, "at": 0.0}
# The newest release's SHA256SUMS, by version: {version: {file: sha256}}.
_sums: Dict[str, Dict[str, str]] = {}


def _key(version: str) -> Tuple[int, ...]:
    """4.1.0.5 -> (4, 1, 0, 5); a suffix (-dev, ~noble1) is ignored."""
    parts = []
    for part in str(version).split("-", 1)[0].split("~", 1)[0].split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def newer(available: Optional[str], installed: Optional[str]) -> bool:
    """True when ``available`` is a later release than ``installed``."""
    if not available or not installed:
        return False
    return _key(available) > _key(installed)


def latest_version(fetch: Callable = release.fetch, now: Callable = time.time):
    """restate's newest release version, cached; None when unknown."""
    if _latest["version"] and now() - _latest["at"] < LATEST_TTL:
        return _latest["version"]
    try:
        final, _ = fetch(release.RELEASES_URL + "/latest", 1 << 20)
    except OSError as error:
        logger.debug("restate's newest release not looked up: %s", error)
        return _latest["version"]
    found = release.version_from_url(final)
    if found:
        _latest.update(version=found, at=now())
    return found or _latest["version"]


def _from_release(system: Optional[str]) -> bool:
    """Equip installs restate on this host from its GitHub release."""
    # Imported here: equip is heavy and this is rarely called.
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.backup import equip  # noqa: PLC0415

    found = equip.target(system or platform.system())
    return found is not None and (
        found.kind in release.KINDS or found.kind == equip.AMAZON
    )


def _release_sums(version: str, fetch: Callable = release.fetch) -> Dict[str, str]:
    """The release's ``{file: sha256}``, fetched once per version."""
    if version not in _sums:
        url = f"{release.RELEASES_URL}/download/v{version}/SHA256SUMS"
        _, body = fetch(url, release.MAX_SUMS_BYTES)
        _sums.clear()  # only the newest release is ever asked about
        _sums[version] = release.parse_sums(body.decode("utf-8", "replace"))
    return _sums[version]


def has_package(
    version: str,
    proxy: bool,
    system: Optional[str] = None,
    sums: Callable = _release_sums,
) -> bool:
    """The release ``version`` has this host's package(s).  True when that
    cannot be told (the release unreachable): an update is then listed, as
    before, rather than hidden."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.backup import equip  # noqa: PLC0415

    found = equip.target(system or platform.system())
    if found is None:
        return False
    kind = release.EL if found.kind == equip.AMAZON else found.kind
    try:
        listed = sums(version)
    except OSError as error:
        logger.debug("restate %s's package list not read: %s", version, error)
        return True
    names = release.asset_names(kind, version, found.release, found.arch, listed, proxy)
    if not names:
        logger.info("restate %s has no package for this system (%s %s %s): not offered",
                    version, kind, found.release, found.arch)  # fmt: skip
    return bool(names)


def available(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    system: Optional[str] = None,
    versions: Callable = restate_probe.tool_versions,
    latest: Callable = latest_version,
    from_release: Callable = _from_release,
    installable: Callable = has_package,
) -> List[Dict[str, Any]]:
    """The update entries for this host (an empty list where none apply)."""
    try:
        if not from_release(system):
            return []
        installed = versions()
        current = {
            name: installed.get(key) for name, key in TOOLS if installed.get(key)
        }
        newest = latest() if current else None
        behind = {name: old for name, old in current.items() if newer(newest, old)}
        if not behind or not installable(newest, "restate-proxy" in current, system):
            return []
        return [{
            "package_name": name,
            "current_version": old,
            "available_version": newest,
            "package_manager": MANAGER,
            "source": "github.com/bceverly/restate",
            "is_security_update": False,
            "is_system_update": False,
            "requires_reboot": False,
            "update_size": 0,
        } for name, old in behind.items()]  # fmt: skip
    except Exception as error:  # pylint: disable=broad-except
        logger.warning("restate release updates not checked: %s", error)
        return []


def split(packages: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """``(others, restate's)`` of the packages asked to be updated."""
    ours = [p for p in packages if p.get("package_manager") == MANAGER]
    return [p for p in packages if p.get("package_manager") != MANAGER], ours


async def apply(packages: List[Dict], run_equip: Optional[Callable] = None):
    """Upgrade restate (and restate-proxy, where installed) from the newest
    release: ``(updated, failed)`` entries for the update results."""
    if not packages:
        return [], []
    names = [p.get("package_name") or p.get("name") for p in packages]
    if run_equip is None:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.backup import equip  # noqa: PLC0415

        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations import (  # noqa: PLC0415
            backup_operations,
        )

        async def run_equip(proxy: bool):
            return await equip.equip(
                backup_operations.default_state_dir(), proxy=proxy, upgrade=True,
                detect=equip.detect_commercial,
            )  # fmt: skip

    before = restate_probe.tool_versions()
    result = await run_equip(bool(before.get("restate_proxy")))
    restate_probe.forget()  # the installed binaries changed: ask again
    after = restate_probe.tool_versions()
    if not result.get("success"):
        error = ": ".join(str(part) for part in (
            result.get("reason") or result.get("error") or "install_failed",
            result.get("detail")) if part)  # fmt: skip
        return [], [{"package_name": name, "package_manager": MANAGER, "error": error}
                    for name in names]  # fmt: skip
    keys = dict(TOOLS)
    done, failed = [], []
    for name in names:
        old = before.get(keys.get(name, "restate"))
        new = after.get(keys.get(name, "restate"))
        # An installer can exit 0 having changed nothing (OpenBSD's pkg_add
        # -u FILE did, 2026-12-06): updated only when the version moved.
        if newer(new, old):
            done.append({"package_name": name, "package_manager": MANAGER,
                         "old_version": old, "new_version": new})  # fmt: skip
        else:
            failed.append({"package_name": name, "package_manager": MANAGER,
                           "error": f"still {new or 'not installed'} after the upgrade"})  # fmt: skip
    return done, failed
