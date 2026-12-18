# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``apply_updates`` applies only what this host's own update scan lists (28.2).

The server could "update" any name the name guard accepts, and several
managers install a package that is not there yet when asked to upgrade it
(``pacman -S --needed``, ``apk add --upgrade``, ``choco upgrade``,
``pkgin install``): an update request was a second install path.  Every
update the server shows came from this agent's scan (``package_name`` and
``package_manager`` of a ``package_updates_update`` entry), so a request
naming anything else is refused.

The newest scan is remembered (:func:`remember`, called wherever the agent
scans).  A request naming something it does not hold -- the agent restarted
since, or the scan is older than the server's list -- gets one fresh scan
before anything is refused.

``syspatch`` is not matched: it applies every pending patch whatever is
named, and advisory remediation names the advisory's patch ids.
"""

import asyncio
import logging
import threading
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.i18n import N_, _

logger = logging.getLogger(__name__)

UNNAMED_MANAGERS = frozenset({"syspatch"})
_NOT_LISTED = N_("Not listed by this host's own update scan")

_lock = threading.Lock()
_state: Dict[str, Optional[Set[Tuple[str, str]]]] = {"known": None}


def _key(package: Dict[str, Any]) -> Tuple[str, str]:
    name = package.get("package_name") or package.get("name") or ""
    return str(name), str(package.get("package_manager") or "")


def remember(info: Any) -> None:
    """Keep the updates a scan found (a failed scan changes nothing)."""
    if not isinstance(info, dict) or info.get("error"):
        return
    updates = info.get("available_updates")
    if not isinstance(updates, list):
        return
    known = {_key(update) for update in updates if isinstance(update, dict)}
    with _lock:
        _state["known"] = known


def forget() -> None:
    """Drop the remembered scan (tests)."""
    with _lock:
        _state["known"] = None


def _known() -> Set[Tuple[str, str]]:
    with _lock:
        return set(_state["known"] or ())


def _unnamed(package: Dict[str, Any]) -> bool:
    """A manager that applies every pending patch whatever is named.  The
    manager is the server's value: a list raised TypeError (unhashable) in
    the background update task (28.2 fuzz)."""
    manager = package.get("package_manager")
    return isinstance(manager, str) and manager in UNNAMED_MANAGERS


def _unlisted(packages: List[Dict[str, Any]], known: Set[Tuple[str, str]]) -> list:
    return [
        package
        for package in packages
        if not _unnamed(package) and _key(package) not in known
    ]


async def split(
    packages: List[Dict[str, Any]], scan: Callable[[], Dict[str, Any]]
) -> Tuple[list, list]:
    """``(listed, refused)``.  ``scan`` is ``get_available_updates``; it runs
    (in a thread) only when the remembered scan lacks something asked for."""
    if _unlisted(packages, _known()):
        try:
            remember(await asyncio.to_thread(scan))
        except Exception as error:  # pylint: disable=broad-except
            logger.exception(_("Update scan before applying updates failed: %s"), error)
    missing = _unlisted(packages, _known())
    refused = []
    for package in missing:
        logger.warning(
            "Refusing update %r (%s): not in this host's update scan",
            _key(package)[0],
            _key(package)[1],
        )
        refused.append(
            {
                "package_name": _key(package)[0],
                "package_manager": package.get("package_manager"),
                "error": _(_NOT_LISTED),
            }
        )
    missing_ids = {id(package) for package in missing}
    listed = [package for package in packages if id(package) not in missing_ids]
    return listed, refused
