# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Where a deb / rpm agent gets its upgrades from, before it asks for one.

``apt-get install --only-upgrade``, ``dnf upgrade`` and ``zypper update``
all exit 0 when no repository offers a newer sysmanage-agent, so a host
installed from a downloaded .deb / .rpm (or Debian, which the Ubuntu PPA
does not serve) answered "Agent updated successfully" and upgraded nothing
(ROADMAP 28.16, GAP-A30 / E-23; FreeBSD had the same bug until 2026-12-10).

So the package manager is asked first, without changing anything:

* ``UPGRADE`` -- a configured repository has a newer version: upgrade.
* ``CURRENT`` -- a repository carries the agent and has nothing newer.
* ``NO_REPOSITORY`` -- no repository carries it (installed from a file):
  the agent says so instead of claiming an upgrade.
* ``None`` -- the question could not be answered: the upgrade runs as it
  always did.

The strict snap (``sysmanage-agent-strict``) is updated by snapd itself; it
has no snapd-control plug and no ``snap`` binary inside its confinement, so
it must never try ``snap refresh`` (E-13).
"""

import logging
import os
import subprocess  # nosec B404
from typing import Callable, List, Optional

from src.sysmanage_agent.core.agent_privileges import elevate

logger = logging.getLogger(__name__)

PACKAGE = "sysmanage-agent"
STRICT_SNAP = "sysmanage-agent-strict"

UPGRADE = "upgrade"
CURRENT = "current"
NO_REPOSITORY = "no_repository"

_TIMEOUT = 180


def is_strict_snap(environ=None) -> bool:
    """Running as the strict (published) snap."""
    return (environ if environ is not None else os.environ).get(
        "SNAP_NAME"
    ) == STRICT_SNAP


def _run(argv: List[str]) -> Optional[subprocess.CompletedProcess]:
    try:
        return subprocess.run(  # nosec B603 # fixed argv
            argv, capture_output=True, text=True, timeout=_TIMEOUT, check=False
        )
    except (OSError, subprocess.SubprocessError) as error:
        logger.debug("%s: %s", argv[0], error)
        return None


def apt_state(policy: str) -> Optional[str]:
    """From ``apt-cache policy sysmanage-agent``."""
    installed = candidate = None
    in_table = from_repository = False
    for line in policy.splitlines():
        text = line.strip()
        if text.startswith("Installed:"):
            installed = text.split(":", 1)[1].strip()
        elif text.startswith("Candidate:"):
            candidate = text.split(":", 1)[1].strip()
        elif text.startswith("Version table:"):
            in_table = True
        elif in_table and "://" in text:
            from_repository = True
    if not installed or installed == "(none)" or candidate is None:
        return None
    if candidate not in ("(none)", installed):
        return UPGRADE
    return CURRENT if from_repository else NO_REPOSITORY


def _apt(run: Callable) -> Optional[str]:
    run(elevate(["apt-get", "update"]))
    done = run(["apt-cache", "policy", PACKAGE])
    if done is None or done.returncode != 0:
        return None
    return apt_state(done.stdout or "")


def _dnf(run: Callable) -> Optional[str]:
    upgrades = run(["dnf", "-q", "list", "--upgrades", PACKAGE])
    if (
        upgrades is not None
        and upgrades.returncode == 0
        and PACKAGE in (upgrades.stdout or "")
    ):
        return UPGRADE
    query = run(["dnf", "-q", "repoquery", PACKAGE])
    if query is None or query.returncode != 0:
        return None
    return CURRENT if PACKAGE in (query.stdout or "") else NO_REPOSITORY


def zypper_state(table: str) -> Optional[str]:
    """From ``zypper search -s --match-exact sysmanage-agent``: a ``v`` row
    is a newer version; ``(System Packages)`` is a file install."""
    rows = []
    for line in table.splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) >= 4 and cells[1] == PACKAGE:
            rows.append((cells[0], cells[-1]))
    if not rows:
        return None
    if any(status.startswith("v") for status, _repo in rows):
        return UPGRADE
    if any(repo and repo != "(System Packages)" for _status, repo in rows):
        return CURRENT
    return NO_REPOSITORY


def _zypper(run: Callable) -> Optional[str]:
    run(elevate(["zypper", "--non-interactive", "refresh"]))
    done = run(
        ["zypper", "--non-interactive", "search", "-s", "--match-exact", PACKAGE]
    )
    if done is None or done.returncode != 0:
        return None
    return zypper_state(done.stdout or "")


_PROBES = {"debian": _apt, "rhel": _dnf, "suse": _zypper}


def repository_state(family: str, run: Callable = _run) -> Optional[str]:
    """UPGRADE / CURRENT / NO_REPOSITORY for this family's package manager,
    or None when it cannot tell.  Blocking: call it in a thread."""
    probe = _PROBES.get(family)
    if probe is None:
        return None
    try:
        return probe(run)
    except Exception as error:  # pylint: disable=broad-except
        logger.debug("Agent repository probe failed: %s", error)
        return None
