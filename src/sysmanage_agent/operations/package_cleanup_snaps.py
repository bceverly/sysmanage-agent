# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Disabled snap revisions, planned and removed with the packages (ROADMAP
27.8 S2 / S3).

snapd keeps earlier revisions of every snap (``refresh.retain``, 2 by
default), disabled, so ``snap revert`` can go back.  Each one is a whole
squashfs image under ``/var/lib/snapd/snaps``, often hundreds of MB.  A
cleanup plans each disabled revision as ``snap:NAME@REV`` (reason
``snap_revision``, its image's size in ``bytes``); the revision in use is
never planned.  An apply removes only revisions that are still disabled at
that moment and that it was asked for (or, after an automatic update run,
the fresh plan), with ``snap remove NAME --revision=REV``, and only after the
package removal succeeded.  A policy's ``never_remove`` patterns hold a snap
by its name; turning orphans off does not (an old revision is not an
orphan).
"""

import os
import re
import shutil
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.operations import package_cleanup_backends as backends

PREFIX = "snap:"
REASON = "snap_revision"
SNAPS_DIR = "/var/lib/snapd/snaps"
# snap names: lower-case letters, digits and hyphens; revisions are numbers
# (an "x1" revision is a sideloaded one, kept out: nothing can bring it back).
_ITEM = re.compile(r"^snap:([a-z0-9][a-z0-9-]{0,39})@(\d{1,12})\Z", re.ASCII)


def is_snap(name: str) -> bool:
    return str(name).startswith(PREFIX)


def parse(name: str) -> Optional[Tuple[str, str]]:
    """``(snap, revision)`` of a ``snap:NAME@REV`` item, or None."""
    match = _ITEM.match(str(name))
    return (match.group(1), match.group(2)) if match else None


def disabled_revisions(listing: str) -> List[Tuple[str, str]]:
    """``(name, revision)`` of every disabled revision in ``snap list --all``
    (Name Version Rev Tracking Publisher Notes; Notes like ``base,disabled``)."""
    found = []
    for line in (listing or "").splitlines()[1:]:
        cells = line.split()
        if len(cells) < 6 or "disabled" not in cells[-1].split(","):
            continue
        if parse(f"{PREFIX}{cells[0]}@{cells[2]}"):
            found.append((cells[0], cells[2]))
    return found


def has_snapd() -> bool:
    return bool(shutil.which("snap"))


def _size(snap: str, revision: str) -> Optional[int]:
    try:
        return os.path.getsize(os.path.join(SNAPS_DIR, f"{snap}_{revision}.snap"))
    except OSError:
        return None


async def plan(run, policy=None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """``(remove, kept)``: the disabled revisions, the policy's held apart.
    Nothing on a host without snapd, or when ``snap list`` fails."""
    if not has_snapd():
        return [], []
    code, out = await run(["snap", "list", "--all"])
    if code != 0:
        return [], []
    remove, kept = [], []
    for snap, revision in disabled_revisions(out):
        item: Dict[str, Any] = {"name": f"{PREFIX}{snap}@{revision}",
                                "kernel": None, "reason": REASON}  # fmt: skip
        if policy is not None and policy.never(snap):
            kept.append(dict(item, reason="never_remove"))
            continue
        size = _size(snap, revision)
        if size is not None:
            item["bytes"] = size
        remove.append(item)
    return remove, kept


async def apply(run, names: List[str], approve_plan: bool, policy=None,
                system: str = "Linux") -> Tuple[List[Dict[str, Any]], List[str]]:  # fmt: skip
    """``(removed, errors)``: each approved revision that is still disabled,
    removed one at a time; one that fails does not stop the others."""
    fresh, _kept = await plan(run, policy)
    planned = {item["name"]: item for item in fresh}
    wanted = list(planned) if approve_plan else [n for n in names if n in planned]
    removed, errors = [], []
    for name in wanted:
        snap, revision = parse(name) or ("", "")
        argv = backends.elevated(
            ["snap", "remove", snap, f"--revision={revision}"], system
        )
        code, out = await run(argv)
        if code == 0:
            removed.append(planned[name])
        else:
            errors.append(f"{name}: {(out or '').strip()[-300:]}")
    return removed, errors


async def step(run, parameters: Dict[str, Any], policy, result: Dict[str, Any],
               approved: List[str]) -> None:  # fmt: skip
    """Add the snap revisions to a plan, or remove them after a package
    removal that succeeded (``result`` is changed in place)."""
    if parameters.get("mode") != "apply":
        if result.get("status") == "planned":
            remove, kept = await plan(run, policy)
            result["packages"] = list(result.get("packages") or []) + remove
            result["kept"] = list(result.get("kept") or []) + kept
        return
    if result.get("status") != "done":
        return
    approve_plan = bool(parameters.get("approve_plan"))
    if not approve_plan and not approved:
        return
    removed, errors = await apply(run, approved, approve_plan, policy)
    result["packages"] = list(result.get("packages") or []) + removed
    if errors:
        result["status"] = "failed"
        result["error"] = _("Could not remove snap revisions: %s") % "; ".join(errors)
