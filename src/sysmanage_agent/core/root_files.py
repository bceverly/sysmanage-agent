# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Removing what the agent manages as root, through its root helper (server
ROADMAP 28.24).

The sudoers files used to grant bare ``rm``, ``zfs destroy -r *``, ``zfs
destroy *`` and ``btrfs subvolume delete *``: the agent's account could
delete any file, dataset or subvolume as root.  An agent that elevates
through sudo (doas) now asks its root helper (``sysmanage-agent-helper``,
installer/common/agent-helper-files) for each removal by what it is -- a
file of a family it installs, a run's directory, a repository list file the
server's signed command names, an ``rm`` of the server's signed plan, its
swap, a seal, an off-site snapshot, a moved host's repository -- and the
helper builds the argv itself.  There are no sudoers rules for these any
more; a root agent (and a test) keeps its direct path, which the callers
own.

Each function answers ``None`` (done) or why not, as text for a report: a
refusal for a rules section an upgrade did not add says which section to add
and where (root_helper.explain).
"""

import os
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.core import root_helper

# A removal of a whole repository or seal may run for hours.
LONG_TIMEOUT = 4 * 3600 + 60


def use_helper() -> bool:
    """Removals go through the root helper (sudo / doas, helper installed)."""
    return root_helper.available()


def _own_directory(path: str) -> bool:
    """The file is in a directory of the agent's own (its state directory):
    it removes it itself, whoever wrote the file.  Windows has no euid and no
    root helper: the agent (LocalSystem) removes what it manages itself."""
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return True
    try:
        return os.stat(os.path.dirname(path)).st_uid == geteuid()
    except OSError:
        return False


def _unlink(path: str) -> Optional[str]:
    try:
        os.unlink(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        return str(error)
    return None


def _outcome(answer: Dict[str, Any]) -> Optional[str]:
    return None if answer.get("ok") else root_helper.reason(answer)


async def remove_file(path: str) -> Optional[str]:
    """One file the agent installed (op ``file_remove``)."""
    if _own_directory(path):
        return _unlink(path)
    return _outcome(await root_helper.request({"op": "file_remove", "path": path}))


def remove_file_sync(path: str) -> Optional[str]:
    """``remove_file`` for blocking code."""
    if _own_directory(path):
        return _unlink(path)
    return _outcome(root_helper.request_sync({"op": "file_remove", "path": path}))


async def remove_files(paths: List[str]) -> List[str]:
    """Each of ``paths``; the reasons any could not go."""
    errors = []
    for path in paths:
        error = await remove_file(path)
        if error:
            errors.append(f"{path}: {error}")
    return errors


async def remove_run_dir(kind: str, run_id: str) -> Optional[str]:
    """``/etc/restate/<kind>/<run_id>`` and what is in it (clone, transfer)."""
    return _outcome(
        await root_helper.request(
            {"op": "run_dir_remove", "kind": kind, "run_id": run_id}
        )
    )


def remove_repository_file(path: str) -> Optional[str]:
    """A repository list file the server's signed command deletes."""
    payload = {"op": "repo_file_remove", "path": path, **root_helper.signed_fields()}
    return _outcome(root_helper.request_sync(payload))


async def plan_remove(argv: List[str]) -> Dict[str, Any]:
    """An ``rm`` the server's signed plan runs as root: the helper's answer
    (``exit_code``, ``stderr``)."""
    payload = {"op": "plan_remove", "argv": list(argv), **root_helper.signed_fields()}
    return await root_helper.request(payload, timeout=LONG_TIMEOUT)


def swap_remove(kind: str, **where: str) -> Optional[str]:
    """SysManage's swap file, btrfs swap subvolume or ZFS swap volume."""
    payload = {"op": "swap_remove", "kind": kind, **where}
    return _outcome(root_helper.request_sync(payload))


def offsite_prune(dataset: str, snapshot: str) -> Optional[str]:
    """One of the off-site copy's own older snapshots."""
    payload = {"op": "offsite_prune", "dataset": dataset, "snapshot": snapshot}
    return _outcome(root_helper.request_sync(payload))


def scan_snapshot_remove(dataset: str, snapshot: str) -> Optional[str]:
    """One of the malware scan's own older ZFS snapshots (never the newest)."""
    payload = {"op": "scan_snapshot_remove", "dataset": dataset, "snapshot": snapshot}
    return _outcome(root_helper.request_sync(payload))


async def seal_remove(seal: Dict[str, Any], run_id: str, signed: Dict[str, Any]):
    """One seal (``seal`` is the policy's seal block, ``run_id`` the seal's)."""
    payload = {"op": "seal_remove", "mode": seal.get("mode"), "run_id": run_id,
               **signed}  # fmt: skip
    if seal.get("mode") == "zfs_snapshot":
        payload["dataset"] = seal.get("dataset")
    else:
        payload["snapshot_dir"] = seal.get("snapshot_dir")
    return _outcome(await root_helper.request(payload, timeout=LONG_TIMEOUT))


async def storage_retire(repository: str, signed: Dict[str, Any]) -> Dict[str, Any]:
    """A moved host's repository: the helper's answer (``kind``)."""
    payload = {"op": "storage_retire", "repository": repository, **signed}
    return await root_helper.request(payload, timeout=LONG_TIMEOUT)
