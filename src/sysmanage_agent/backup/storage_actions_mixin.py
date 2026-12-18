# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: the storage host's own actions -- seal, prepare, audit.

Split out of ``operations/backup_operations.py`` (which composes it).
"""

import asyncio
import os
import platform
import posixpath
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import seal_retention
from src.sysmanage_agent.backup import storage_audit
from src.sysmanage_agent.backup import storage_fs
from src.sysmanage_agent.backup import storage_prepare
from src.sysmanage_agent.backup import storage_reaudit
from src.sysmanage_agent.core import root_backup, root_files, root_helper


def _ops():
    """backup_operations, looked up at call time: its module-level constants
    and helpers are the ones callers (and tests) patch, and a top-level
    import would be circular."""
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations,
    )

    return backup_operations


class BackupStorageActionsMixin:
    """Seal, prepare and audit storage; needs BackupOperations' state files,
    privileged helpers and reporting."""

    # ------------------------------------------------------------------
    # seal: the NAS snapshots its own dataset
    # ------------------------------------------------------------------

    def _start_seal(
        self, run_id: str, policy_id: str, seal: Dict[str, Any]
    ) -> Dict[str, Any]:
        self._spawn(self._seal(run_id, policy_id, seal))
        return {"success": True, "run_id": run_id, "status": "started"}

    async def _seal(self, run_id: str, policy_id: str, seal: Dict[str, Any]) -> None:
        started = _ops()._now()
        code: Optional[int] = 0
        message = ""
        result: Dict[str, Any] = {}
        if seal.get("mode") == "btrfs_snapshot":
            code, message = await self._seal_btrfs(seal, run_id)
        else:
            argv = _ops().seal_argv(seal, run_id)
            if argv:
                code, _out, message = await self._run(self._privileged(argv))
        if code == 0 and seal.get("keep_days"):
            result = await self._expire_seals(seal)
            message = message or "; ".join(result.get("errors", []))
        if message:
            result["message"] = message
        status = "ok" if code == 0 else "failed"
        await self._report(
            {"run_id": run_id, "policy_id": policy_id, "action": "seal",
             "status": status, "exit": code, "result": result or None,
             "started_at": started, "finished_at": _ops()._now()}  # fmt: skip
        )

    def _subvolumes_in(self, path: str) -> List[str]:
        """The names of the subvolumes directly inside ``path`` -- each
        host's repository (storage_prepare makes them)."""
        try:
            entries = list(os.scandir(path))
        except OSError:
            return []
        return [
            entry.name
            for entry in entries
            if entry.is_dir(follow_symlinks=False) and self._is_subvolume(entry.path)
        ]

    async def _seal_btrfs(self, seal: Dict[str, Any], run_id: str):
        """A seal directory with a read-only snapshot of the target and of
        each repository subvolume (seal_retention); recorded in the ledger
        once the directory exists, so a seal left half made still expires.
        ``(exit code, message)``."""
        btrfs = _ops()._first(_ops().BTRFS_PATHS)
        path, argvs = seal_retention.btrfs_seal_argvs(
            btrfs, seal["subvolume"], seal["snapshot_dir"], run_id,
            self._subvolumes_in(seal["subvolume"]),
        )  # fmt: skip
        for index, argv in enumerate(argvs):
            code, _out, message = await self._run(self._privileged(argv))
            if index == 0 and code == 0:
                ledger = self._load(_ops().SEALS_FILE)
                ledger[path] = time.time()
                self._save(_ops().SEALS_FILE, ledger)
            if code != 0:
                return code, message
        return 0, ""

    async def _remove_btrfs_seal(self, btrfs: str, path: str) -> Tuple[int, str]:
        """Remove one btrfs seal: a seal directory's snapshots then the
        directory, or a single-snapshot seal from before 2026-11-21."""
        if self._is_subvolume(path):
            entries = None
        else:
            try:
                entries = os.listdir(path)
            except FileNotFoundError:
                return 0, ""  # gone already
            except OSError as error:
                return 1, str(error)
        for argv in seal_retention.btrfs_seal_delete_argvs(btrfs, path, entries):
            code, _out, err = await self._run(self._privileged(argv))
            if code != 0:
                return code, err
        return 0, ""

    async def _list_seals(self, seal: Dict[str, Any]):
        """``(seals, tool, error)`` -- this agent's seals and the tool that
        removes them, or an error when they could not be listed."""
        if seal["mode"] == "zfs_snapshot":
            zfs = _ops()._first(_ops().ZFS_PATHS)
            code, out, err = await self._run(
                seal_retention.zfs_list_argv(zfs, seal["dataset"])
            )
            if code != 0:
                return None, zfs, _("Could not list the sealed snapshots: %s") % err
            return seal_retention.zfs_seals(out, seal["dataset"]), zfs, None
        ledger = self._load(_ops().SEALS_FILE)
        seals = seal_retention.btrfs_seals(ledger, seal["snapshot_dir"])
        return seals, _ops()._first(_ops().BTRFS_PATHS), None

    async def _remove_seal(self, mode: str, tool: str, name: str, seal=None):
        """``(code, error)`` of removing one sealed snapshot.  Through the
        root helper where there is one (no zfs destroy / btrfs subvolume
        delete through sudo since 28.24): it removes only a seal of this
        name, never the newest, and only inside the server's signed seal."""
        if root_files.use_helper() and seal is not None:
            run_id = name.rsplit(seal_retention.SEAL_PREFIX, 1)[-1]
            error = await root_files.seal_remove(
                seal, run_id, root_helper.signed_fields(getattr(self, "agent", None))
            )
            return (1, error) if error else (0, "")
        if mode == "btrfs_snapshot":
            return await self._remove_btrfs_seal(tool, name)
        code, _out, err = await self._run(
            self._privileged(seal_retention.delete_argv(mode, tool, name))
        )
        return code, err

    async def _expire_seals(self, seal: Dict[str, Any]) -> Dict[str, Any]:
        """Remove this agent's seals older than ``keep_days`` (never the
        newest).  A failure is reported but never fails the seal itself."""
        seals, tool, error = await self._list_seals(seal)
        if error:
            return {"errors": [error]}
        removed, errors = [], []
        for name in seal_retention.expired(seals, seal["keep_days"], time.time()):
            code, err = await self._remove_seal(seal["mode"], tool, name, seal)
            if code == 0:
                removed.append(name)
            else:
                errors.append(_("Could not remove the old sealed snapshot %(name)s: %(error)s")
                              % {"name": name, "error": err or code})  # fmt: skip
        if seal["mode"] == "btrfs_snapshot" and removed:
            ledger = self._load(_ops().SEALS_FILE)
            for path in removed:
                ledger.pop(path, None)
            self._save(_ops().SEALS_FILE, ledger)
        return {"seals_removed": len(removed), "seals_kept": len(seals) - len(removed),
                "errors": errors}  # fmt: skip

    # ------------------------------------------------------------------
    # prepare: the storage host makes one host's repository
    # ------------------------------------------------------------------

    async def _zfs_datasets(self) -> Dict[str, str]:
        zfs = shutil.which("zfs") or _ops()._first(_ops().ZFS_PATHS)
        if not os.path.exists(zfs):
            return {}
        code, out, _err = await self._run(
            [zfs, "list", "-H", "-t", "filesystem", "-o", "name,mountpoint"]
        )
        return storage_prepare.zfs_datasets(out) if code == 0 else {}

    @staticmethod
    def _is_subvolume(path: str) -> bool:
        try:
            return os.stat(path).st_ino == storage_fs.BTRFS_SUBVOLUME_ROOT_INODE
        except OSError:
            return False

    def _prepare_signature(
        self, policy: Optional[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """The server's signed prepare, for the root helper's owner change
        and protection (no chown / chmod through sudo since 28.24); None
        when the agent runs them itself (root)."""
        if policy is None or not root_backup.use_helper():
            return None
        return root_helper.signed_fields(getattr(self, "agent", None))

    async def _prepare_steps(
        self,
        policy_id: str,
        steps: Dict[str, Any],
        policy: Optional[Dict[str, Any]] = None,
    ) -> None:
        tools = {storage_prepare.ZFS: _ops()._first(_ops().ZFS_PATHS),
                 storage_prepare.BTRFS: _ops()._first(_ops().BTRFS_PATHS)}  # fmt: skip
        # The dataset / subvolume / directory first, then its ownership
        # (chown needs the new mount, not the directory under it).
        systemd = host_mount.systemd_running()
        for argv in steps["commands"]:
            argv = [tools.get(argv[0], argv[0])] + argv[1:]
            if argv[1:2] == ["create"] and steps["kind"] == storage_prepare.ZFS:
                argv = storage_prepare.in_host_namespace(
                    argv, platform.system(), systemd
                )
            await self._checked(argv)
        # restate-proxy (25.5): the repository itself, before the ownership
        # and append-only rule -- restate init leaves the directory 0700
        # root's, which the proxy's account could not enter.
        signed = self._prepare_signature(policy)
        if steps.get("init"):
            await self._init_repository(**steps["init"], signed=signed)
        if signed is not None:
            await self._protect_by_helper(policy, signed)
        else:
            for argv in steps["protect"]:
                await self._checked(argv)
        self.logger.info(
            "Prepared backup storage for policy %s (%s)", policy_id, steps["kind"]
        )

    async def _protect_by_helper(
        self, policy: Dict[str, Any], signed: Dict[str, Any]
    ) -> None:
        """The repository ``root:<account>`` 0770 and append-only, by the
        root helper inside the server's signed prepare."""
        repository = posixpath.normpath(policy["repository"])
        account = policy.get("service_account") or "restate"
        error = await root_backup.storage_protect(repository, account, signed)
        if error:
            raise PermissionError(f"protect {repository}: {error}")

    async def _init_repository(
        self,
        repository: str,
        owner: str,
        encrypt_to: Optional[str] = None,
        signed: Optional[Dict[str, Any]] = None,
    ) -> None:
        """restate-proxy (25.5): make the repository a host captures into
        through the proxy, which restate cannot do from the host.  One that
        is there already is left as it is."""
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.backup import restate_probe  # noqa: PLC0415

        restate = restate_probe.locate()
        if restate is None:
            raise PermissionError(_("restate is not installed on this storage host"))
        code, _out, err = await self._run(
            self._privileged(storage_prepare.init_argv(restate, repository, encrypt_to))
        )
        if code != 0:
            if storage_prepare.ALREADY_A_REPOSITORY in err:
                return
            raise PermissionError(f"restate init {repository}: {err or code}")
        if signed is not None:
            account = owner.partition(":")[0]
            error = await root_backup.storage_init_owner(repository, account, signed)
            if error:
                raise PermissionError(f"chown {repository}: {error}")
            return
        await self._checked(storage_prepare.init_owner_argv(repository, owner))

    async def _repository_lister(self, repository: str):
        """``os.listdir``, or -- when the agent may not look -- one that asks
        through the privileged ``find`` (storage_prepare.peeked_listdir)."""
        try:
            os.listdir(repository)
        except PermissionError:
            if root_backup.use_helper():
                # No find through sudo (28.24): the helper says only whether
                # it exists and is empty.
                answer = await root_backup.storage_peek(repository)
            else:
                answer = await self._run(
                    self._privileged(storage_prepare.peek_argv(repository))
                )
            return storage_prepare.peeked_listdir(repository, answer)
        except OSError:
            pass
        return os.listdir

    async def _checked(self, argv: List[str]) -> None:
        code, _out, err = await self._run(self._privileged(argv))
        if code != 0:
            raise PermissionError(f"{' '.join(argv)}: {err or code}")

    async def _prepare(
        self, run_id: str, policy_id: str, policy: Dict[str, Any]
    ) -> None:
        started = _ops()._now()
        result: Dict[str, Any] = {}
        try:
            mount_point = policy.get("mount_point") or posixpath.dirname(
                policy["repository"]
            )
            steps = storage_prepare.plan(
                dict(policy, policy_id=policy_id),
                system=platform.system(),
                fstype=storage_fs.describe(mount_point, read_text=_ops()._read_text)[
                    "type"
                ],
                datasets=await self._zfs_datasets(),
                is_subvolume=self._is_subvolume,
                listdir=await self._repository_lister(policy["repository"]),
            )
            await self._prepare_steps(policy_id, steps, policy)
            status, code = "ok", 0
            result = {"kind": steps["kind"]}
        except storage_prepare.PrepareRefused as refused:
            status, code = "failed", 1
            result = {"reason": refused.code, "errors": [str(refused)]}
            if refused.code == "nfs_removed":
                self._log_nfs_refusal(policy_id)
        except OSError as error:
            status, code = "failed", 1
            result = {"reason": "command_failed", "errors": [str(error)]}
            self.logger.error(
                _("Could not prepare backup storage for policy %s: %s"),
                policy_id,
                error,
            )
        await self._report(
            {"run_id": run_id, "policy_id": policy_id,
             "action": storage_prepare.ACTION, "status": status, "exit": code,
             "result": result, "started_at": started, "finished_at": _ops()._now()}  # fmt: skip
        )

    async def _sweep_markers(self, repository: str) -> None:
        """Remove empty ``.sysmanage-preflight-*`` files an older agent's
        pre-flight check left at the top of a host's repository directory.
        The host cannot (its access is append-only), and restate will not
        create a repository in a directory that holds them (production,
        ubiquiti, 2026-10-29).  Only zero-byte files of that exact name, one
        level deep; anything else is left alone."""
        if root_backup.use_helper():
            # No find through sudo (28.24): the helper removes exactly those.
            error = await root_backup.storage_sweep(repository)
            if error:
                self.logger.warning("Could not sweep stale pre-flight files in %s: %s",
                                    repository, error)  # fmt: skip
            return
        code, _out, err = await self._run(self._privileged(
            ["find", storage_prepare.plain_path(repository), "-maxdepth", "1", "-type", "f",
             "-name", ".sysmanage-preflight-*", "-size", "0", "-delete"]
        ))  # fmt: skip
        if code != 0:
            self.logger.warning("Could not sweep stale pre-flight files in %s: %s",
                                repository, err.strip())  # fmt: skip

    async def reaudit_storage(self) -> int:
        """Send every storage policy's audit, and every policy's restate
        version, now (start, daily, Request Host Data)."""
        policies = self._load(_ops().POLICIES_FILE)
        loop = asyncio.get_running_loop()
        features = await loop.run_in_executor(None, self._features) or {}
        return await storage_reaudit.send_all(
            policies, self._storage_findings, self._send, features.get("version")
        )

    def _audit(self, policy: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
        """The storage audit for one repository; None if it cannot run."""
        try:
            return storage_audit.audit(
                policy["repository"],
                account=policy.get("service_account") or "restate",
                read_text=_ops()._read_text,
            )
        except Exception as error:  # pylint: disable=broad-except
            self.logger.warning(_("The storage audit could not run: %s"), error)
            return None
