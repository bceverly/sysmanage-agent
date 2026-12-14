# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: list a storage path's repositories, and remove one whole
(server ROADMAP 28.24).

What may be done, and how, is ``gone_repos``'s; this runs it and reports a
``backup_result`` under the run id the server sent.  Composed into
``operations/backup_operations.py``.

An agent that reaches root through sudo does every privileged step through
its root helper (``sysmanage-agent-helper``, ops ``repo_*`` and
``proxy_reload``), handing it the server's signed command: the helper builds
each restate / zfs / btrfs argv itself from the fields that command names, so
nothing the agent's account says becomes an option (sudo's trailing ``*``
let it add ``--even-protected`` or ``--result FILE``).  There are no sudoers
rules for these commands; without the helper such an agent refuses.  A root
agent runs them directly.
"""

import asyncio
import platform
import posixpath
from typing import Any, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.backup import gone_repos as gone
from src.sysmanage_agent.communication import command_guard
from src.sysmanage_agent.core import agent_privileges, root_helper
from src.sysmanage_agent.backup import host_mount
from src.sysmanage_agent.backup import proxy_service as service
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.backup import storage_prepare
from src.sysmanage_agent.backup import job_validation as validation

# restate-proxy reads its grants again within seconds of a change (and on a
# reload): a removal waits this long after taking a client's grant away.
GRANT_SETTLE_SECONDS = 5
_ABILITY = {gone.LIST_ACTION: contract.REPO_LIST,
            gone.DESTROY_ACTION: contract.REPO_DESTROY}  # fmt: skip
# A restate repos / destroy over a large repository may take hours (the
# helper's own limit is repositories.max_timeout).
HELPER_TIMEOUT = 4 * 3600 + 60


def _route() -> str:
    """``helper`` (sudo, helper installed), ``refuse`` (sudo, no helper:
    there are no sudoers rules for these commands) or ``direct`` (root)."""
    if root_helper.available():
        return "helper"
    if agent_privileges.privilege_mode() == agent_privileges.PRIV_SUDO:
        return "refuse"
    return "direct"


def _ops():
    """backup_operations, looked up at call time (its helpers are the ones
    tests patch)."""
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations,
    )

    return backup_operations


class BackupGoneReposMixin:
    """Needs BackupOperations' privileged helpers, state files and reporting,
    the storage mixin's ZFS listing and subvolume test, the retire mixin's
    grant removal and policy forgetting, and the proxy mixin's service
    tests."""

    def _start_gone(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Check the request now (a refusal is the answer), then do it in
        the background and report when it is done."""
        action = parameters.get("action")
        try:
            run_id = validation.check_uuid(parameters.get("run_id"), "run_id")
        except validation.PolicyError as error:
            return self._refusal("invalid_request", str(error))
        if _ABILITY[action] not in contract.storage_abilities(self._features()):
            return self._refusal(
                "tool_outdated",
                _("This restate cannot list or remove whole repositories; "
                  "upgrade restate."),
            )  # fmt: skip
        route = _route()
        if route == "refuse":
            return self._refusal(
                "no_helper",
                _("This agent lists and removes whole repositories only through "
                  "its root helper, which is not installed; reinstall the agent "
                  "package."),
            )  # fmt: skip
        signed = self._signed() if route == "helper" else None
        try:
            if action == gone.LIST_ACTION:
                request = gone.check_list(parameters)
                self._spawn(self._list_repositories(run_id, request["path"], signed))
            else:
                request = gone.check_destroy(parameters)
                request["signed"] = signed
                used = gone.in_use(
                    self._load(_ops().POLICIES_FILE), request["repository"]
                )
                if used:
                    raise gone.GoneRefused("in_use", _(
                        "%s is in use by a backup policy on this storage host.") % used)  # fmt: skip
                self._spawn(self._destroy_repository(run_id, request))
        except gone.GoneRefused as refused:
            return self._refusal(refused.code, str(refused))
        return {"success": True, "run_id": run_id, "status": "started"}

    # --- the root helper ---------------------------------------------------

    def _signed(self) -> Dict[str, Any]:
        """The server's signed command being handled, and its command keys:
        the helper takes every removal's details from them, never from the
        agent."""
        return {"envelope": root_helper.current_message(),
                "announcement": command_guard.signed_document(self.agent)}  # fmt: skip

    async def _helper(
        self, payload: Dict[str, Any], signed: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """The helper's answer; a refusal (or failure) is GoneRefused."""
        answer = await root_helper.request(
            {**payload, **(signed or {})}, timeout=HELPER_TIMEOUT
        )
        if not answer.get("ok"):
            raise gone.GoneRefused(
                "helper_refused",
                _("The root helper refused the request: %s")
                % (answer.get("detail") or answer.get("code")),
            )
        return answer

    @staticmethod
    def _restate_answer(answer: Dict[str, Any]):
        return (int(answer.get("exit_code") or 0), str(answer.get("stdout") or ""),
                str(answer.get("stderr") or ""))  # fmt: skip

    # --- the listing -------------------------------------------------------

    async def _repos(
        self, root: str, signed: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        if signed is not None:
            answer = await self._helper({"op": "repo_list", "path": root}, signed)
            return gone.parse_listing(*self._restate_answer(answer))
        restate = restate_probe.locate()
        if restate is None:
            raise OSError(_("restate is not installed on this storage host"))
        code, out, err = await self._run(
            self._privileged(gone.repos_argv(restate, root))
        )
        return gone.parse_listing(code, out, err)

    async def _list_repositories(
        self, run_id: str, root: str, signed: Optional[Dict[str, Any]] = None
    ) -> None:
        started = _ops()._now()
        try:
            result = await self._repos(root, signed)
            status, code = "ok", gone.EXIT_PARTIAL if result["partial"] else 0
            self.logger.info(
                "Listed %d backup repositories under %s%s", len(result["repositories"]),
                root, " (incomplete)" if result["partial"] else "",
            )  # fmt: skip
        except gone.GoneRefused as refused:
            status, code = "failed", gone.EXIT_REFUSED
            result = {"reason": refused.code, "errors": [str(refused)]}
        except OSError as error:
            status, code = "failed", 1
            result = {"reason": "command_failed", "errors": [str(error)]}
            self.logger.error(_("Could not list the backup repositories under %s: %s"),
                              root, error)  # fmt: skip
        await self._report(
            {"run_id": run_id, "policy_id": None, "action": gone.LIST_ACTION,
             "status": status, "exit": code, "result": result,
             "started_at": started, "finished_at": _ops()._now()}  # fmt: skip
        )

    # --- the removal -------------------------------------------------------

    async def _destroy_repository(self, run_id: str, request: Dict[str, Any]) -> None:
        started = _ops()._now()
        repository = request["repository"]
        try:
            result = await self._destroy(request)
            result["forgot"] = await self._forget_named(repository)
            status, code = "ok", 0
            self.logger.warning("Removed the backup repository %s (%s, %s bytes)",
                                repository, result["kind"],
                                result["bytes_freed"])  # fmt: skip
        except gone.GoneRefused as refused:
            status, code = "failed", gone.EXIT_BUSY if refused.retryable else 2
            result = {"reason": refused.code, "errors": [str(refused)],
                      "retryable": refused.retryable, "left_at": refused.left_at,
                      "repo_id": request["repo_id"]}  # fmt: skip
            self.logger.warning("Backup repository %s not removed: %s",
                                repository, refused)  # fmt: skip
        except OSError as error:
            status, code = "failed", 1
            result = {"reason": "command_failed", "errors": [str(error)],
                      "retryable": False, "left_at": None,
                      "repo_id": request["repo_id"]}  # fmt: skip
            self.logger.error(_("Could not remove the backup repository %s: %s"),
                              repository, error)  # fmt: skip
        await self._report(
            {"run_id": run_id, "policy_id": request["policy_id"],
             "action": gone.DESTROY_ACTION, "status": status, "exit": code,
             "result": result, "started_at": started,
             "finished_at": _ops()._now()}  # fmt: skip
        )

    async def _destroy(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Look, take the grants away, then remove it; what was removed."""
        repository, signed = request["repository"], request.get("signed")
        plan = gone.decide(
            await self._repos(posixpath.dirname(repository), signed), request
        )
        grants = await self._take_grants(request)
        if plan["gone"]:
            return {"repo_id": request["repo_id"], "repository": repository,
                    "bytes_freed": 0, "kind": None, "resumed": False,
                    "already_gone": True, "grants_removed": grants}  # fmt: skip
        if grants:
            await self._reload_proxy(signed)
        if signed is not None:
            result = await self._helper_destroy(plan, request)
        else:
            result = await self._direct_destroy(plan, request)
        result["grants_removed"] = grants
        return result

    async def _take_grants(self, request: Dict[str, Any]) -> int:
        """The restate-proxy grants naming the repository go first."""
        if request.get("signed") is None:
            return await self._retire_grants(request["repository"])
        answer = await self._helper(
            {"op": "repo_grants_remove", "repository": request["repository"],
             "repo_id": request["repo_id"]},
            request["signed"],
        )  # fmt: skip
        return len(answer.get("removed") or [])

    async def _helper_destroy(
        self, plan: Dict[str, Any], request: Dict[str, Any]
    ) -> Dict[str, Any]:
        """The helper removes it: it finds a ZFS dataset itself (restate's
        dry run under the lock, then that dataset whole) and says what kind
        the repository was."""
        answer = await self._helper(
            {"op": "repo_destroy", "repository": request["repository"],
             "repo_id": request["repo_id"],
             "staged": plan["path"] != request["repository"]},
            request["signed"],
        )  # fmt: skip
        kind = answer.get("kind") or storage_prepare.PLAIN
        try:
            done = gone.parse_destroy(*self._restate_answer(answer))
        except gone.GoneRefused as refused:
            if kind == storage_prepare.ZFS:
                raise
            done = await self._after_cut_off(request, kind, refused)
        if kind == storage_prepare.ZFS and answer.get("zfs_exit"):
            raise OSError(answer.get("zfs_stderr") or
                          f"zfs destroy exited {answer.get('zfs_exit')}")  # fmt: skip
        return gone.result_of(done, request, kind)

    async def _direct_destroy(
        self, plan: Dict[str, Any], request: Dict[str, Any]
    ) -> Dict[str, Any]:
        """A root agent removes it itself."""
        shape = gone.kind_of(
            plan["path"], await self._zfs_datasets(), self._is_subvolume,
            platform.system(),
        )  # fmt: skip
        if shape["kind"] == storage_prepare.ZFS:
            return await self._destroy_dataset(request, shape["dataset"])
        try:
            done = await self._restate_destroy(plan["path"], request)
        except gone.GoneRefused as refused:
            done = await self._after_cut_off(request, shape["kind"], refused)
        return gone.result_of(done, request, shape["kind"])

    async def _restate_destroy(
        self, path: str, request: Dict[str, Any], dry_run: bool = False
    ) -> Dict[str, Any]:
        restate = restate_probe.locate()
        if restate is None:
            raise OSError(_("restate is not installed on this storage host"))
        argv = gone.destroy_argv(
            restate, path, request["repo_id"], request["even_protected"], dry_run
        )
        code, out, err = await self._run(self._privileged(argv))
        return gone.parse_destroy(code, out, err)

    async def _destroy_dataset(
        self, request: Dict[str, Any], dataset: str
    ) -> Dict[str, Any]:
        """A repository that is its own ZFS dataset: restate confirms it under
        its lock (identity, busy, protected) without removing anything -- a
        mount point cannot be renamed out of the way -- then the dataset goes
        whole, with its seals."""
        checked = await self._restate_destroy(
            request["repository"], request, dry_run=True
        )
        argv = [_ops()._first(_ops().ZFS_PATHS), "destroy", "-r", dataset]
        argv = host_mount.in_host_namespace(
            argv, platform.system(), host_mount.systemd_running()
        )
        await self._checked(argv)
        return gone.result_of(checked, request, storage_prepare.ZFS)

    async def _after_cut_off(
        self, request: Dict[str, Any], kind: str, refused: gone.GoneRefused
    ) -> Dict[str, Any]:
        """restate stopped part way.  A btrfs subvolume it emptied but could
        not remove is deleted; anything else is reported with where it was
        left (the next removal finishes it)."""
        if refused.retryable:
            raise refused
        listing = await self._repos(
            posixpath.dirname(request["repository"]), request.get("signed")
        )
        left = gone.leftover_for(listing, request["repo_id"])
        if left is None:
            raise refused
        if kind == storage_prepare.BTRFS and await self._delete_emptied(request, left):
            return {"resumed": True}
        raise gone.GoneRefused("partly_removed", str(refused), left_at=left)

    async def _delete_emptied(self, request: Dict[str, Any], left: str) -> bool:
        """The btrfs subvolume restate emptied and left: deleted (by the
        helper only at restate's own staging name, and only when empty)."""
        signed = request.get("signed")
        if signed is None:
            if not self._is_subvolume(left):
                return False
            tool = _ops()._first(_ops().BTRFS_PATHS)
            await self._checked([tool, "subvolume", "delete", left])
            return True
        if left != gone.staged_path(request["repository"], request["repo_id"]):
            return False
        try:
            await self._helper(
                {"op": "repo_btrfs_cleanup", "repository": request["repository"],
                 "repo_id": request["repo_id"]},
                signed,
            )  # fmt: skip
        except gone.GoneRefused as refused:
            self.logger.warning("Backup repository %s left at %s: %s",
                                request["repository"], left, refused)  # fmt: skip
            return False
        return True

    async def _reload_proxy(self, signed: Optional[Dict[str, Any]] = None) -> None:
        """restate-proxy reads its grants again (it also does by itself
        within seconds): a session of the client just taken away cannot
        start again, and one still running holds the lock (busy)."""
        if signed is not None:
            try:
                await self._helper({"op": "proxy_reload"}, None)
            except gone.GoneRefused as refused:
                self.logger.info("restate-proxy not reloaded (%s); it reads "
                                 "its grants again by itself", refused)  # fmt: skip
            await asyncio.sleep(GRANT_SETTLE_SECONDS)
            return
        argv: Optional[list] = None
        if self._proxy_systemd():
            argv = ["systemctl", "reload", service.UNIT]
        elif platform.system() == "FreeBSD":
            argv = ["service", service.FREEBSD_SERVICE, "reload"]
        if argv is not None:
            code, _out, err = await self._run(self._privileged(argv))
            if code != 0:
                self.logger.info("restate-proxy not reloaded (%s); it reads "
                                 "its grants again by itself", err or code)  # fmt: skip
        await asyncio.sleep(GRANT_SETTLE_SECONDS)

    async def _forget_named(self, repository: str) -> list:
        """Every storage policy here naming exactly this repository: its job
        files, rules and key go, and the agent forgets it."""
        names = gone.naming(self._load(_ops().POLICIES_FILE), repository)
        for policy_id in names:
            await self._forget_storage_policy(policy_id, self._policy(policy_id) or {})
        return names
