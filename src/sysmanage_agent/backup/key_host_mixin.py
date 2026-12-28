# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: the tenant's key host (``backup.key_host``).

``key_host_check``: what this host holds in the tenant key directory,
reported at once (no secret key file is opened).  ``key_host_grant`` (the
storage host): the grant for the key host's read, written and reported at
once.  ``key_host`` (the key host): the token, the proxy's CA and the
signer's key are written for this run, the read runs as any read job
through the proxy, and the run's files go when it ends.  The tenant's
secret key files stay where the tenant put them: only keys released for
this one run are removed afterwards.  None needs this host configured for
the policy the run is under: the request carries everything, checked
first.
"""

import os
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import key_host
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import transfer
from src.sysmanage_agent.backup.transfer_mixin import _read

KEY_HOST_RUNS = "key_host_runs.json"  # run id -> the job's action, for cleanup


class BackupKeyHostMixin:
    """The tenant's key host's three halves, for ``BackupOperations``."""

    # Provided by BackupOperations, the class this mixes into (for mypy only).
    if TYPE_CHECKING:
        _decrypt_keys: Any
        _features: Any
        _install_root_file: Any
        _load: Any
        logger: Any
        _not_configured: Any
        _policy: Any
        _privileged: Any
        _refusal: Any
        _remove_root_file: Any
        _remove_run_dir: Any
        _report: Any
        _run: Any
        _save: Any
        _start_job: Any
        state_dir: Any
        _write_transfer_files: Any

    async def _start_key_host(
        self, run_id: str, policy_id: str, policy: Optional[Dict[str, Any]], params: Any
    ) -> Dict[str, Any]:
        action = (params or {}).get("action")
        if action == key_host.CHECK_ACTION:
            return await self._key_host_check(run_id, policy_id)
        if action == key_host.GRANT_ACTION:
            return await self._key_host_grant(run_id, policy_id, policy, params)
        return await self._key_host_read(run_id, policy_id, params)

    async def _key_host_check(self, run_id: str, policy_id: str) -> Dict[str, Any]:
        found = key_host.inspect()
        result = key_host.check_result(self._features(), found)
        self.logger.info("Tenant key check: %s, %d key ids, %d problems",
                         result["state"], len(result["key_ids"]),
                         len(result["problems"]))  # fmt: skip
        await self._report({
            "run_id": run_id, "policy_id": policy_id, "action": key_host.CHECK_ACTION,
            "status": "ok", "exit": 0, "result": result,
        })  # fmt: skip
        return {"success": True, "run_id": run_id, "status": "started"}

    async def _key_host_grant(
        self, run_id: str, policy_id: str, policy: Optional[Dict[str, Any]], params: Any
    ) -> Dict[str, Any]:
        if not policy or policy.get("role") != "storage":
            return self._not_configured()
        if not contract.grants_key_host(self._features()):
            return self._refusal("tool_outdated", key_host.grant_outdated_text())
        try:
            request = key_host.check_grant(params, run_id)
        except validation.PolicyError as error:
            return self._refusal("invalid_request", str(error))
        for path in key_host.expired_grants(os.listdir, _read):
            await self._remove_root_file(path)
        max_sessions = "max_sessions" in set(
            (self._features() or {}).get("grant_keys") or []
        )
        grant = key_host.render_grant(
            policy["repository"], request, run_id, max_sessions
        )
        try:
            await self._install_root_file(
                grant, proxy_access.grant_path(request["client"])
            )
        except OSError as error:
            return self._refusal("write_failed", str(error))
        await self._report({
            "run_id": run_id, "policy_id": policy_id, "action": key_host.GRANT_ACTION,
            "status": "ok", "exit": 0,
            "result": {"client": request["client"], "expires_hours": request["hours"]},
        })  # fmt: skip
        return {"success": True, "run_id": run_id, "status": "started"}

    def _key_host_refusal(
        self, params: Dict[str, Any], policy_id: str
    ) -> Optional[Dict[str, Any]]:
        """Why this host will not run the read before anything is written."""
        found = key_host.inspect()
        if found["state"] != key_host.INSTALLED:
            return self._refusal("key_missing", "; ".join(found["problems"])
                                 or key_host.KEY_DIR)  # fmt: skip
        if params.get("op") not in key_host.abilities(self._features()):
            return self._refusal("tool_outdated", key_host.read_outdated_text())
        own = (self._policy(policy_id) or {}).get("role") in ("host", validation.SELF)
        if params.get("in_place") and not own:
            # Only this host's own backups go back into place here.
            return self._refusal("invalid_request", key_host.not_own_text())
        return None

    async def _key_host_read(
        self, run_id: str, policy_id: str, params: Any
    ) -> Dict[str, Any]:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations.backup_operations import _agent_group

        params = params if isinstance(params, dict) else {}
        refused = self._key_host_refusal(params, policy_id)
        if refused:
            return refused
        keys: List[str] = []
        try:
            request = key_host.check_request(params, run_id)
            keys = await self._decrypt_keys(run_id, params)  # only when needs_key
            await self._write_transfer_files(request)
            job = key_host.job(
                request, params, state_dir=self.state_dir, group=_agent_group(),
                decrypt_with=key_host.inspect()["secrets"] + keys,
                can_plan=contract.supports(self._features(), "plan"),
            )  # fmt: skip
            action = key_host.JOB_ACTION[request["op"]]
            if job.get("restore_root") not in (None, "/"):
                # The staging directory restate restores into (or, for a
                # drill, checks it could): this agent's own, as for any
                # restore (lab, 2026-12-27: restate refuses a missing one).
                os.makedirs(job["restore_root"], mode=0o700, exist_ok=True)
            await self._install_root_file(contract.render_job(job),
                                          contract.job_path(policy_id, action))  # fmt: skip
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys, self._run, self._privileged)
            await self._remove_run_dir("transfer", run_id, transfer.work_dir(run_id))
            return self._refusal(key_files.refusal_code(error), str(error))
        # Only the keys released for this run are removed afterwards; the
        # tenant's own key files stay where the tenant installed them.
        answer = await self._start_job(
            run_id, policy_id, action, keys=keys, remote=True
        )
        if answer.get("success"):
            jobs = self._load(KEY_HOST_RUNS)
            jobs[run_id] = action
            self._save(KEY_HOST_RUNS, jobs)
        else:
            await self._key_host_cleanup(run_id, policy_id, action)
        return answer

    async def _key_host_cleanup(self, run_id: str, policy_id: str, action: str) -> None:
        """The run's token, CA, signer key and job file."""
        await self._remove_root_file(contract.job_path(policy_id, action))
        await self._remove_run_dir("transfer", run_id, transfer.work_dir(run_id))

    async def _key_host_finished(self, run_id: str, policy_id: str) -> bool:
        """After any job is reported: a key host read's files go too."""
        jobs = self._load(KEY_HOST_RUNS)
        action = jobs.pop(run_id, None)
        if action is None:
            return False
        self._save(KEY_HOST_RUNS, jobs)
        await self._key_host_cleanup(run_id, policy_id, action)
        return True
