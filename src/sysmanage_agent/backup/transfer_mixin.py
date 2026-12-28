# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: one host's snapshot restored onto another (``backup.transfer``).

``transfer_grant`` (the storage host): the grant for that one restore is
written and reported at once.  ``transfer`` (the host that restores it):
the token, the proxy's CA and the signer's key are written for this run,
the restore runs as any read job through the proxy (nothing mounted), and
the run's files go when it ends.  Neither needs this host to be configured
for the source's policy: the request carries everything, checked first.
"""

import os
from typing import Any, Dict, List, Optional

from src.sysmanage_agent.backup import drill_probe
from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import key_host
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import transfer


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(65537)
    except OSError:
        return None


class BackupTransferMixin:
    """The two halves of a restore onto another host, and a restore drill's
    probes, for ``BackupOperations``."""

    async def _start_unconfigured(
        self, run_id: str, policy_id: str, policy: Optional[Dict[str, Any]], params: Any
    ) -> Dict[str, Any]:
        action = (params or {}).get("action")
        if action in key_host.ACTIONS:  # the tenant's key host (28.5)
            return await self._start_key_host(run_id, policy_id, policy, params)  # type: ignore[attr-defined]  # BackupKeyHostMixin
        if action == transfer.GRANT_ACTION:
            return await self._start_transfer_grant(run_id, policy_id, policy, params)
        if action == transfer.ACTION:
            return await self._start_transfer(run_id, policy_id, params)
        try:
            probes = drill_probe.check(params)
        except validation.PolicyError as error:
            return self._refusal("invalid_request", str(error))
        self._spawn(self._drill_probe(run_id, policy_id, probes))
        return {"success": True, "run_id": run_id, "status": "started"}

    async def _drill_probe(self, run_id: str, policy_id: str, probes) -> None:
        found = await drill_probe.run_probes(probes, self._run, self._privileged)
        await self._report({
            "run_id": run_id, "policy_id": policy_id, "action": drill_probe.ACTION,
            "status": "ok", "exit": 0, "result": {"probes": found},
        })  # fmt: skip

    async def _start_transfer_grant(
        self, run_id: str, policy_id: str, policy: Optional[Dict[str, Any]], params: Any
    ) -> Dict[str, Any]:
        if not policy or policy.get("role") != "storage":
            return self._not_configured()
        why = transfer.grant_unsupported(self._features())
        if why:
            return self._refusal("tool_outdated", why)
        try:
            request = transfer.check_grant(params, run_id)
        except validation.PolicyError as error:
            return self._refusal("invalid_request", str(error))
        for path in transfer.expired_grants(os.listdir, _read):
            await self._remove_root_file(path)
        max_sessions = "max_sessions" in set(
            (self._features() or {}).get("grant_keys") or []
        )
        grant = transfer.render_grant(
            policy["repository"], request, run_id, max_sessions
        )
        try:
            await self._install_root_file(
                grant, proxy_access.grant_path(request["client"])
            )
        except OSError as error:
            return self._refusal("write_failed", str(error))
        await self._report({
            "run_id": run_id, "policy_id": policy_id, "action": transfer.GRANT_ACTION,
            "status": "ok", "exit": 0,
            "result": {"client": request["client"], "expires_hours": request["hours"]},
        })  # fmt: skip
        return {"success": True, "run_id": run_id, "status": "started"}

    async def _start_transfer(
        self, run_id: str, policy_id: str, params: Any
    ) -> Dict[str, Any]:
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.operations.backup_operations import _agent_group

        why = transfer.unsupported(self._features())
        if why:
            return self._refusal("tool_outdated", why)
        keys: List[str] = []
        try:
            request = transfer.check_request(params, run_id)
            keys = await self._decrypt_keys(run_id, params or {})
            await self._write_transfer_files(request)
            job = transfer.job(request, policy_id=policy_id, state_dir=self.state_dir,
                               group=_agent_group(), keys=keys,
                               features=self._features())  # fmt: skip
            self.logger.info(
                "Transfer %s: keep this host's network %s (restate keep_network %s)",
                run_id, request["keep_network"], bool(job.get("keep_network")),
            )  # fmt: skip
            await self._install_root_file(
                contract.render_job(job), contract.job_path(policy_id, transfer.ACTION)
            )
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys, self._run, self._privileged)
            await self._transfer_cleanup(run_id, policy_id)
            return self._refusal(key_files.refusal_code(error), str(error))
        answer = await self._start_job(
            run_id, policy_id, transfer.ACTION, keys=keys, remote=True
        )
        if not answer.get("success"):
            await self._transfer_cleanup(run_id, policy_id)
        return answer

    async def _write_transfer_files(self, request: Dict[str, Any]) -> None:
        files = transfer.paths(request["run_id"])
        await self._install_root_file(request["token"], files["token"], mode="600")
        if request["proxy"].get("ca"):
            await self._install_root_file(request["proxy"]["ca"], files["ca"])
        if request["trusted_key"]:
            await self._install_root_file(request["trusted_key"], files["trusted_key"])

    async def _transfer_cleanup(self, run_id: str, policy_id: str) -> None:
        """The run's token, CA, signer key and job file (run_id is a
        checked uuid: one directory of this run's)."""
        await self._remove_root_file(contract.job_path(policy_id, transfer.ACTION))
        await self._remove_run_dir("transfer", run_id, transfer.work_dir(run_id))
