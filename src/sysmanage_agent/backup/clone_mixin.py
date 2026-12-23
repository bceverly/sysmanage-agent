# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: a clone's half on the storage host (``backup.clone``).

One ``clone`` run is two restate jobs: the build sheet (the VM's size), then
the autoinstall seed.  The sheet's end starts the seed; the seed's end
reports both, once, as the ``clone`` run -- and removes this run's token,
first boot and copies file, and the outputs, which hold the grant's token
and the copy's enrollment token.  The grant itself stays until it expires:
the VM's installer has not used it yet.
"""

import os
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from src.i18n import _
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import clone_vm_spec
from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract


def _read(path: str, limit: int) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read(limit + 1)
    except OSError:
        return None


def _read_grant(path: str) -> Optional[str]:
    return _read(path, 65536)


class BackupCloneMixin:
    """The ``clone`` action, for ``BackupOperations``."""

    # Provided by BackupOperations, the class this mixes into (for mypy only).
    if TYPE_CHECKING:
        agent: Any
        _decrypt_keys: Any
        _features: Any
        _install_root_file: Any
        _launch_job: Any
        logger: Any
        _privileged: Any
        _refusal: Any
        _remove_root_file: Any
        _remove_run_dir: Any
        _run: Any
        _start_job: Any
        state_dir: Any
        _trusted_key: Any

    async def _start_clone(
        self, run_id: str, policy_id: str, policy: Dict[str, Any], params: Any
    ) -> Dict[str, Any]:
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.operations.backup_operations import _agent_group

        why = clone.unsupported(self._features())
        if why:
            return self._refusal("tool_outdated", why)
        keys: List[str] = []
        try:
            request = clone.check_request(self._with_own_server(params), run_id)
            await self._sweep_clone_grants()
            keys = await self._decrypt_keys(run_id, params or {})
            await self._write_clone_files(run_id, policy, request)
            vm_spec = self._clone_vm_spec(run_id, request)
            sheet, auto = clone.jobs(
                run_id, policy_id, request, repository=policy["repository"],
                state_dir=self.state_dir, group=_agent_group(), keys=keys,
                trusted_key=self._trusted_key(policy_id), vm_spec=vm_spec,
            )  # fmt: skip
            for action, job in ((clone.SHEET_ACTION, sheet), (clone.ACTION, auto)):
                await self._install_root_file(
                    contract.render_job(job), contract.job_path(policy_id, action)
                )
            first = clone.SHEET_ACTION
            if request["target"] == "metal":
                # Other hardware has no virt-install line to size: the seed
                # alone, and no sheet output left over says so at the end.
                first = clone.ACTION
                sheet_out = clone.output_path(
                    self.state_dir, policy_id, clone.SHEET_ACTION
                )
                if os.path.exists(sheet_out):
                    await self._remove_root_file(sheet_out)
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys, self._run, self._privileged)
            await self._clone_cleanup(run_id, policy_id, grant=True)
            return self._refusal(key_files.refusal_code(error), str(error))
        answer = await self._start_job(run_id, policy_id, first, keys=keys)
        if not answer.get("success"):
            await self._clone_cleanup(run_id, policy_id, grant=True)
        return answer

    def _clone_vm_spec(self, run_id: str, request: Dict[str, Any]) -> bool:
        """Whether this restate gives the VM as data (``vm_spec``); logged,
        so a clone's log says which of the two ways sized its VM."""
        if request["target"] != "vm":
            return False
        features = self._features() or {}
        if clone_vm_spec.supported(features):
            self.logger.info("Clone %s: the VM comes from restate %s's machine "
                             "description (vm_spec)", run_id, features.get("version"))  # fmt: skip
            return True
        self.logger.info("Clone %s: restate %s has no vm_spec; the VM comes from its "
                         "build sheet's virt-install line", run_id,
                         features.get("version"))  # fmt: skip
        return False

    def _with_own_server(self, params: Any) -> Any:
        """The copy reports to the server as this storage host's agent does
        (its own ``server`` settings), never to a URL the request names."""
        # pylint: disable-next=import-outside-toplevel
        from src.sysmanage_agent.core.server_endpoint import ServerEndpoint

        if not isinstance(params, dict):
            return params
        config = self.agent.config
        server = config.get_server_config() or {}
        return dict(params, server={
            "url": ServerEndpoint(config).base_url(),
            "verify_ssl": server.get("verify_ssl", True) is not False,
        })  # fmt: skip

    def _seed_server(self) -> Optional[str]:
        """The server URL the seed's first boot enrolls with (this agent's
        own): a restore drill's sandbox may reach it and nothing else."""
        try:
            return self._with_own_server({})["server"]["url"]
        except (AttributeError, KeyError, TypeError):
            return None

    async def _write_clone_files(
        self, run_id: str, policy: Dict[str, Any], request: Dict[str, Any]
    ) -> None:
        files = clone.paths(run_id)
        token = proxy_access.new_token()
        max_sessions = "max_sessions" in set(
            (self._features() or {}).get("grant_keys") or []
        )
        await self._install_root_file(token, files["token"], mode="600")
        if request["proxy"].get("ca"):
            await self._install_root_file(request["proxy"]["ca"], files["ca"])
        await self._install_root_file(clone.clones_csv(request), files["clones"])
        await self._install_root_file(
            clone.first_boot(request), files["first_boot"], mode="600"
        )
        grant = clone.render_grant(
            policy["repository"], request["snapshot"], proxy_access.token_sha256(token),
            run_id, clone.expires_at(request["hours"]), max_sessions,
        )  # fmt: skip
        await self._install_root_file(grant, files["grant"])

    async def _sweep_clone_grants(self) -> None:
        for path in clone.expired_grants(os.listdir, _read_grant):
            await self._remove_root_file(path)

    async def _clone_cleanup(self, run_id: str, policy_id: str, grant: bool) -> None:
        """This run's files; the grant too when no installer will use it."""
        files = clone.paths(run_id)
        doomed = [
            contract.job_path(policy_id, a) for a in (clone.SHEET_ACTION, clone.ACTION)
        ]
        if grant:
            doomed.append(files["grant"])
        for path in doomed:
            await self._remove_root_file(path)
        # The token, the CA, the copies file and the first boot (run_id is
        # a checked uuid, so this is one directory of this run's).
        await self._remove_run_dir("clone", run_id, clone.work_dir(run_id))
        for action in (clone.SHEET_ACTION, clone.ACTION):
            output = clone.output_path(self.state_dir, policy_id, action)
            if os.path.exists(output):
                await self._remove_root_file(output)

    async def _clone_step(
        self, run_id: str, record: Dict[str, Any], status: str
    ) -> bool:
        """The build sheet ended: start the seed's job (True: handled, no
        report yet), or report the clone failed and clean up (False: the
        caller reports this as the ``clone`` run)."""
        if record.get("action") != clone.SHEET_ACTION:
            return False
        policy_id = record["policy_id"]
        sheet = _read(clone.output_path(self.state_dir, policy_id, clone.SHEET_ACTION),
                      clone.MAX_SHEET_BYTES)  # fmt: skip
        shape, why = clone.vm_shape_or_why(sheet or "")
        if status == "ok" and why:
            self.logger.warning("Clone %s: no VM to make from restate's %s: %s", run_id,
                                "machine description" if clone_vm_spec.is_spec(sheet)
                                else "build sheet", why)  # fmt: skip
        if status == "ok" and shape:
            answer = await self._launch_job(
                run_id, policy_id, clone.ACTION, False, record.get("key_files") or []
            )
            if answer.get("success"):
                return True
        return False

    def clone_outputs(
        self, record: Dict[str, Any], status: str, result: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """The ``clone`` run's result: restate's, with the seed and the VM's
        shape (``clone``), or why there is none."""
        policy_id = record["policy_id"]
        out = dict(result or {})
        sheet = _read(clone.output_path(self.state_dir, policy_id, clone.SHEET_ACTION),
                      clone.MAX_SHEET_BYTES)  # fmt: skip
        shape, why = clone.vm_shape_or_why(sheet or "")
        if record.get("action") == clone.SHEET_ACTION:
            if status == "ok" and shape is None and clone_vm_spec.is_spec(sheet):
                out["message"] = _("restate's description of the virtual machine "
                                   "was refused: %s") % why  # fmt: skip
            elif status == "ok" and shape is None:
                out["message"] = _("The build sheet has no virtual machine to make "
                                   "from this snapshot.")  # fmt: skip
            return out
        seed = _read(clone.output_path(self.state_dir, policy_id, clone.ACTION),
                     clone.MAX_SEED_BYTES)  # fmt: skip
        fits = seed is not None and 0 < len(seed) <= clone.MAX_SEED_BYTES
        if status == "ok" and fits and shape:
            out["clone"] = {
                "seed": seed,
                "vm": shape,
                "server_url": self._seed_server(),
            }
        elif status == "ok" and fits and sheet is None:
            # A rebuild on other hardware (target metal): no sheet was made.
            out["clone"] = {
                "seed": seed,
                "vm": None,
                "target": "metal",
                "server_url": self._seed_server(),
            }
        elif status == "ok":
            out["message"] = _("restate wrote no installer seed for the clone.")
        return out
