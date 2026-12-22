# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: a repository moved onto its post-quantum key (rekey,
server ROADMAP 28.18) -- the host's rekey through restate-proxy and the
storage host's removal of the undo journal afterwards.  See backup.rekey.

Split out of ``operations/backup_operations.py`` (which composes it).
"""

from typing import Any, Dict, List, Tuple

from src.i18n import _
from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import rekey
from src.sysmanage_agent.backup import repository_choice
from src.sysmanage_agent.backup import restate_contract as contract


def _agent_group() -> str:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.backup_operations import (
        _agent_group as group,
    )

    return group()


def _installed_key(policy_id: str) -> str:
    """The policy's encryption key as installed at configure (root-owned,
    world-readable): a rekey seals to it, so it must be post-quantum."""
    path = contract.key_path(policy_id)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read(4096)
    except OSError as error:
        raise validation.PolicyError(
            _("This host has no encryption key for the backup policy")
        ) from error
    if not rekey.is_post_quantum_public(text):
        raise validation.PolicyError(
            _("The backup policy's current key is not a post-quantum one")
        )
    return path


class BackupRekeyMixin:
    """Rekey jobs for ``BackupOperations``."""

    async def _rekey_keys(
        self, run_id: str, params: Dict[str, Any]
    ) -> Tuple[List[str], List[str]]:
        """This run's old keys and signing keys, installed for it alone; none
        for a dry run (``needs_key`` false)."""
        if not params.get("needs_key"):
            return [], []
        answer = await key_files.fetch_answer(self.agent, run_id)
        old = key_files.check_keys(answer)
        signers = key_files.check_keys(answer, "sign_keys", empty=True)
        if len(signers) > rekey.MAX_SIGNING_KEYS:
            raise key_files.KeyFetchError(_("The server sent too many signing keys"))
        paths = await key_files.install(
            old + signers, run_id, self._run, self._privileged
        )
        return paths[: len(old)], paths[len(old) :]

    async def _start_rekey(
        self, run_id: str, policy_id: str, policy: Dict[str, Any], params: Any
    ) -> Dict[str, Any]:
        """Rewrap the host's repository through the proxy (or, with
        ``dry_run``, count what is left to rewrap)."""
        params = params if isinstance(params, dict) else {}
        features = self._features()
        if not contract.rekeys(features):
            return self._refusal(
                "tool_outdated",
                _("This restate cannot rekey a repository; upgrade restate."),
            )
        keys: List[str] = []
        signers: List[str] = []
        try:
            encrypt_to = _installed_key(policy_id)
            # Its own repository, through the proxy (never an off-site copy).
            target = repository_choice.read_target(policy_id, policy, {}, features)
            if not target["remote"]:
                raise validation.PolicyError(
                    _(
                        "A rekey goes through restate-proxy, which this host cannot reach"
                    )
                )
            keys, signers = await self._rekey_keys(run_id, params)
            job = rekey.build_rekey_job(
                params, repository=target["repository"], state_dir=self.state_dir,
                group=_agent_group(), encrypt_to=encrypt_to, decrypt_with=keys,
                sign_with=signers,
            )  # fmt: skip
            job.update(target["keys"])  # the token file, CA or pin
            await self._install_root_file(
                contract.render_job(job),
                contract.job_path(policy_id, rekey.REKEY_ACTION),
            )
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys + signers, self._run, self._privileged)
            return self._refusal(key_files.refusal_code(error), str(error))
        return await self._start_job(
            run_id, policy_id, rekey.REKEY_ACTION, False, keys + signers, True
        )

    async def _start_drop_undo(
        self, run_id: str, policy_id: str, policy: Dict[str, Any], params: Any
    ) -> Dict[str, Any]:
        """Remove the proxy's undo journal of a finished rekey (storage)."""
        features = self._features()
        if contract.REKEY_UNDO not in contract.storage_abilities(features):
            return self._refusal(
                "tool_outdated",
                _(
                    "This restate cannot remove a rekey's undo journal; upgrade restate."
                ),
            )
        try:
            job = rekey.build_drop_undo_job(
                params, repository=policy["repository"], state_dir=self.state_dir,
                group=_agent_group(),
            )  # fmt: skip
            await self._install_root_file(
                contract.render_job(job),
                contract.job_path(policy_id, rekey.DROP_UNDO_ACTION),
            )
        except (validation.PolicyError, OSError) as error:
            return self._refusal(key_files.refusal_code(error), str(error))
        return await self._start_job(run_id, policy_id, rekey.DROP_UNDO_ACTION)
