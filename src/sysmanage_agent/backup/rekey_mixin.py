# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: a repository moved onto its post-quantum key (rekey,
server ROADMAP 28.18) -- the host's rekey through restate-proxy, the
storage host's root apply of what the proxy staged (restate 6.0), its
removal of the undo journal afterwards, and its rewrite of the checksums an
older rekey left stale (restate 6.0.0.10).  See backup.rekey.

Split out of ``operations/backup_operations.py`` (which composes it).
"""

from typing import Any, Dict, List, Optional, Tuple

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


def _rewrap_refusal(params: Dict[str, Any], features: Any) -> Optional[Tuple[str, str]]:
    """``(code, message)`` when the server asks for a rewrap this restate
    cannot run (or asks for it in a malformed way), else None."""
    try:
        wanted = rekey.wants_rewrap(params)
    except validation.PolicyError as error:
        return key_files.refusal_code(error), str(error)
    if wanted and not contract.rewraps(features):
        # Asked to move files off another post-quantum key: only restate
        # 6.0.0.15 and later can; an older one would skip them as done.
        return "tool_outdated", _(
            "This restate cannot move files from one post-quantum key "
            "to another; upgrade restate to %(version)s or later."
        ) % {"version": rekey.RESTATE_REWRAP_VERSION}
    return None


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
        refused = _rewrap_refusal(params, features)
        if refused is not None:
            # mixin: the backup handler that includes it supplies _refusal
            return self._refusal(*refused)  # type: ignore[attr-defined]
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
        return await self._start_storage_rekey(
            run_id, policy_id, policy, params, rekey.DROP_UNDO_ACTION
        )

    async def _start_apply(
        self, run_id: str, policy_id: str, policy: Dict[str, Any], params: Any
    ) -> Dict[str, Any]:
        """Put in place, as root, what the host's rekey through the proxy
        staged in a repository the proxy's account cannot change (storage,
        restate 6.0)."""
        return await self._start_storage_rekey(
            run_id, policy_id, policy, params, rekey.APPLY_ACTION
        )

    async def _start_storage_rekey(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        run_id: str,
        policy_id: str,
        policy: Dict[str, Any],
        params: Any,
        action: str,
    ) -> Dict[str, Any]:
        """A rekey job of the storage host's own (``action``): a root-owned
        job file, run as every storage job is."""
        features = self._features()
        refused = _outdated(action, features)
        if refused:
            return self._refusal("tool_outdated", refused)
        try:
            job = _storage_job(action, params, policy, policy_id, self.state_dir)
            await self._install_root_file(
                contract.render_job(job), contract.job_path(policy_id, action)
            )
        except (validation.PolicyError, OSError) as error:
            return self._refusal(key_files.refusal_code(error), str(error))
        return await self._start_job(run_id, policy_id, action)


def _outdated(action: str, features: Any) -> str:
    """Why this storage host's restate cannot run ``action``, or ""."""
    abilities = contract.storage_abilities(features)
    if action == rekey.SUMS_ACTION:
        if contract.REKEY_SUMS in abilities:
            return ""
        return _(
            "This restate cannot write a rekeyed repository's checksums again; "
            "upgrade restate to 6.0.0.10 or later."
        )
    if contract.REKEY_UNDO in abilities:
        return ""
    if action == rekey.DROP_UNDO_ACTION:
        return _("This restate cannot remove a rekey's undo journal; upgrade restate.")
    return _(
        "This restate cannot put a rekey in place on a protected "
        "repository; upgrade restate and restate-proxy to 6.0.0.2 or later."
    )


def _storage_job(
    action: str,
    params: Any,
    policy: Dict[str, Any],
    policy_id: str,
    state_dir: str,
) -> Dict[str, Any]:
    """The storage host's rekey job for ``action``, from checked fields."""
    common = {
        "repository": policy["repository"],
        "state_dir": state_dir,
        "group": _agent_group(),
    }
    if action == rekey.SUMS_ACTION:
        # The policy's post-quantum public key, installed at configure.
        return rekey.build_sums_job(
            params, encrypt_to=_installed_key(policy_id), **common
        )
    if action == rekey.APPLY_ACTION:
        return rekey.build_apply_job(params, **common)
    return rekey.build_drop_undo_job(params, **common)
