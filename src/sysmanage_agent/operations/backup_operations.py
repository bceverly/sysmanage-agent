# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Backups with restate: configure, run, restore (server ROADMAP 24.2).

THE PRIVILEGE BOUNDARY
----------------------
restate runs as root; this agent does not.  The agent never builds a restate
command line from server data.  It validates the server's policy
(``backup.job_validation``), writes root-owned job files with ``sudo
install``, and starts the job: on Linux the fixed
``restate-job@<policy>.<action>.service`` unit with ``systemctl --no-block
start``; on FreeBSD (a storage host) ``restate run <that job file>`` under
daemon(8) (``backup.job_runner``).  The agent only watches the run and reads
the result file the job names.

A run outlives the agent: in-flight runs are recorded in a state file, and an
agent that restarts picks the watch back up and still reports the result.
Nothing here awaits a run inside the command handler -- the handler answers
at once and a background task does the waiting.
"""

import asyncio
import json
import logging
import os
import platform
import posixpath
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.core import root_backup, root_files
from src.database.base import current_database_path
from src.i18n import _
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_runner
from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import key_host
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import rekey
from src.sysmanage_agent.backup.clone_mixin import BackupCloneMixin
from src.sysmanage_agent.backup.job_lifecycle_mixin import (
    BackupJobLifecycleMixin,
    proxy_outdated_message,
)
from src.sysmanage_agent.backup.gone_repos_mixin import BackupGoneReposMixin
from src.sysmanage_agent.backup.key_host_mixin import BackupKeyHostMixin
from src.sysmanage_agent.backup.keys_mixin import BackupKeysMixin
from src.sysmanage_agent.backup.network_rules_mixin import NetworkRulesMixin
from src.sysmanage_agent.backup.proxy_mixin import BackupProxyMixin
from src.sysmanage_agent.backup.rekey_mixin import BackupRekeyMixin
from src.sysmanage_agent.backup.replica_mixin import BackupReplicaMixin
from src.sysmanage_agent.backup.retire_mixin import BackupRetireMixin
from src.sysmanage_agent.backup.self_backup_mixin import SelfBackupMixin
from src.sysmanage_agent.backup.transfer_mixin import BackupTransferMixin
from src.sysmanage_agent.backup.storage_actions_mixin import (
    BackupStorageActionsMixin,
)
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import storage_fs
from src.sysmanage_agent.backup import storage_prepare
from src.sysmanage_agent.backup import storage_retire
from src.sysmanage_agent.backup import replicas
from src.sysmanage_agent.backup import drill_probe
from src.sysmanage_agent.backup import gone_repos
from src.sysmanage_agent.backup import transfer
from src.sysmanage_agent.backup import repository_choice
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.backup import signing
from src.sysmanage_agent.backup import windows_backup

DEFAULT_STATE_DIR = "/var/lib/sysmanage-agent"
# The driver's own state files, in its state directory.
POLICIES_FILE = "policies.json"
INFLIGHT_FILE = "inflight.json"
RESEND_SECONDS = 60  # a report the queue refused is tried again this often
SEALS_FILE = "seals.json"
# The BSDs keep a daemon's state in /var/db (the FreeBSD rc script puts the
# agent's database there); there is no /var/lib to create one in.
STATE_DIRS = {"FreeBSD": "/var/db/sysmanage-agent"}


def default_state_dir() -> str:
    """Where backup job state lives: beside the agent's own database.

    NEVER a fixed /var/lib/sysmanage-agent: the database lookup takes that
    directory's mere existence as "use the system database there", so an
    agent whose database is elsewhere (a source checkout's ./agent.db) that
    created it for backup state switched to a new, empty database on its
    next restart and lost its host identity (lab, 2026-10-20).  Packaged
    agents keep their database in /var/lib (Linux) or /var/db (FreeBSD), so
    nothing moves for them.
    """
    configured = os.environ.get("SYSMANAGE_BACKUP_STATE_DIR")
    if configured:
        return configured
    if platform.system() == "Windows":
        # The database lives under Program Files: state goes to ProgramData.
        return windows_backup.state_dir()
    database = current_database_path()
    if database:
        return os.path.dirname(os.path.abspath(database))
    return STATE_DIRS.get(platform.system(), DEFAULT_STATE_DIR)


POLL_SECONDS = 5
PROGRESS_EVERY_SECONDS = 10
START_GRACE_SECONDS = 60
ZFS_PATHS = ("/usr/sbin/zfs", "/sbin/zfs")
BTRFS_PATHS = ("/usr/bin/btrfs", "/usr/sbin/btrfs", "/sbin/btrfs")
_ACTIVE = ("active", "activating", "deactivating", "reloading")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _agent_group() -> str:
    """The agent process's primary group: restate opens its reports to it.
    None on Windows, where the agent is SYSTEM and reads them as it is."""
    if platform.system() == "Windows":
        return ""
    import grp  # pylint: disable=import-outside-toplevel  # Unix only

    return grp.getgrgid(os.getgid()).gr_name


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def _stage_file(content: str, directory: str) -> str:
    """Write ``content`` to a new private (0600) file in ``directory``; its
    path.  ``sudo install`` then copies it into place root-owned with the
    mode the job file needs, so the staged copy never has to be readable by
    anyone else."""
    handle, staged = tempfile.mkstemp(dir=directory, prefix=".job-")
    with os.fdopen(handle, "w", encoding="utf-8", newline="") as out:
        out.write(content)
    return staged


def _first(paths: Tuple[str, ...]) -> str:
    return next((p for p in paths if os.path.exists(p)), paths[0])


def seal_argv(seal: Dict[str, Any], run_id: str) -> Optional[List[str]]:
    """The command that seals the repositories, or None for mode none.

    zfs: a RECURSIVE snapshot of the dataset -- each host's repository is
    its own child dataset (its own export), and a plain snapshot of the
    parent would leave every one of them out.  btrfs: a READ-ONLY snapshot of the
    subvolume into snapshot_dir (validated to lie outside it), so a host that
    later deletes or rewrites its repository cannot touch the sealed copy.
    """
    mode = seal.get("mode")
    if mode == "zfs_snapshot":
        return [
            _first(ZFS_PATHS),
            "snapshot",
            "-r",
            f"{seal['dataset']}@sysmanage-{run_id}",
        ]
    if mode == "btrfs_snapshot":
        target = posixpath.join(seal["snapshot_dir"], f"sysmanage-{run_id}")
        return [
            _first(BTRFS_PATHS),
            "subvolume",
            "snapshot",
            "-r",
            seal["subvolume"],
            target,
        ]
    return None


def _drop_hook_options(
    jobs: Dict[str, Dict[str, Any]], features: Dict[str, Any]
) -> List[str]:
    """An older restate has no ``hook_option``: its hooks then run on their
    own files' settings (``postgresql.stop=never`` falls back to stopping the
    cluster for the copy), which is a backup still, never a refused policy.
    What was left out."""
    capture = jobs.get("capture") or {}
    if "hook_option" in capture and not contract.supports(features, "hook_option"):
        return capture.pop("hook_option")
    return []


def _through_proxy(
    jobs: Dict[str, Dict[str, Any]],
    policy: Dict[str, Any],
    proxy_state: Dict[str, Any],
    features: Dict[str, Any],
) -> List[str]:
    """Point the capture and its snapshot listing at the proxy (25.5; the
    only way since 28.10): the URL, the token file and the CA or pin.
    ``create`` goes: through a proxy restate cannot make a repository, so
    the storage host's prepare makes it.  The actions that go through the
    proxy (none when this restate cannot)."""
    tokens = proxy_state.get("proxy_tokens")
    if not repository_choice.captures_remote(policy, tokens, features):
        return []
    proxy = policy["proxy"]
    moved = []
    for action in repository_choice.REMOTE_JOBS:
        job = jobs.get(action)
        if job is None:
            continue
        job["repository"] = proxy["url"]
        job.pop("create", None)
        job.update(proxy_access.job_keys(policy["policy_id"], proxy, False))
        moved.append(action)
    return moved


def _saved_proxy(proxy: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What policies.json keeps of the proxy block: a CA only as a flag."""
    if proxy is None:
        return None
    return {**proxy, "ca": True} if proxy.get("ca") else dict(proxy)


_UNCONFIGURED_ACTIONS = (
    transfer.GRANT_ACTION,
    transfer.ACTION,
    drill_probe.ACTION,
    *key_host.ACTIONS,
)


def _wrong_platform(role: str) -> str:
    """Why this platform cannot take ``role``."""
    if platform.system() == "Darwin" and role != "host":
        return _("A Mac can only be a backed-up host, not a backup storage host.")
    return _("This platform cannot take that backup role.")


def _allowed_actions(policy: Optional[Dict[str, Any]]) -> List[str]:
    """What a ``backup_run`` may start for this policy: its job files'
    actions, plus prepare and sign on the storage side and the read-only
    browse jobs where it captures."""
    allowed = list(policy.get("actions", [])) if policy else []
    role = (policy or {}).get("role")
    if role in ("storage", validation.SELF):
        allowed += [storage_prepare.ACTION, signing.SIGN_ACTION]
    if role == "storage":
        allowed += [clone.ACTION, *rekey.STORAGE_ACTIONS]
    if role == "host":
        allowed.append(rekey.REKEY_ACTION)  # through the proxy (28.18)
    if role in validation.CAPTURING_ROLES:
        allowed += list(job_builder.BROWSE_JOBS)
    return allowed


class BackupOperations(  # pylint: disable=too-many-ancestors
    NetworkRulesMixin,
    BackupKeysMixin,
    SelfBackupMixin,
    BackupJobLifecycleMixin,
    BackupStorageActionsMixin,
    BackupProxyMixin,
    BackupReplicaMixin,
    BackupRetireMixin,
    BackupCloneMixin,
    BackupTransferMixin,
    BackupKeyHostMixin,
    BackupGoneReposMixin,
    BackupRekeyMixin,
):
    """The agent's half of Phase 24: the restate driver."""

    def __init__(self, agent_instance, state_dir: Optional[str] = None):
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)
        self.state_dir = state_dir or default_state_dir()
        self._tasks: set = set()
        self._resumed = False
        self.runner = job_runner.runner_for(platform.system())

    # ------------------------------------------------------------------
    # state files
    # ------------------------------------------------------------------

    def _backup_dir(self) -> str:
        return posixpath.join(self.state_dir, "backup")

    def _state_file(self, name: str) -> str:
        return posixpath.join(self._backup_dir(), name)

    def _load(self, name: str) -> Dict[str, Any]:
        text = _read_text(self._state_file(name))
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            data = {}
        return data if isinstance(data, dict) else {}

    def _save(self, name: str, data: Dict[str, Any]) -> None:
        self._ensure_dirs()
        path = self._state_file(name)
        handle, tmp = tempfile.mkstemp(dir=self._backup_dir(), prefix=".state-")
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(data, out, sort_keys=True)
        os.replace(tmp, path)

    def _ensure_dirs(self) -> None:
        for sub in ("backup", "restore"):
            os.makedirs(posixpath.join(self.state_dir, sub), mode=0o700, exist_ok=True)
        if platform.system() == "Windows" and not getattr(self, "_protected", False):
            # ProgramData lets Users read what is made under it: the state
            # (a waiting proxy token among it) is SYSTEM's and Administrators'.
            windows_backup.protect(self.state_dir, directory=True)
            self._protected = True

    # ------------------------------------------------------------------
    # privileged helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _privileged(argv: List[str]) -> List[str]:
        # The privileged runner: nothing as root or SYSTEM, else sudo -n.
        return elevate(argv)

    @staticmethod
    async def _run_daemon_start(argv: List[str]) -> Tuple[int, str, str]:
        """Start a service that leaves a daemon running, its output going
        nowhere: FreeBSD's daemon(8) keeps the stdout and stderr it was
        started with, so a captured start never reaches end-of-file and the
        configure that ran it never finished (lab, 2026-11-29, the first
        restate-proxy start on a storage host)."""
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            cwd="/",
        )
        return await proc.wait(), "", ""

    @staticmethod
    async def _run(
        argv: List[str], input_data: Optional[str] = None
    ) -> Tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if input_data is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd="/",
        )
        out, err = await proc.communicate(
            input_data.encode("utf-8") if input_data is not None else None
        )
        return (
            proc.returncode,
            (out or b"").decode("utf-8", "replace"),
            (err or b"").decode("utf-8", "replace").strip(),
        )

    async def _install_root_file(
        self, content: str, dest: str, mode: str = "644"
    ) -> None:
        """Write ``content`` to ``dest`` root-owned (0644, or ``mode``: 600
        for a proxy token) via ``install`` as root.  Windows: written by the
        agent (SYSTEM) itself, SYSTEM's and Administrators' alone.  Through
        sudo (doas): the root helper writes it, with the mode of the file's
        family (no install through sudo since 28.24)."""
        self._ensure_dirs()
        if platform.system() == "Windows":
            await asyncio.get_running_loop().run_in_executor(
                None, windows_backup.write_file, content, dest
            )
            return
        if root_backup.use_helper():
            error = await root_backup.put_file(dest, content)
            if error:
                raise PermissionError(error)
            return
        staged = _stage_file(content, self._backup_dir())
        try:
            for argv in self._install_argvs(staged, dest, mode):
                code, _out, err = await self._run(self._privileged(argv))
                if code != 0:
                    raise PermissionError(err or f"install exited {code}")
        finally:
            if os.path.exists(staged):
                os.unlink(staged)

    def _install_argvs(
        self, staged: str, dest: str, mode: str = "644"
    ) -> List[List[str]]:
        """``install`` a root-owned file (0644 unless ``mode``), creating its
        directory.

        GNU install's ``-D`` creates the parents; FreeBSD's ``-D`` takes a
        DESTDIR instead, so there the directory is made first with its own
        ``install -d`` (only when it is missing -- an existing one keeps its
        mode).
        """
        owner = ["-o", "0", "-g", "0"]
        if self.runner != job_runner.DAEMON and platform.system() == "Linux":
            return [["install", "-D", "-m", mode] + owner + ["--", staged, dest]]
        argvs = []
        directory = posixpath.dirname(dest)
        if not os.path.isdir(directory):
            argvs.append(["install", "-d", "-m", "755"] + owner + ["--", directory])
        argvs.append(["install", "-m", mode] + owner + ["--", staged, dest])
        return argvs

    async def _remove_root_file(self, path: str) -> None:
        if platform.system() == "Windows":
            windows_backup.remove_file(path)
            return
        if root_files.use_helper():
            # No rm through sudo any more (28.24): the helper removes only a
            # file of a family the agent installs.
            error = await root_files.remove_file(path)
            if error:
                self.logger.warning("Could not remove %s: %s", path, error)
            return
        await self._run(self._privileged(["rm", "-f", "--", path]))

    async def _remove_run_dir(self, kind: str, run_id: str, path: str) -> None:
        """A clone's or transfer's own directory (``run_id`` is a checked
        uuid): through the helper, which removes exactly that one."""
        if root_files.use_helper():
            error = await root_files.remove_run_dir(kind, run_id)
            if error:
                self.logger.warning("Could not remove %s: %s", path, error)
            return
        await self._run(self._privileged(["rm", "-rf", "--", path]))

    def _render_job(self, job: Dict[str, Any]) -> str:
        """A job file's text; on Windows as restate runs it there
        (windows_backup.adapt_job)."""
        if platform.system() == "Windows":
            features = self._features()
            job = windows_backup.adapt_job(job, windows_backup.vss_available(features))
        return contract.render_job(job)

    # ------------------------------------------------------------------
    # probe
    # ------------------------------------------------------------------

    @staticmethod
    def _features() -> Optional[Dict[str, Any]]:
        """restate's features; the grant keys are the proxy's own (the
        proxy reads the grants), from ``restate-proxy --features``."""
        executable = restate_probe.locate(shutil.which)
        if not executable:
            return None
        return contract.with_proxy(
            restate_probe.features(executable), restate_probe.proxy_features()
        )

    @staticmethod
    def _refusal(reason: str, message: str) -> Dict[str, Any]:
        return {"success": False, "reason": reason, "error": message}

    @classmethod
    def _not_configured(cls) -> Dict[str, Any]:
        return cls._refusal(
            "not_configured", _("That backup action is not configured on this host.")
        )

    def _unusable(self) -> Optional[Dict[str, Any]]:
        reason = restate_probe.unavailable_reason(shutil.which, platform.system())
        if reason is None:
            return None
        return self._refusal(
            reason, _("restate is not usable on this host: %s") % reason
        )

    # ------------------------------------------------------------------
    # backup_configure
    # ------------------------------------------------------------------

    async def backup_configure(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Validate a policy and install its job files."""
        refusal = self._unusable()
        if refusal:
            return refusal
        try:
            policy = validation.check_policy(
                parameters,
                zfs_mounts=lambda: storage_fs.zfs_mount_points(_read_text),
            )
            if policy["role"] not in job_runner.roles_for(
                platform.system(), self.runner
            ):
                return self._refusal("wrong_platform", _wrong_platform(policy["role"]))
            return await self._apply_policy(policy)
        except validation.NfsRemoved as error:
            # A target still on NFS (28.10): refused like any invalid
            # policy, with the plain reason, and logged once.
            self._log_nfs_refusal(str((parameters or {}).get("policy_id"))[:64])
            return self._with_abilities(
                parameters, self._refusal("invalid_policy", str(error))
            )
        except validation.PolicyError as error:
            return self._with_abilities(
                parameters, self._refusal("invalid_policy", str(error))
            )
        except OSError as error:
            self.logger.error(_("Could not install the backup jobs: %s"), error)
            return self._refusal("install_failed", str(error))

    def _with_abilities(
        self, parameters: Dict[str, Any], refusal: Dict[str, Any]
    ) -> Dict[str, Any]:
        """A refused configure still says what this host's restate can do.
        The server sends a restate-proxy target's settings only once it knows
        the host can read through the proxy -- and learned that only from an
        ACCEPTED configure, so a host whose first configure was refused
        (an air gap, 2026-11-24) never got one."""
        if (parameters or {}).get("role") in validation.CAPTURING_ROLES:
            features = self._features() or {}
            refusal["abilities"] = contract.host_abilities(features)
            refusal["restate_version"] = features.get("version")
        return refusal

    async def _apply_policy(self, policy: Dict[str, Any]) -> Dict[str, Any]:
        policy_id = policy["policy_id"]
        refused = self._cannot_encrypt(policy)
        if refused:
            return refused
        if policy["encrypt_key"]:
            await self._install_root_file(
                policy["encrypt_key"], contract.key_path(policy_id)
            )
        await self._apply_trusted_key(policy)
        features = self._features() or {}
        # A restate that takes no rules files gets none (its job would fail).
        scratch = self._agent_scratch() if contract.supports(features, "rules") else []
        await self._apply_rules(policy, scratch)
        network_rules, network = await self._apply_network_rules(policy, features)
        self_points = await self._apply_self_rules(policy)
        # restate-proxy first (25.5): a capture through it needs the token.
        proxy_state = await self._apply_proxy(policy, features)
        replica_state = await self._apply_replicas(policy)
        # A backed-up host's off-site copies and its read tokens (27.3).
        replica_state.update(await self._apply_offsite(policy))
        jobs = self._jobs_for(policy, features, scratch, network_rules, network)
        remote_jobs = _through_proxy(jobs, policy, proxy_state, features)
        if platform.system() == "Windows":
            vss = windows_backup.vss_available(features)
            jobs = {a: windows_backup.adapt_job(job, vss) for a, job in jobs.items()}
        refused = self._cannot_run(policy, jobs, remote_jobs, features)
        if refused:
            return refused
        for action, job in jobs.items():
            await self._install_root_file(
                contract.render_job(job), contract.job_path(policy_id, action)
            )
        removed = await self._remove_stale(policy_id, set(jobs))
        policies = self._load(POLICIES_FILE)
        saved = _saved_policy(policy, network_rules, network, proxy_state, remote_jobs)
        # A storage policy given another repository here remembers the old
        # one, the only kind it will later remove (27.3 moves).
        former = storage_retire.former(policies.get(policy_id), saved)
        if former:
            saved["former"] = former
        policies[policy_id] = saved
        policies[policy_id].update(replica_state)
        self._save(POLICIES_FILE, policies)
        reply = {
            "success": True,
            "policy_id": policy_id,
            "installed": sorted(jobs),
            "removed": removed,
            # The restate these job files were written for (the server shows
            # it, and re-sends the files when a later job reports another).
            "restate_version": features.get("version"),
            **proxy_state,
        }
        reply.update(_token_hashes(policy, replica_state))
        return await self._configure_reply(
            policy, policies[policy_id], reply, network, self_points
        )

    # pylint: disable-next=too-many-arguments,too-many-positional-arguments
    def _jobs_for(
        self,
        policy: Dict[str, Any],
        features: Dict[str, Any],
        scratch: List[str],
        network_rules: Any,
        network: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """The policy's job files, less those this restate cannot run."""
        jobs = job_builder.build_jobs(
            policy,
            state_dir=self.state_dir,
            group=_agent_group(),
            key_installed=bool(policy["encrypt_key"]),
            can_create=contract.supports(features, "create"),
            network_rules=network_rules,
            include_mounts=(network or {}).get("kept") if not network_rules else None,
            scratch=scratch,
        )
        for action in contract.GATED_COMMANDS & set(jobs):
            if not contract.supports_command(features, action):
                del jobs[action]  # this restate cannot run it: no job file
        return jobs

    def _cannot_encrypt(self, policy: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The refusal for a capturing host that is sent a key but has no
        gpg for restate -- said now, not as a failed capture every night
        (lab, 2026-11-10) -- or None."""
        if not (
            policy["encrypt_key"]
            and policy["role"] in validation.CAPTURING_ROLES
            and not contract.can_encrypt(self._features())
        ):
            return None
        return self._refusal(
            restate_probe.REASON_MISSING_TOOL,
            _(
                "This host cannot encrypt its backups: restate does not find "
                "gpg. Install GnuPG, and the backup policy is sent again."
            ),
        )

    def _cannot_run(
        self,
        policy: Dict[str, Any],
        jobs: Dict[str, Any],
        remote_jobs: List[str],
        features: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """The refusal for jobs this host or its restate cannot run, or
        None (dropping the hook options this restate does not take)."""
        policy_id = policy["policy_id"]
        if (
            policy["role"] == "host"
            and "capture" in jobs
            and "capture" not in remote_jobs
        ):
            # restate-proxy is the only way to the repository (28.10).
            return self._refusal(
                restate_probe.REASON_TOOL_OUTDATED, proxy_outdated_message()
            )
        dropped = _drop_hook_options(jobs, features)
        if dropped:
            self.logger.warning(
                "Backup policy %s: this restate has no hook_option; its hooks "
                "run on their own settings: %s",
                policy_id,
                ", ".join(dropped),
            )
        missing = contract.unsupported_keys(
            features, [key for job in jobs.values() for key in job]
        )
        if missing:
            return self._refusal(
                "tool_outdated",
                _("This restate does not support: %s") % ", ".join(missing),
            )
        return None

    @staticmethod
    def _agent_scratch() -> List[str]:
        """This agent's database's scratch files (job_builder.agent_scratch)."""
        # pylint: disable=import-outside-toplevel
        from src.database.base import get_database_manager

        try:
            database = get_database_manager().database_path
            if platform.system() == "Windows":
                # C:\Program Files\...\agent.db is /Program Files/... to restate.
                database = windows_backup.restate_form(database)
            return job_builder.agent_scratch(database)
        except Exception:  # pylint: disable=broad-except
            return []  # no database to leave out of anything

    async def _apply_rules(self, policy: Dict[str, Any], scratch: List[str]) -> None:
        """Install the policy's rules file, or remove one it no longer needs."""
        path = job_builder.rules_path(policy["policy_id"])
        text = job_builder.policy_rules(policy, scratch)
        if text:
            await self._install_root_file(text, path)
        elif os.path.exists(path):
            await self._remove_root_file(path)

    async def _remove_stale(self, policy_id: str, keep: set) -> List[str]:
        previous = self._load(POLICIES_FILE).get(policy_id, {}).get("actions", [])
        stale = sorted(a for a in previous if a not in keep and a != "seal")
        for action in stale:
            await self._remove_root_file(contract.job_path(policy_id, action))
        return stale

    # ------------------------------------------------------------------
    # backup_run / backup_restore
    # ------------------------------------------------------------------

    def _policy(self, policy_id: str) -> Optional[Dict[str, Any]]:
        return self._load(POLICIES_FILE).get(policy_id)

    async def backup_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Start one action of a configured policy; report when it ends."""
        # A drill's probes only look at this machine: restate is not needed.
        probing = (parameters or {}).get("action") == drill_probe.ACTION
        refusal = None if probing else self._unusable()
        if refusal:
            return refusal
        if (parameters or {}).get("action") in gone_repos.ACTIONS:
            # A storage path's repositories listed, or one removed whole
            # (28.24): under no policy -- their hosts are gone.
            return self._start_gone(parameters)
        try:
            run_id = validation.check_uuid((parameters or {}).get("run_id"), "run_id")
            policy_id = validation.check_uuid(parameters.get("policy_id"), "policy_id")
        except validation.PolicyError as error:
            return self._refusal("invalid_request", str(error))
        action = parameters.get("action")
        policy = self._policy(policy_id)
        if action == replicas.COPY_ACTION and "replica_id" in parameters:
            return await self._start_replica_copy(run_id, policy_id, policy, parameters)
        if action in _UNCONFIGURED_ACTIONS:
            # A restore onto this host of another host's snapshot, the storage
            # host's grant for it, or a restore drill's probes (27.2): none
            # needs this host configured for the policy the run is under.
            return await self._start_unconfigured(run_id, policy_id, policy, parameters)
        if action == storage_retire.ACTION:
            # A moved host's old repository (27.3); checked against what
            # this agent itself served for the policy.
            return self._start_retire(run_id, policy_id, parameters)
        if action not in _allowed_actions(policy):
            return self._not_configured()
        return await self._start_allowed(run_id, policy_id, policy, parameters)

    async def _start_allowed(
        self,
        run_id: str,
        policy_id: str,
        policy: Dict[str, Any],
        parameters: Dict[str, Any],
    ) -> Dict[str, Any]:
        """An action this host's copy of the policy allows, by its kind."""
        action = parameters.get("action")
        role = policy.get("role")
        if action == "seal":
            return self._start_seal(run_id, policy_id, policy.get("seal") or {})
        if action in job_builder.BROWSE_JOBS:
            return await self._start_browse(run_id, policy_id, policy, parameters)
        if action == signing.SIGN_ACTION and role in ("storage", validation.SELF):
            return await self._start_sign(run_id, policy_id, policy, parameters)
        if action == rekey.REKEY_ACTION and role == "host":
            return await self._start_rekey(run_id, policy_id, policy, parameters)
        if action in rekey.STORAGE_ACTIONS and role == "storage":
            return await self._start_storage_rekey(
                run_id, policy_id, policy, parameters, action
            )
        if action == clone.ACTION and role == "storage":
            # A snapshot made into a VM's installer seed (27.2).
            return await self._start_clone(run_id, policy_id, policy, parameters)
        if action == storage_prepare.ACTION and role in ("storage", validation.SELF):
            self._spawn(self._prepare(run_id, policy_id, policy))
            return {"success": True, "run_id": run_id, "status": "started"}
        return await self._start_configured(run_id, policy_id, policy, action)

    async def _start_configured(
        self, run_id: str, policy_id: str, policy: Dict[str, Any], action: str
    ) -> Dict[str, Any]:
        """An action with a job file of its own: refresh its rules files
        (the self and network-mount ones), then start it."""
        if not os.path.exists(contract.job_path(policy_id, action)):
            return self._not_configured()
        await self._refresh_self_rules(policy_id, policy, action)
        excluded = await self._refresh_network_rules(policy_id, policy, action)
        if excluded is not None:
            policies = self._load(POLICIES_FILE)
            policies.setdefault(policy_id, {})["network_excluded"] = excluded
            self._save(POLICIES_FILE, policies)
        # An estimate reads the live host and no repository: it needs no
        # proxy either.
        remote = action == "estimate" or action in (policy.get("remote_jobs") or [])
        return await self._start_job(run_id, policy_id, action, remote=remote)

    async def _start_browse(
        self,
        run_id: str,
        policy_id: str,
        policy: Dict[str, Any],
        params: Dict[str, Any],
    ) -> Dict[str, Any]:
        """A snapshot listing, a what-changed check, a full-read verification
        or two snapshots compared: read-only host jobs, each written fresh
        from the request (like a restore)."""
        action = params.get("action")
        command, build = job_builder.BROWSE_JOBS[action]
        if not contract.supports_job_command(self._features(), command):
            return self._refusal(
                "tool_outdated",
                _("This restate cannot run %s as a job; upgrade restate.") % action,
            )
        keys: List[str] = []
        try:
            # Its own repository, through the proxy (25.5), or an off-site copy.
            target = repository_choice.read_target(
                policy_id, policy, params, self._features()
            )
            keys = await self._decrypt_keys(run_id, params)
            common = {"repository": target["repository"], "decrypt_with": keys,
                      "state_dir": self.state_dir, "group": _agent_group()}  # fmt: skip
            job = build(params, **common)
            job.update(target["keys"])  # the token file, CA or pin
            await self._install_root_file(
                self._render_job(job), contract.job_path(policy_id, action)
            )
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys, self._run, self._privileged)
            return self._refusal(key_files.refusal_code(error), str(error))
        return await self._start_read(run_id, policy_id, action, target, keys)

    async def _start_read(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, run_id: str, policy_id: str, action: str,
        target: Dict[str, Any], keys: List[str],
    ) -> Dict[str, Any]:  # fmt: skip
        """Start a read job against ``target`` (repository_choice.read_target)."""
        return await self._start_job(
            run_id, policy_id, action, target["previous"], keys, target["remote"],
            offsite=target["offsite"],
        )  # fmt: skip

    async def backup_restore(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Restore from a snapshot into a staging directory, or into place
        (``in_place``: over the host's own files; see build_restore_job)."""
        refusal = self._unusable()
        if refusal:
            return refusal
        params = parameters or {}
        keys: List[str] = []
        try:
            policy_id = validation.check_uuid(params.get("policy_id"), "policy_id")
            policy = self._policy(policy_id)
            if not policy or policy.get("role") not in validation.CAPTURING_ROLES:
                return self._not_configured()
            # Its own repository, through the proxy (25.5), or an off-site copy.
            target = repository_choice.read_target(
                policy_id, policy, params, self._features()
            )
            run_id = validation.check_uuid(params.get("run_id"), "run_id")
            keys = await self._decrypt_keys(run_id, params)
            job = job_builder.build_restore_job(
                params,
                repository=target["repository"],
                state_dir=self.state_dir,
                group=_agent_group(),
                can_plan=contract.supports(self._features(), "plan"),
                decrypt_with=keys,
                trusted_key=self._trusted_keys(policy_id),
            )
            job.update(target["keys"])  # the token file, CA or pin
            if job["restore_root"] != "/":
                os.makedirs(job["restore_root"], mode=0o700, exist_ok=True)
            await self._install_root_file(
                self._render_job(job),
                contract.job_path(policy_id, job_builder.RESTORE_ACTION),
            )
        except (validation.PolicyError, key_files.KeyFetchError, OSError) as error:
            await key_files.remove(keys, self._run, self._privileged)
            return self._refusal(key_files.refusal_code(error), str(error))
        return await self._start_read(
            run_id, policy_id, job_builder.RESTORE_ACTION, target, keys
        )


def _saved_policy(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    policy: Dict[str, Any],
    network_rules: Any,
    network: Optional[Dict[str, Any]],
    proxy_state: Dict[str, Any],
    remote_jobs: List[str],
) -> Dict[str, Any]:
    """What the agent keeps of a configured policy (``policies.json``).
    Takes ``proxy_token_made`` out of ``proxy_state``: saved, never sent."""
    policy_id = policy["policy_id"]
    encrypt_to = contract.key_path(policy_id) if policy["encrypt_key"] else None
    return {
        "role": policy["role"],
        "repository": policy["repository"],
        "mount_point": policy["mount_point"],
        "actions": sorted(policy["jobs"]),
        "seal": policy["jobs"].get("seal"),
        "client_address": policy.get("client_address"),
        "service_account": policy.get("service_account", "restate"),
        "previous": policy.get("previous"),
        # For the network-mount refresh before each walk.
        "network_rules": network_rules,
        "network_excluded": (network or {}).get("excluded") or [],
        "keep_paths": (policy["jobs"].get("capture") or {}).get("keep_paths") or [],
        # restate-proxy (25.5): where reads go, and the hashes of this
        # host's tokens (never a token); a CA is kept as a file, not here.
        "proxy": _saved_proxy(policy.get("proxy")),
        "proxy_tokens": proxy_state.get("proxy_tokens"),
        # When the current token was made, for its rotation (25.5).
        "proxy_token_made": proxy_state.pop("proxy_token_made", None),
        # The public key a storage host's prepare makes a proxy host's
        # repository encrypted to (restate init --encrypt-to).
        "encrypt_to": encrypt_to,
        # The configured jobs that go through the proxy.
        "remote_jobs": remote_jobs,
    }


def _token_hashes(
    policy: Dict[str, Any], replica_state: Dict[str, Any]
) -> Dict[str, Any]:
    """The token hashes a configure reply carries: the copy tokens of
    off-site copies (27.3) and a backed-up host's off-site read tokens --
    only their hashes, and only when the policy has them."""
    found = {}
    if policy.get("replicas") is not None:
        found["copy_tokens"] = replica_state["copy_tokens"]
    if policy.get("offsite") is not None:
        found["offsite_tokens"] = replica_state["offsite_tokens"]
    return found
