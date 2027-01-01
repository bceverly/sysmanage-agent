# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BackupOperations: starting a restate job, watching it, reporting it.

Split out of ``operations/backup_operations.py`` (which composes it).
"""

import asyncio
import os
import posixpath
import shutil
import time
from typing import Any, Dict, List, Optional, Tuple

from src.i18n import _
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_runner
from src.sysmanage_agent.backup import job_validation as validation
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import reboot_hold
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_probe
from src.sysmanage_agent.backup import stay_awake
from src.sysmanage_agent.backup import storage_reaudit
from src.sysmanage_agent.backup import storage_space
from src.sysmanage_agent.backup import transfer
from src.sysmanage_agent.backup import windows_backup


def _ops():
    """backup_operations, looked up at call time: its module-level constants
    and helpers are the ones callers (and tests) patch, and a top-level
    import would be circular."""
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations,
    )

    return backup_operations


def proxy_outdated_message() -> str:
    """Why a backed-up host's job cannot run: its restate cannot reach the
    repository through restate-proxy, the only way there is (28.10)."""
    return _(
        "This host's restate cannot back up through restate-proxy. "
        "Upgrade restate on this host, and the backup policy is sent again."
    )


def _record_flags(previous, remote, offsite, keys) -> Dict[str, Any]:
    """What a job's in-flight record says about how it runs."""
    flags: Dict[str, Any] = {}
    if previous:
        flags["previous"] = True  # the repository before an encrypted one
    if remote:
        flags["remote"] = True  # through restate-proxy
    if offsite:
        flags["offsite"] = offsite  # an off-site copy's URL, not the path
    if keys:
        flags["key_files"] = list(keys)  # removed when the run ends
    return flags


def _job_facts(policy: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What a capture's job file names as it starts: the repository it
    writes into and whether it encrypts.  Reported with the result, so the
    server records where the snapshot really went, never where its newest
    job files would have put it (27.4 lab, 2026-12-04)."""
    repository = (policy or {}).get("repository")
    if not isinstance(repository, str) or not repository:
        return None
    return {
        "repo_dir": posixpath.basename(repository.rstrip("/")),
        "encrypted": bool(policy.get("encrypt_key")),
    }


def _boot_time() -> Optional[float]:
    """When this host last booted (epoch seconds), or None."""
    try:
        import psutil  # pylint: disable=import-outside-toplevel

        return float(psutil.boot_time())
    except Exception:  # pylint: disable=broad-exception-caught
        return None


def _iso_utc(when: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(when))


def _restarted(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The report for a run the host's own restart cut short, or None.

    restate is killed with everything else when its host reboots, and what
    it last logged is whatever it was doing then -- on macbookair, a
    verification killed by an update's reboot ended with "could not resolve
    host" (the network was going down), which read as a storage failure
    (production, 2026-12-19)."""
    started = float(record.get("started") or 0)
    booted = _boot_time()
    if started <= 0 or booted is None or booted <= started:
        return None
    message = _(
        "This host restarted while the job ran (started %(started)s, host "
        "booted %(booted)s), so restate was stopped before it finished. "
        "Nothing was found wrong with the backup repository."
    )
    times = {"started": _iso_utc(started), "booted": _iso_utc(booted)}
    out: Dict[str, Any] = {"message": message % times, "interrupted": "host_restarted"}
    tail = job_runner.log_tail(record["log"]) if record.get("log") else None
    if tail:
        out["log"] = tail  # what restate said last, kept for the curious
    return out


def _no_result(record: Dict[str, Any], code: Optional[int]) -> Dict[str, Any]:
    """Why a run ended with no result file, as well as it can be told."""
    restarted = _restarted(record)
    if restarted:
        return restarted
    if record.get("log"):
        # No result file: what restate said is the only clue to why.
        tail = job_runner.log_tail(record["log"])
        if tail:
            return {"message": tail}
        # Detached (daemon(8), detach.py): no systemd journal to point
        # at, and restate wrote nothing -- it was stopped from outside
        # (lab, OpenBSD, 2026-11-10: the message named journalctl).
        return {"message": _(
            "restate stopped (exit %(code)s) before writing a result, and "
            "its log %(log)s is empty: it was stopped, or the machine "
            "restarted, while it ran"
        ) % {"code": code, "log": record["log"]}}  # fmt: skip
    # systemd keeps restate's output in the journal, which the
    # agent does not read; say where the reason is.
    unit = contract.unit_name(record["policy_id"], record["action"])
    return {"message": _(
        "restate stopped (exit %(code)s) before writing a result; "
        "see journalctl -u %(unit)s on this host"
    ) % {"code": code, "unit": unit}}  # fmt: skip


class BackupJobLifecycleMixin:
    """Launch, watch, finish and report runs; needs BackupOperations' state
    files and privileged helpers."""

    def _log_nfs_refusal(self, key: str) -> None:
        """Log an NFS refusal (28.10) once per policy, not on every resend
        or every scheduled run: the reason goes back to the server each time."""
        logged = self.__dict__.setdefault("_nfs_logged", set())
        if key in logged:
            return
        logged.add(key)
        self.logger.warning(
            _("Backup policy %s refused: %s"),
            key,
            validation.nfs_removed_message(),
        )

    def _not_through_proxy(
        self, run_id: str, policy_id: str, action: str, remote: bool
    ) -> Optional[Dict[str, Any]]:
        """The refusal for a backed-up host's job that would not go through
        restate-proxy, or None.  A host mounts nothing (28.10): a policy
        saved from its NFS days is refused with the plain reason, and one on
        the proxy whose restate cannot use it here is told to upgrade."""
        policy = self._policy(policy_id) or {}
        if remote or action == "estimate" or policy.get("role") != "host":
            return None
        if policy.get("nfs") or not policy.get("proxy"):
            self._log_nfs_refusal(policy_id)
            return {"success": False, "run_id": run_id, "reason": "invalid_policy",
                    "error": validation.nfs_removed_message()}  # fmt: skip
        return {"success": False, "run_id": run_id,
                "reason": restate_probe.REASON_TOOL_OUTDATED,
                "error": proxy_outdated_message()}  # fmt: skip

    async def _unit_state(self, unit: str) -> Dict[str, str]:
        code, out, _err = await self._run(
            ["systemctl", "show", unit, "-p", "ActiveState", "-p", "Result",
             "-p", "ExecMainStatus"]
        )  # fmt: skip
        if code != 0:
            return {}
        state = {}
        for line in out.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                state[key] = value
        return state

    async def _job_state(self, record: Dict[str, Any]) -> Tuple[bool, Optional[int]]:
        """``(running, exit status)`` of a run; the status only from systemd."""
        if record.get("process"):
            return self._process_state(record), None
        if record.get("pidfile"):
            return job_runner.pidfile_locked(record["pidfile"]), None
        state = await self._unit_state(record["unit"])
        try:
            code: Optional[int] = int(state.get("ExecMainStatus", ""))
        except ValueError:
            code = None
        return state.get("ActiveState") in _ops()._ACTIVE, code

    def _process_state(self, record: Dict[str, Any]) -> bool:
        """Windows: this run's process, or -- before it has one -- any run
        of the same job still going (the busy check)."""
        if record.get("pid") is not None:
            return windows_backup.process_running(record["pid"], record.get("created"))
        for other in self._load(_ops().INFLIGHT_FILE).values():
            if (
                isinstance(other, dict)
                and other.get("pid") is not None
                and other.get("policy_id") == record["policy_id"]
                and other.get("action") == record["action"]
                and windows_backup.process_running(other["pid"], other.get("created"))
            ):
                return True
        return False

    def _new_record(self, policy_id: str, action: str) -> Dict[str, Any]:
        record = {"policy_id": policy_id, "action": action,
                  "started_at": _ops()._now(), "started": time.time()}  # fmt: skip
        if job_runner.spawned(self.runner):
            # Windows: watched by pid and creation time once started.
            record["process"] = True
            record["log"] = job_runner.logfile(
                self.state_dir, contract.job_name(policy_id, action)
            )
        elif job_runner.detached(self.runner):
            name = contract.job_name(policy_id, action)
            record["pidfile"] = job_runner.pidfile(self.state_dir, name)
            record["log"] = job_runner.logfile(self.state_dir, name)
        else:
            record["unit"] = contract.unit_name(policy_id, action)
        return record

    async def _launch_process(self, record: Dict[str, Any]) -> Tuple[int, str]:
        """Windows: ``restate.exe run JOBFILE``, detached; its pid and
        creation time go into the record."""
        restate = restate_probe.locate(shutil.which)
        if not restate:
            return 1, _("restate is not installed on this host.")
        os.makedirs(job_runner.run_dir(self.state_dir), mode=0o700, exist_ok=True)
        job = windows_backup.native(
            contract.job_path(record["policy_id"], record["action"])
        )
        try:
            pid, created = await asyncio.get_running_loop().run_in_executor(
                None, windows_backup.spawn, [restate, "run", job], record["log"]
            )
        except OSError as error:
            return 1, str(error)
        record["pid"], record["created"] = pid, created
        return 0, ""

    async def _launch(self, record: Dict[str, Any]) -> Tuple[int, str]:
        if record.get("process"):
            return await self._launch_process(record)
        if not record.get("pidfile"):
            argv = ["systemctl", "--no-block", "start", record["unit"]]
            code, _out, err = await self._run(self._privileged(argv))
            return code, err
        restate = restate_probe.locate(shutil.which)
        if not restate:
            return 1, _("restate is not installed on this host.")
        os.makedirs(job_runner.run_dir(self.state_dir), mode=0o700, exist_ok=True)
        argv = job_runner.start_argv(
            self.runner,
            restate,
            contract.job_path(record["policy_id"], record["action"]),
            record["pidfile"],
            record["log"],
            self._privileged,
        )
        code, _out, err = await self._run(argv)
        return code, err

    async def _start_job(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, run_id: str, policy_id: str, action: str, previous: bool = False,
        keys: Optional[List[str]] = None, remote: bool = False,
        offsite: Optional[str] = None,
    ) -> Dict[str, Any]:  # fmt: skip
        """Start the job; a job that does not start leaves no key behind.
        ``remote``: it goes through restate-proxy (a host job must);
        ``offsite``: the off-site copy it reads (27.3), kept in its record."""
        answer = await self._launch_job(
            run_id, policy_id, action, previous, keys, remote, offsite
        )
        if not answer.get("success"):
            await key_files.remove(keys or [], self._run, self._privileged)
        return answer

    async def _launch_job(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, run_id: str, policy_id: str, action: str, previous: bool,
        keys: Optional[List[str]], remote: bool = False,
        offsite: Optional[str] = None,
    ) -> Dict[str, Any]:  # fmt: skip
        record = self._new_record(policy_id, action)
        record.update(_record_flags(previous, remote, offsite, keys))
        facts = _job_facts(self._policy(policy_id)) if action == "capture" else None
        if facts:
            record["job"] = facts
        if (await self._job_state(record))[0]:
            return {"success": False, "run_id": run_id, "reason": "busy",
                    "error": _("That backup job is already running.")}  # fmt: skip
        self._clear_last_outputs(policy_id, action, record)
        refused = self._not_through_proxy(run_id, policy_id, action, remote)
        if refused:
            return refused
        code, err = await self._launch(record)
        if code != 0:
            return {"success": False, "run_id": run_id, "reason": "start_failed",
                    "error": err or _("The backup job could not be started.")}  # fmt: skip
        inflight = self._load(_ops().INFLIGHT_FILE)
        inflight[run_id] = record
        self._save(_ops().INFLIGHT_FILE, inflight)
        self._spawn(self._watch(run_id, record, resumed=False))
        return {"success": True, "run_id": run_id, "status": "started"}

    def _clear_last_outputs(self, policy_id: str, action: str, record) -> None:
        """The last run's result, progress and log: this run writes its own."""
        for path in (
            job_builder.result_path(self.state_dir, policy_id, action),
            job_builder.progress_path(self.state_dir, policy_id, action),
            record.get("log"),
        ):
            if path and os.path.exists(path):
                os.unlink(path)

    def _spawn(self, coroutine) -> None:
        task = asyncio.ensure_future(coroutine)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def resume_in_flight(self) -> None:
        """After a restart: watch every run the last agent left running.
        Once per process -- the task loop that calls it runs per connection."""
        if self._resumed:
            return
        self._resumed = True
        # Key files a crash left behind (no running job owns them) go first.
        self._spawn(
            key_files.sweep(
                self._load(_ops().INFLIGHT_FILE), self._run, self._privileged
            )
        )
        for run_id, record in self._load(_ops().INFLIGHT_FILE).items():
            if isinstance(record, dict) and (
                record.get("unit") or record.get("pidfile") or record.get("pid")
            ):
                self._spawn(self._watch(run_id, record, resumed=True))
        storage_reaudit.schedule(self.reaudit_storage)
        # A reboot the last agent deferred for a backup job still waits.
        reboot_hold.resume(lambda: self.agent.reboot_system({"force": True}))

    def _new_progress(
        self, record: Dict[str, Any], offset: int
    ) -> Tuple[Optional[dict], int]:
        path = job_builder.progress_path(
            self.state_dir, record["policy_id"], record["action"]
        )
        try:
            with open(path, "r", encoding="utf-8") as handle:
                handle.seek(offset)
                lines = handle.read().splitlines()
                return contract.last_progress(lines), handle.tell()
        except OSError:
            return None, offset

    async def _watch(self, run_id: str, record: Dict[str, Any], resumed: bool) -> None:
        # No idle sleep while a run goes on (stay_awake: a sleeping laptop
        # stalls it and loses its restate-proxy session).
        stay_awake.RUNS.acquire()
        try:
            await self._watch_until_done(run_id, record, resumed)
        finally:
            stay_awake.RUNS.release()

    async def _watch_until_done(
        self, run_id: str, record: Dict[str, Any], resumed: bool
    ) -> None:
        seen_active, offset, last_sent = resumed, 0, 0.0
        # Which restate this run uses, sent with its progress: the server
        # otherwise learned it only from the finished run, so a run going on
        # under a newly installed restate showed the old version (x13s,
        # 2026-12-03).  Read once: the run keeps the binary it started with.
        version = (self._features() or {}).get("version")
        record.setdefault("restate_version", version)
        while True:
            await asyncio.sleep(_ops().POLL_SECONDS)
            active, unit_exit = await self._job_state(record)
            progress, offset = self._new_progress(record, offset)
            if progress and time.time() - last_sent >= _ops().PROGRESS_EVERY_SECONDS:
                last_sent = time.time()
                await self._send("backup_progress", {"run_id": run_id,
                    "policy_id": record["policy_id"], "action": record["action"],
                    "progress": progress, "restate_version": version})  # fmt: skip
            seen_active = seen_active or active
            waited = time.time() - float(record.get("started") or 0)
            # A result file means it ran (the old one was cleared before the
            # start): a job quicker than one poll need not wait out the grace.
            ended = seen_active or os.path.exists(
                job_builder.result_path(
                    self.state_dir, record["policy_id"], record["action"]
                )
            )
            if not active and (ended or waited > _ops().START_GRACE_SECONDS):
                await self._finish(run_id, record, unit_exit)
                return

    async def _finish(
        self, run_id: str, record: Dict[str, Any], unit_exit: Optional[int]
    ) -> None:
        text = _ops()._read_text(
            job_builder.result_path(
                self.state_dir, record["policy_id"], record["action"]
            )
        )
        result = contract.parse_result(text) if text else None
        status, code = contract.outcome(result, unit_exit)
        if await self._clone_step(run_id, record, status):
            return  # the clone's build sheet is in: its seed's job runs now
        if result is None:
            result = _no_result(record, code)
        action = record["action"]
        if action in (clone.SHEET_ACTION, clone.ACTION):
            # One report for both jobs, as the clone run; ok only with a seed.
            result = self.clone_outputs(record, status, result)
            status = status if "clone" in result or status != "ok" else "failed"
            action = clone.ACTION
        features = self._features() or {}
        await self._report(
            {"run_id": run_id, "policy_id": record["policy_id"], "action": action,
             "status": status, "exit": code, "result": result,
             "started_at": record.get("started_at"), "finished_at": _ops()._now(),
             # The binary the run started with, not one installed meanwhile.
             "restate_version": record.get("restate_version") or features.get("version"),
             **({"job": record["job"]} if record.get("job") else {})},  # fmt: skip
            then=lambda: self._forget(run_id),
        )
        await key_files.remove(
            record.get("key_files") or [], self._run, self._privileged
        )
        await self._action_cleanup(run_id, record, action, result)

    async def _action_cleanup(
        self, run_id: str, record: Dict[str, Any], action: str, result: Dict[str, Any]
    ) -> None:
        """What a clone or a transfer leaves to undo once it is reported."""
        if action == clone.ACTION:
            await self._clone_cleanup(
                run_id, record["policy_id"], grant="clone" not in result
            )
        if action == transfer.ACTION:
            await self._transfer_cleanup(run_id, record["policy_id"])
        # A read on the tenant's key host (28.5): its token and job file.
        await self._key_host_finished(run_id, record["policy_id"])  # type: ignore[attr-defined]  # BackupKeyHostMixin, in BackupOperations

    def _forget(self, run_id: str) -> None:
        inflight = self._load(_ops().INFLIGHT_FILE)
        inflight.pop(run_id, None)
        self._save(_ops().INFLIGHT_FILE, inflight)

    async def _report(self, data: Dict[str, Any], then=None) -> None:
        # The storage side reports its audit with every job, so the server's
        # picture of the append-only set-up never goes stale.
        policy = self._policy(str(data.get("policy_id") or ""))
        if policy and policy.get("role") == "storage":
            data = dict(data, storage_audit=await self._storage_findings(policy))
            # What is in the target's directory: a repository left there
            # counts against a pool quota until it is gone (27.4).
            entries = storage_space.entries(policy.get("mount_point"))
            if entries is not None:
                data["storage_entries"] = entries
        await self._send("backup_result", data, then)

    async def _send(self, message_type: str, data: Dict[str, Any], then=None) -> None:
        """Queue a report; one that cannot be queued is retried, never dropped.
        A full disk refuses the agent's queue: beast's capture result was lost
        that way and its run sat "running" for 12 hours (production,
        2026-11-01).  ``then`` runs once it is queued -- a run's in-flight
        record stays until then, so a restart reports it again."""
        payload = dict(data)
        approval = self.agent.registration_manager.get_host_approval_from_db()
        if approval:
            payload["host_id"] = str(approval.host_id)
        message = self.agent.create_message(message_type, payload)
        if await self.agent.send_message(message):
            if then:
                then()
            return
        self.logger.warning(_("Could not queue the backup report"))
        self._spawn(self._send_later(message, then))

    async def _send_later(self, message: Dict[str, Any], then) -> None:
        await asyncio.sleep(_ops().RESEND_SECONDS)
        while not await self.agent.send_message(message):
            await asyncio.sleep(_ops().RESEND_SECONDS)
        self.logger.info("Queued backup report %s", message.get("message_id"))
        if then:
            then()
