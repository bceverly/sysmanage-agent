# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The commands for the rest of iCloud (server ROADMAP 27.5).

* ``cloud_drive_run`` -- on the storage host: iCloud Drive by rclone
  (``connect`` with the two-factor code, ``download``);
* ``cloud_dav_run`` -- on the storage host: Contacts or Calendars by
  vdirsyncer (``check``, ``download``);
* ``cloud_notes_run`` -- on the storage host: Notes from iCloud itself by
  pyicloud, reads only (``check``, ``download``);
* ``cloud_notes_export`` -- on a managed Mac: Notes from its own database,
  the fallback (``check``, ``export``).

Each handler checks what the server sent and answers at once; the work runs
in the background and ends with one ``cloud_backup_result`` (progress as
``cloud_backup_progress``), as Photos' jobs do.  Every secret comes over
HTTPS from the server for that run only.  The files land in their own
directory inside the account's (``kind_layout``); nothing is ever deleted.
"""

import asyncio
import logging
import os
import posixpath
from typing import Any, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.cloud_backup import dav, drive, kind_layout, kind_tools
from src.sysmanage_agent.cloud_backup import layout, notes, notes_cloud
from src.sysmanage_agent.cloud_backup import prompt_runner as pr
from src.sysmanage_agent.cloud_backup import tool

logger = logging.getLogger(__name__)

KIND_MODE = 0o750


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return None


def tree_size(directory: str) -> tuple:
    """``(files, bytes)`` under a kind's directory."""
    count = total = 0
    for root, _dirs, files in os.walk(directory):
        for name in files:
            try:
                total += os.lstat(posixpath.join(root, name)).st_size
            except OSError:
                continue
            count += 1
    return count, total


class KindOperations:
    """The agent's half of 27.5, beside Photos' ``CloudBackupOperations``
    (``photos``), whose reporting, server requests and places it shares."""

    def __init__(self, photos) -> None:
        self.photos = photos
        self.state_dir = photos.state_dir

    def _busy(self, job: Dict[str, Any]) -> str:
        return f"{job['dir_name']}:{job['kind']}"

    def _start(self, job: Dict[str, Any], work) -> Dict[str, Any]:
        key = self._busy(job)
        if key in self.photos._busy:  # pylint: disable=protected-access
            work.close()
            return self.photos._refusal(  # pylint: disable=protected-access
                "busy", _("a job for this account is already running")
            )
        self.photos._busy.add(key)  # pylint: disable=protected-access
        self.photos._spawn(self._guarded(job, work))  # pylint: disable=protected-access
        return {"success": True, "started": True, "run_id": job["run_id"]}

    async def _guarded(self, job: Dict[str, Any], work) -> None:
        try:
            result = await work
        except OSError as error:
            result = {"status": pr.FAILED, "reason": "prepare_failed",
                      "message": str(error)}  # fmt: skip
        except Exception as error:  # pylint: disable=broad-except
            logger.exception(
                "Cloud backup %s run %s failed", job["kind"], job["run_id"]
            )
            result = {"status": pr.FAILED, "reason": "internal_error",
                      "message": str(error)}  # fmt: skip
        finally:
            self.photos._busy.discard(
                self._busy(job)
            )  # pylint: disable=protected-access
        logger.info("Cloud backup %s %s run %s: %s", job["kind"], job["action"],
                    job["run_id"], result.get("status"))  # fmt: skip
        await self.photos._result(
            job["run_id"], job["action"], result
        )  # pylint: disable=protected-access

    async def _secret(self, run_id: str, which: str) -> str:
        answer = await self.photos._ask(  # pylint: disable=protected-access
            "/api/agent/cloud-backup-secret", run_id, extra={"secret": which}
        )
        value = answer.get("password")
        if not isinstance(value, str) or not value:
            raise PermissionError("the server sent no secret")
        return value

    def _private(self, path: str) -> None:
        os.makedirs(path, mode=0o700, exist_ok=True)
        # 0o700: owner only, the strictest a directory can usefully have.
        # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
        os.chmod(path, 0o700)

    async def _place(self, job: Dict[str, Any]) -> None:
        """The account's place (made as Photos makes it), then this kind's
        directory inside it, which the agent's account owns."""
        await self.photos._make(
            job["account_dir"], job["storage_path"]
        )  # pylint: disable=protected-access
        os.makedirs(job["directory"], mode=KIND_MODE, exist_ok=True)
        self.photos._sessions()  # pylint: disable=protected-access
        self._private(posixpath.dirname(job["session_dir"]))
        self._private(job["session_dir"])

    def _job(self, parameters: Dict[str, Any], allowed) -> Dict[str, Any]:
        return kind_layout.kind_job(parameters, self.state_dir, _read_text, allowed)

    # --- iCloud Drive -------------------------------------------------------------

    async def cloud_drive_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        try:
            job = await asyncio.to_thread(self._job, parameters, (kind_layout.DRIVE,))
        except layout.LayoutError as error:
            return self.photos._refusal(
                "invalid_request", str(error)
            )  # pylint: disable=protected-access
        found = await asyncio.to_thread(
            kind_tools.installed, self.state_dir, kind_tools.RCLONE, _read_text
        )
        if found is None:
            return self.photos._refusal(tool.REASON_MISSING_TOOL,  # pylint: disable=protected-access
                                        _("%s is not installed: press Enable "
                                          "iCloud backup again") % "rclone")  # fmt: skip
        return self._start(job, self._drive(job, found))

    async def _drive(
        self, job: Dict[str, Any], found: Dict[str, Any]
    ) -> Dict[str, Any]:
        run_id = job["run_id"]
        await self._place(job)
        if job["action"] == "connect":
            # A new sign-in writes a new configuration, encrypted anew.
            for name in ("rclone.conf",):
                path = posixpath.join(job["session_dir"], name)
                if os.path.exists(path):
                    os.unlink(path)
        result = await drive.run(
            found["path"], job,
            secret=lambda which: self._secret(run_id, which),
            code=lambda: self.photos._code(run_id),  # pylint: disable=protected-access
            progress=lambda data: self.photos._progress(run_id, data),  # pylint: disable=protected-access
        )  # fmt: skip
        result["tool_version"] = found.get("version")
        if job["action"] == "download":
            items, size = await asyncio.to_thread(tree_size, job["directory"])
            result.update(items_local=items, bytes_local=size)
        return result

    # --- Contacts and Calendars --------------------------------------------------------

    async def cloud_dav_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        try:
            job = await asyncio.to_thread(self._job, parameters, kind_layout.DAV_KINDS)
        except layout.LayoutError as error:
            return self.photos._refusal(
                "invalid_request", str(error)
            )  # pylint: disable=protected-access
        found = await asyncio.to_thread(
            kind_tools.installed, self.state_dir, kind_tools.VDIRSYNCER, _read_text
        )
        if found is None:
            return self.photos._refusal(tool.REASON_MISSING_TOOL,  # pylint: disable=protected-access
                                        _("%s is not installed: press Enable "
                                          "iCloud backup again") % "vdirsyncer")  # fmt: skip
        return self._start(job, self._dav(job, found))

    async def _dav(self, job: Dict[str, Any], found: Dict[str, Any]) -> Dict[str, Any]:
        run_id = job["run_id"]
        await self._place(job)
        await self.photos._progress(
            run_id, {"phase": "checking" if job["action"] == "check" else "downloading"}
        )  # pylint: disable=protected-access
        result = await dav.run(
            found["path"], job,
            secret=lambda which: self._secret(run_id, which),
            progress=lambda data: self.photos._progress(run_id, data),  # pylint: disable=protected-access
        )  # fmt: skip
        result["tool_version"] = found.get("version")
        return result

    # --- Notes, from iCloud --------------------------------------------------------------

    async def cloud_notes_run(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        try:
            job = await asyncio.to_thread(self._job, parameters, (kind_layout.NOTES,))
        except layout.LayoutError as error:
            return self.photos._refusal(
                "invalid_request", str(error)
            )  # pylint: disable=protected-access
        found = await asyncio.to_thread(
            kind_tools.installed, self.state_dir, kind_tools.PYICLOUD, _read_text
        )
        if found is None:
            return self.photos._refusal(tool.REASON_MISSING_TOOL,  # pylint: disable=protected-access
                                        _("%s is not installed: press Enable "
                                          "iCloud backup again") % "pyicloud")  # fmt: skip
        return self._start(job, self._notes_cloud(job, found))

    async def _notes_cloud(
        self, job: Dict[str, Any], found: Dict[str, Any]
    ) -> Dict[str, Any]:
        run_id = job["run_id"]
        await self._place(job)
        await self.photos._progress(  # pylint: disable=protected-access
            run_id, {"phase": "checking" if job["action"] == "check" else "downloading"}
        )
        result = await notes_cloud.run(
            found["python"], job,
            secret=lambda which: self._secret(run_id, which),
            progress=lambda data: self.photos._progress(run_id, data),  # pylint: disable=protected-access
        )  # fmt: skip
        result["tool_version"] = found.get("version")
        if job["action"] == "download":
            items, size = await asyncio.to_thread(tree_size, job["directory"])
            result.update(items_local=items, bytes_local=size)
        return result

    # --- Notes, on a Mac ---------------------------------------------------------------

    async def cloud_notes_export(  # NOSONAR - async required by caller interface
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        try:
            job = notes.notes_job(parameters)
        except layout.LayoutError as error:
            return self.photos._refusal(
                "invalid_request", str(error)
            )  # pylint: disable=protected-access
        if kind_tools.notes_unavailable_reason() is not None:
            return self.photos._refusal(tool.REASON_WRONG_PLATFORM,  # pylint: disable=protected-access
                                        _("Notes are exported on a Mac only"))  # fmt: skip
        return self._start(job, self._notes(job))

    async def _notes(self, job: Dict[str, Any]) -> Dict[str, Any]:
        run_id = job["run_id"]
        await self.photos._progress(
            run_id, {"phase": "checking"}
        )  # pylint: disable=protected-access
        try:
            _user, home = await asyncio.to_thread(notes.find_user, job["apple_id"])
            container = await asyncio.to_thread(notes.container_of, home)
        except notes.NotesRefused as refused:
            return {"status": pr.FAILED, "reason": refused.reason,
                    "message": str(refused)}  # fmt: skip
        if job["action"] == "check":
            return {"status": pr.OK, "reason": None, "message": None}
        try:
            found = await self._notes_tool(run_id)
        except tool.ToolError as error:
            return {"status": pr.FAILED, "reason": error.reason,
                    "message": str(error)[:500]}  # fmt: skip
        await self.photos._progress(
            run_id, {"phase": "exporting"}
        )  # pylint: disable=protected-access
        scratch = posixpath.join(tool.tool_dir(self.state_dir), "notes-scratch")
        self._private(scratch)
        result = await asyncio.to_thread(
            notes.export_with, found["python"], job, container,
            _blocking_run(), scratch,
        )  # fmt: skip
        result["tool_version"] = found.get("version")
        return result

    async def _notes_tool(self, run_id: str) -> Dict[str, Any]:
        """The pinned exporter, installed (or moved to the pin) first."""
        found = await asyncio.to_thread(
            kind_tools.installed, self.state_dir, kind_tools.NOTES, _read_text
        )
        if kind_tools.current(found, kind_tools.NOTES):
            return found
        await self.photos._progress(
            run_id, {"phase": "installing"}
        )  # pylint: disable=protected-access
        return await asyncio.to_thread(
            kind_tools.install_venv, self.state_dir, kind_tools.NOTES, _blocking_run()
        )


def _blocking_run():
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.cloud_backup import operations  # noqa: PLC0415

    return operations._blocking_run  # pylint: disable=protected-access
