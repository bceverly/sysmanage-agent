# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A reboot waits for the backup jobs running on the host (2026-12-20:
macbookair's eight-hour verification was thrown away by an update's reboot)."""

# pylint: disable=protected-access,redefined-outer-name

import asyncio
import json
import os
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import reboot_hold
from src.sysmanage_agent.communication import message_handler_queue as mhq

PID = "cc8f31b3-f5f8-43a4-8345-e595389ecd31"


@pytest.fixture
def hold(tmp_path, monkeypatch):
    """reboot_hold over a temporary state dir with one verify in flight."""
    reboot_hold._waits.clear()
    reboot_hold._release.clear()
    reboot_hold.configure(str(tmp_path))
    monkeypatch.setattr(reboot_hold, "POLL_SECONDS", 0.01)
    backup = tmp_path / "backup"
    backup.mkdir()
    record = {"policy_id": PID, "action": "verify", "started": 100.0,
              "started_at": "2026-12-19T16:04:34Z",
              "pidfile": str(backup / "run" / "x.pid")}  # fmt: skip
    (backup / "inflight.json").write_text(json.dumps({"run-1": record}))
    locked = {"on": True}
    monkeypatch.setattr(
        reboot_hold.job_runner, "pidfile_locked", lambda _path: locked["on"]
    )
    yield locked
    task = reboot_hold._state.get("task")
    if task is not None and not task.done():
        task.cancel()
    reboot_hold._waits.clear()
    reboot_hold._release.clear()
    reboot_hold.configure(None)


def _progress(tmp_path, line):
    path = job_builder.progress_path(str(tmp_path), PID, "verify")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("not json\n" + json.dumps(line) + "\n")


def test_nothing_configured_means_nothing_runs():
    reboot_hold.configure(None)
    assert reboot_hold.active_jobs() == []
    assert reboot_hold.view() is None


def test_a_running_job_is_described_with_how_far_it_got(hold, tmp_path):
    _progress(tmp_path, {"phase": "restoring", "paths": 321022,
                         "read_bytes": 47, "total_bytes": 123})  # fmt: skip
    jobs = reboot_hold.active_jobs()
    assert [j["action"] for j in jobs] == ["verify"]
    described = reboot_hold.describe(jobs[0])
    assert described["percent"] == 38
    assert described["started_at"] == "2026-12-19T16:04:34Z"
    hold["on"] = False
    assert reboot_hold.active_jobs() == []


def test_percent_needs_a_total_the_count_is_within():
    assert reboot_hold._percent(None) is None
    assert reboot_hold._percent({"read_bytes": 5, "total_bytes": None}) is None
    assert reboot_hold._percent({"read_bytes": 9, "total_bytes": 5}) is None
    assert reboot_hold._percent({"read_bytes": 5, "total_bytes": 10}) == 50


def test_record_kinds(monkeypatch):
    monkeypatch.setattr(reboot_hold.windows_backup, "process_running",
                        lambda pid, created: pid == 7)  # fmt: skip
    assert reboot_hold.record_active({"process": True, "pid": 7, "created": 1.0})
    monkeypatch.setattr(reboot_hold, "_unit_active", lambda unit: unit == "u")
    assert reboot_hold.record_active({"unit": "u"})
    assert not reboot_hold.record_active({})


def test_unit_active_reads_systemctl(monkeypatch):
    done = MagicMock(stdout="active\n")
    monkeypatch.setattr(reboot_hold.subprocess, "run", lambda *a, **k: done)
    assert reboot_hold._unit_active("restate-job@x.service")

    def boom(*_a, **_k):
        raise OSError("no systemctl")

    monkeypatch.setattr(reboot_hold.subprocess, "run", boom)
    assert not reboot_hold._unit_active("restate-job@x.service")


@pytest.mark.asyncio
async def test_a_reboot_waits_then_goes_ahead(hold, tmp_path):
    reboot = AsyncMock(return_value={"success": True})
    waiting = reboot_hold.defer_reboot(reboot)
    assert waiting["kind"] == "reboot" and waiting["job"]["action"] == "verify"
    deferral = tmp_path / "backup" / reboot_hold.DEFERRAL_FILE
    assert deferral.exists()
    # A second request joins the first.
    assert reboot_hold.defer_reboot(reboot)["kind"] == "reboot"
    await asyncio.sleep(0.05)
    reboot.assert_not_awaited()
    hold["on"] = False
    await asyncio.wait_for(reboot_hold._state["task"], 2)
    reboot.assert_awaited_once()
    assert not deferral.exists()
    assert reboot_hold.view() is None


@pytest.mark.asyncio
async def test_nothing_running_means_no_deferral(hold):
    hold["on"] = False
    assert reboot_hold.defer_reboot(AsyncMock()) is None


@pytest.mark.asyncio
async def test_reboot_now_anyway_ends_the_wait(hold):
    reboot = AsyncMock(return_value={"success": False, "error": "unsafe"})
    reboot_hold.defer_reboot(reboot)
    assert reboot_hold.release() is True
    await asyncio.wait_for(reboot_hold._state["task"], 2)
    reboot.assert_awaited_once()
    assert reboot_hold.release() is False  # nothing waits now


@pytest.mark.asyncio
async def test_the_wait_is_bounded(hold):
    reboot = AsyncMock(return_value={"success": True})
    reboot_hold.defer_reboot(reboot, since=time.time() - 10, deadline=time.time() - 1)
    await asyncio.wait_for(reboot_hold._state["task"], 2)
    reboot.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_release_upgrade_waits_and_the_heartbeat_says_so(hold):
    seen = []

    async def watch():
        await asyncio.sleep(0.03)
        seen.append(reboot_hold.view())
        hold["on"] = False

    watcher = asyncio.ensure_future(watch())
    assert await reboot_hold.wait_until_idle(reboot_hold.RELEASE_UPGRADE) is True
    await watcher
    assert seen[0]["kind"] == "release_upgrade" and seen[0]["jobs"] == 1
    assert await reboot_hold.wait_until_idle(reboot_hold.RELEASE_UPGRADE) is False


def test_an_update_that_restarts_waits_on_its_thread(hold):
    calls = []

    def sleep(_seconds):
        calls.append(1)
        hold["on"] = False

    assert reboot_hold.wait_until_idle_sync(reboot_hold.OS_UPGRADE, sleep) is True
    assert calls == [1]
    assert reboot_hold.wait_until_idle_sync(reboot_hold.OS_UPGRADE, sleep) is False


@pytest.mark.asyncio
async def test_resume_after_an_agent_restart(hold, tmp_path, monkeypatch):
    deferral = tmp_path / "backup" / reboot_hold.DEFERRAL_FILE
    reboot = AsyncMock(return_value={"success": True})
    reboot_hold.resume(reboot)  # nothing saved
    assert reboot_hold.deferred_reboot() is None

    # The host rebooted since: that reboot happened.
    deferral.write_text(json.dumps({"since": 5.0, "deadline": 9e12}))
    monkeypatch.setattr(reboot_hold, "_booted_after", lambda when: True)
    reboot_hold.resume(reboot)
    assert not deferral.exists() and reboot_hold.deferred_reboot() is None

    # Still waiting: the deferral carries on.
    monkeypatch.setattr(reboot_hold, "_booted_after", lambda when: False)
    deferral.write_text(json.dumps({"since": 5.0, "deadline": 9e12}))
    reboot_hold.resume(reboot)
    assert reboot_hold.deferred_reboot()["since"] == 5.0
    hold["on"] = False
    await asyncio.wait_for(reboot_hold._state["task"], 2)
    reboot.assert_awaited_once()


@pytest.mark.asyncio
async def test_resume_with_nothing_running_reboots(hold, tmp_path, monkeypatch):
    deferral = tmp_path / "backup" / reboot_hold.DEFERRAL_FILE
    monkeypatch.setattr(reboot_hold, "_booted_after", lambda when: False)
    deferral.write_text(json.dumps({"since": 5.0, "deadline": 9e12}))
    hold["on"] = False
    reboot = AsyncMock(return_value={"success": True})
    reboot_hold.resume(reboot)
    await asyncio.wait_for(reboot_hold._state["task"], 2)
    reboot.assert_awaited_once()
    assert not deferral.exists()
    deferral.write_text(json.dumps({"since": "x"}))
    reboot_hold.resume(reboot)
    assert not deferral.exists()


def test_booted_after_reads_psutil():
    assert reboot_hold._booted_after(0.0) is True
    assert reboot_hold._booted_after(time.time() + 3600) is False


def test_a_forced_reboot_takes_the_express_lane():
    forced = {"data": {"command_type": "reboot_system", "parameters": {"force": True}}}
    plain = {"data": {"command_type": "reboot_system", "parameters": {}}}
    assert mhq.is_express(forced) is True
    assert mhq.is_express(plain) is False


@pytest.mark.asyncio
async def test_system_control_defers_and_forces(hold):
    from src.sysmanage_agent.operations.system_control import SystemControl

    control = SystemControl(MagicMock())
    with patch.object(
        control, "_reboot_now", AsyncMock(return_value={"success": True})
    ) as now:
        answer = await control.reboot_system({})
        assert answer["deferred"] is True
        assert answer["waiting_for"]["action"] == "verify"
        now.assert_not_awaited()
        # "Reboot now anyway": the waiting reboot goes ahead.
        forced = await control.reboot_system({"force": True})
        assert forced["success"] is True and "deferred" not in forced
        await asyncio.wait_for(reboot_hold._state["task"], 2)
        now.assert_awaited_once()
        # Forced with nothing waiting: straight to the reboot.
        await control.reboot_system({"force": True})
        assert now.await_count == 2
        hold["on"] = False
        await control.reboot_system()
        assert now.await_count == 3


def test_the_heartbeat_carries_the_deferral(hold, monkeypatch):
    monkeypatch.setattr(reboot_hold, "view", lambda: {"kind": "reboot"})
    handler = MagicMock()
    handler.queue_manager.dequeue_messages.return_value = []
    activity = mhq.MessageHandlerQueueMixin.activity(handler)
    assert activity["reboot_deferred"] == {"kind": "reboot"}
    monkeypatch.setattr(reboot_hold, "view", lambda: None)
    assert "reboot_deferred" not in mhq.MessageHandlerQueueMixin.activity(handler)


def test_a_deferral_file_that_cannot_be_written_is_logged(hold, monkeypatch):
    def boom(*_a, **_k):
        raise OSError("read-only")

    monkeypatch.setattr(reboot_hold.os, "makedirs", boom)
    reboot_hold._save_deferral({"since": 1})  # logged, not raised
    path = reboot_hold._backup_path(reboot_hold.DEFERRAL_FILE)
    reboot_hold.configure(os.path.join(path, "not-a-dir"))
    reboot_hold._save_deferral(None)  # nothing there: nothing to remove
