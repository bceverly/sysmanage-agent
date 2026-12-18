# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Tests for the running-process collector (Phase 13.3)."""

# pylint: disable=redefined-outer-name,protected-access

from unittest.mock import Mock, patch

import psutil
import pytest

from src.sysmanage_agent.collection import process_collection
from src.sysmanage_agent.collection.process_collection import ProcessCollector


class _Ctx:
    """Minimal context manager standing in for ``proc.oneshot()``."""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _fake_proc(pid, name, *, cpu, mem=1.0, rss=1024, user="root"):
    """Build a Mock psutil.Process with the attributes the collector reads."""
    proc = Mock()
    proc.pid = pid
    proc.cpu_percent.return_value = cpu  # returned for both prime + read
    proc.oneshot.return_value = _Ctx()
    mem_info = Mock()
    mem_info.rss = rss
    proc.as_dict.return_value = {
        "pid": pid,
        "ppid": 1,
        "name": name,
        "username": user,
        "status": "running",
        "memory_percent": mem,
        "memory_info": mem_info,
        "cmdline": [name, "--flag"],
        "create_time": 1_700_000_000.0,
    }
    return proc


@pytest.fixture
def collector():
    """Return a ProcessCollector instance."""
    return ProcessCollector()


class TestCollectProcesses:
    """Tests for ProcessCollector.collect_processes."""

    def test_normalises_and_scales_cpu(self, collector):
        """A process row is normalized and CPU% is scaled by core count."""
        proc = _fake_proc(1234, "python3", cpu=80.0, mem=2.5, rss=2048)
        with patch.object(
            process_collection.psutil, "process_iter", return_value=[proc]
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=4
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, truncated = collector.collect_processes()

        assert truncated is False
        assert len(procs) == 1
        row = procs[0]
        assert row["pid"] == 1234
        assert row["name"] == "python3"
        assert row["cpu_percent"] == 20.0  # 80 / 4 cores
        assert row["memory_percent"] == 2.5
        assert row["memory_rss_bytes"] == 2048
        assert row["command_line"] == "python3 --flag"
        assert row["started_at"] is not None

    def test_sorted_by_cpu_desc(self, collector):
        """Processes are returned sorted by CPU% descending."""
        procs_in = [
            _fake_proc(1, "low", cpu=1.0),
            _fake_proc(2, "high", cpu=90.0),
            _fake_proc(3, "mid", cpu=50.0),
        ]
        with patch.object(
            process_collection.psutil, "process_iter", return_value=procs_in
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=1
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, _ = collector.collect_processes()
        assert [p["name"] for p in procs] == ["high", "mid", "low"]

    def test_truncation_flag_and_cap(self, collector, monkeypatch):
        """Snapshot is capped at MAX_PROCESSES and flags truncation."""
        monkeypatch.setattr(process_collection, "MAX_PROCESSES", 2)
        procs_in = [_fake_proc(i, f"p{i}", cpu=float(i)) for i in range(5)]
        with patch.object(
            process_collection.psutil, "process_iter", return_value=procs_in
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=1
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, truncated = collector.collect_processes()
        assert truncated is True
        assert len(procs) == 2  # capped

    def test_no_cap_returns_every_process(self, collector, monkeypatch):
        """``limit=None`` is what the FACT TABLE asks for.

        The operator snapshot is capped so a busy host does not flood the
        server, and inheriting that cap made the fact table report exactly
        1,000 processes as if they were all of them -- sorted by resource use,
        so the idle daemons a security pack asks about were dropped first.
        """
        monkeypatch.setattr(process_collection, "MAX_PROCESSES", 2)
        procs_in = [_fake_proc(i, f"p{i}", cpu=float(i)) for i in range(5)]
        with patch.object(
            process_collection.psutil, "process_iter", return_value=procs_in
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=1
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, truncated = collector.collect_processes(limit=None)
        assert len(procs) == 5
        assert truncated is False

    def test_the_default_cap_is_read_at_call_time(self, collector, monkeypatch):
        """Guards the sentinel.

        Writing the signature as ``limit=MAX_PROCESSES`` binds the value at
        IMPORT, so monkeypatching the module attribute stops working and the
        cap silently becomes unconfigurable. That broke
        test_truncation_flag_and_cap the moment the parameter was added.
        """
        monkeypatch.setattr(process_collection, "MAX_PROCESSES", 3)
        procs_in = [_fake_proc(i, f"p{i}", cpu=float(i)) for i in range(5)]
        with patch.object(
            process_collection.psutil, "process_iter", return_value=procs_in
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=1
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, truncated = collector.collect_processes()
        assert len(procs) == 3
        assert truncated is True

    def test_skips_vanished_process(self, collector):
        """A process that disappears mid-scan is skipped, not fatal."""
        good = _fake_proc(1, "ok", cpu=5.0)
        gone = Mock()
        gone.pid = 2
        gone.cpu_percent.side_effect = psutil.NoSuchProcess(2)
        with patch.object(
            process_collection.psutil, "process_iter", return_value=[good, gone]
        ), patch.object(
            process_collection.psutil, "cpu_count", return_value=1
        ), patch.object(
            process_collection.time, "sleep"
        ):
            procs, _ = collector.collect_processes()
        assert [p["pid"] for p in procs] == [1]


class TestKillProcess:
    """Tests for ProcessCollector.kill_process."""

    def test_terminate_success(self, collector):
        """Default kill sends SIGTERM (terminate)."""
        proc = Mock()
        proc.name.return_value = "python3"
        with patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(1234, expected_name="python3")
        assert result["success"] is True
        assert result["signal"] == "SIGTERM"
        proc.terminate.assert_called_once()
        proc.kill.assert_not_called()

    def test_force_uses_sigkill(self, collector):
        """force=True sends SIGKILL (kill)."""
        proc = Mock()
        proc.name.return_value = "python3"
        with patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(1234, force=True, expected_name="python3")
        assert result["success"] is True
        assert result["signal"] == "SIGKILL"
        proc.kill.assert_called_once()

    def test_no_such_process(self, collector):
        """Killing a non-existent PID fails cleanly."""
        with patch.object(
            process_collection.psutil,
            "Process",
            side_effect=psutil.NoSuchProcess(99),
        ):
            result = collector.kill_process(99)
        assert result["success"] is False

    def test_name_mismatch_refused(self, collector):
        """A PID whose live name differs from expected_name is not killed."""
        proc = Mock()
        proc.name.return_value = "sshd"  # not what the operator expected
        with patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(1234, expected_name="python3")
        assert result["success"] is False
        proc.terminate.assert_not_called()
        proc.kill.assert_not_called()

    def test_access_denied(self, collector):
        """An AccessDenied from psutil yields a failure result."""
        proc = Mock()
        proc.name.return_value = "root-proc"
        proc.terminate.side_effect = psutil.AccessDenied(1234)
        with patch.object(
            process_collection, "_signal_privileged", return_value=False
        ), patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(1234, expected_name="root-proc")
        assert result["success"] is False
        proc.terminate.assert_called_once()

    @pytest.mark.parametrize("pid", [0, 1, -1])
    def test_init_and_kernel_never_signaled(self, collector, pid):
        """PID 1 / 0 are refused before psutil is asked (ROADMAP 28.2)."""
        proc = Mock()
        proc.name.return_value = "init"
        with patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(pid)
        assert result["success"] is False
        proc.terminate.assert_not_called()
        proc.kill.assert_not_called()

    def test_agent_never_signals_itself(self, collector):
        """The agent's own PID is refused."""
        proc = Mock()
        proc.name.return_value = "python3"
        with patch.object(
            process_collection.os, "getpid", return_value=4321
        ), patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(4321, force=True, expected_name="python3")
        assert result["success"] is False
        proc.kill.assert_not_called()

    def test_windows_critical_process_refused(self, collector):
        """csrss.exe on Windows is never signaled (bugcheck)."""
        proc = Mock()
        proc.name.return_value = "csrss.exe"
        with patch.object(process_collection.os, "name", "nt"), patch.object(
            process_collection.psutil, "Process", return_value=proc
        ):
            result = collector.kill_process(612, expected_name="csrss.exe")
        assert result["success"] is False
        proc.terminate.assert_not_called()

    @pytest.mark.parametrize("expected", [None, "", "   ", 7])
    def test_a_kill_without_the_process_name_is_refused(self, collector, expected):
        """The name the operator saw is required (ROADMAP 28.2): without it
        nothing is signaled, so a recycled PID cannot be killed by mistake."""
        proc = Mock()
        proc.name.return_value = "python3"
        with patch.object(
            process_collection.psutil, "Process", return_value=proc
        ) as lookup:
            result = collector.kill_process(1234, expected_name=expected)
        assert result["success"] is False
        assert "name" in result["error"]
        lookup.assert_not_called()
        proc.terminate.assert_not_called()
        proc.kill.assert_not_called()

    def test_a_process_whose_name_cannot_be_read_is_not_signaled(self, collector):
        """The name cannot be confirmed, so the kill is refused."""
        proc = Mock()
        proc.name.side_effect = psutil.AccessDenied(1234)
        with patch.object(process_collection.psutil, "Process", return_value=proc):
            result = collector.kill_process(1234, expected_name="python3")
        assert result["success"] is False
        proc.terminate.assert_not_called()
        proc.kill.assert_not_called()
