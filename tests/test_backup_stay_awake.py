# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No idle sleep while a restate run goes on (production 2026-12-08..11)."""

import os
import subprocess

from src.sysmanage_agent.backup import stay_awake


class _Recorder(stay_awake._Holder):  # pylint: disable=protected-access
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def start(self):
        self.calls.append("start")
        if self.fail:
            raise OSError("no")

    def stop(self):
        self.calls.append("stop")


def test_held_from_the_first_run_until_the_last_ends():
    holder = _Recorder()
    runs = stay_awake.StayAwake(holder)
    runs.acquire()
    runs.acquire()
    runs.release()
    assert holder.calls == ["start"]
    runs.release()
    runs.release()  # more releases than runs: harmless
    assert holder.calls == ["start", "stop"]
    runs.acquire()
    assert holder.calls == ["start", "stop", "start"]


def test_a_failing_holder_never_stops_a_run():
    runs = stay_awake.StayAwake(_Recorder(fail=True))
    runs.acquire()
    runs.release()


def test_only_desktop_platforms_hold_anything(monkeypatch):
    monkeypatch.setattr(os.path, "exists", lambda path: True)
    assert isinstance(stay_awake._holder_for("darwin"), stay_awake._Caffeinate)
    assert isinstance(stay_awake._holder_for("win32"), stay_awake._ExecutionState)
    assert stay_awake._holder_for("openbsd8") is None
    # Linux: only where systemd runs (a server idles too, harmlessly).
    monkeypatch.setattr(os.path, "isdir", lambda path: False)
    assert stay_awake._holder_for("linux") is None
    assert stay_awake.StayAwake(platform="linux")._holder is None


def test_systemd_linux_holds_an_idle_inhibitor(monkeypatch):
    """A GNOME/KDE laptop idle-suspends mid-run too (ROADMAP 28.16 D16)."""
    monkeypatch.setattr(os.path, "exists", lambda path: True)
    monkeypatch.setattr(os.path, "isdir", lambda path: True)
    holder = stay_awake._holder_for("linux")
    assert isinstance(holder, stay_awake._SystemdInhibit)
    argv = holder.argv()
    assert argv[:3] == ["/usr/bin/systemd-inhibit", "--what=idle", "--mode=block"]
    assert f"--pid={os.getpid()}" in argv  # ends with the agent


class _Proc:
    def __init__(self, hang=False):
        self.hang, self.events = hang, []

    def terminate(self):
        self.events.append("terminate")

    def wait(self, timeout):
        if self.hang:
            raise subprocess.TimeoutExpired("caffeinate", timeout)

    def kill(self):
        self.events.append("kill")


def test_macos_caffeinate_watches_the_agent_and_is_ended():
    seen = {}
    proc = _Proc()

    def popen(argv, **_kwargs):
        seen["argv"] = argv
        return proc

    holder = stay_awake._Caffeinate(popen=popen)
    holder.start()
    assert seen["argv"] == ["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())]
    holder.stop()
    holder.stop()
    assert proc.events == ["terminate"]
    hung = _Proc(hang=True)
    holder = stay_awake._Caffeinate(popen=lambda argv, **_k: hung)
    holder.start()
    holder.stop()
    assert hung.events == ["terminate", "kill"]


def test_windows_execution_state_is_set_and_cleared_on_its_thread():
    states = []
    holder = stay_awake._ExecutionState(set_state=states.append)
    holder.start()
    holder.stop()
    assert states == [
        stay_awake.ES_CONTINUOUS | stay_awake.ES_SYSTEM_REQUIRED,
        stay_awake.ES_CONTINUOUS,
    ]
