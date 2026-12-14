# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Keep the machine from idle-sleeping while a restate run goes on.

A laptop on battery that idle-sleeps in the middle of a run stalls it for
hours, and a run reading through restate-proxy loses its session (the lease
lapses while the machine sleeps): production, 2026-12-08..11, a macbookair
verification ran for three days and an x13s one failed the same way.  While
the agent watches at least one run it holds an idle-sleep assertion:

* macOS: ``caffeinate -i -w <agent pid>`` (ends with the agent, too);
* Windows: ``SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)``
  on a thread of its own (the state belongs to the thread that set it);
* Linux with systemd: ``systemd-inhibit --what=idle`` around a ``tail
  --pid=<agent pid>`` (ends with the agent, too) -- a GNOME or KDE laptop
  idle-suspends like any other (ROADMAP 28.16 D16);
* elsewhere nothing (the BSDs' apmd idle suspend is left documented).

Only IDLE sleep is held off: closing a lid or choosing Sleep still sleeps.
"""

import logging
import os
import subprocess  # nosec B404  # fixed argv, no shell
import sys
import threading
from typing import Any, List, Optional

from src.i18n import _

logger = logging.getLogger(__name__)

CAFFEINATE = "/usr/bin/caffeinate"
SYSTEMD_INHIBIT = "/usr/bin/systemd-inhibit"
SYSTEMD_RUNNING = "/run/systemd/system"
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


class _Holder:
    """One platform's assertion: ``start()`` takes it, ``stop()`` lets go."""

    def start(self) -> None:  # pragma: no cover - overridden
        """Take the assertion."""

    def stop(self) -> None:  # pragma: no cover - overridden
        """Let it go."""


class _Caffeinate(_Holder):
    def __init__(self, popen=subprocess.Popen):
        self._popen = popen
        self._proc: Optional[Any] = None

    def argv(self) -> List[str]:
        # -w: caffeinate also ends if the agent dies, so none is left behind.
        return [CAFFEINATE, "-i", "-w", str(os.getpid())]

    def start(self) -> None:
        argv = self.argv()
        # pylint: disable-next=consider-using-with  # lives until stop()
        self._proc = self._popen(  # nosec B603  # fixed argv, no shell
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


class _SystemdInhibit(_Caffeinate):
    """An idle inhibitor lock held by a process that ends with the agent."""

    def argv(self) -> List[str]:
        return [
            SYSTEMD_INHIBIT, "--what=idle", "--mode=block",
            "--who=sysmanage-agent", "--why=backup run",
            "tail", f"--pid={os.getpid()}", "-f", "/dev/null",
        ]  # fmt: skip


class _ExecutionState(_Holder):
    def __init__(self, set_state=None):
        self._set_state = set_state
        self._release = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _setter(self):
        if self._set_state is None:
            import ctypes  # pylint: disable=import-outside-toplevel

            return ctypes.windll.kernel32.SetThreadExecutionState
        return self._set_state

    def _hold(self) -> None:
        set_state = self._setter()
        set_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)
        self._release.wait()
        set_state(ES_CONTINUOUS)

    def start(self) -> None:
        self._release.clear()
        self._thread = threading.Thread(
            target=self._hold, name="backup-stay-awake", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        thread, self._thread = self._thread, None
        self._release.set()
        if thread is not None:
            thread.join(timeout=5)


def _holder_for(platform: str) -> Optional[_Holder]:
    if platform == "darwin":
        return _Caffeinate() if os.path.exists(CAFFEINATE) else None
    if platform == "win32":
        return _ExecutionState()
    if platform.startswith("linux"):
        running = os.path.isdir(SYSTEMD_RUNNING) and os.path.exists(SYSTEMD_INHIBIT)
        return _SystemdInhibit() if running else None
    return None


class StayAwake:
    """Counts the runs being watched; holds the assertion while any is."""

    def __init__(self, holder: Optional[_Holder] = None, platform: str = sys.platform):
        self._holder = holder if holder is not None else _holder_for(platform)
        self._count = 0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            self._count += 1
            if self._count != 1 or self._holder is None:
                return
            try:
                self._holder.start()
            except Exception as error:  # pylint: disable=broad-except
                # A run never waits on this: it only goes on without it.
                logger.warning(
                    _("Could not keep this machine awake for a backup run: %s"), error
                )

    def release(self) -> None:
        with self._lock:
            if self._count == 0:
                return
            self._count -= 1
            if self._count or self._holder is None:
                return
            try:
                self._holder.stop()
            except Exception as error:  # pylint: disable=broad-except
                logger.warning(_("Could not let this machine sleep again: %s"), error)


RUNS = StayAwake()
