# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 parity, hardware: FreeBSD and NetBSD health reads through
sudo (C15 / C16) and live hardware events on unprivileged Linux, macOS,
OpenBSD and NetBSD (C17)."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import hardware_events as he
from src.sysmanage_agent.collection import hardware_events_logs as logs
from src.sysmanage_agent.collection import hardware_health_privilege as priv
from src.sysmanage_agent.communication.hardware_event_loop import HardwareEventLoop
from src.sysmanage_agent.core import agent_privileges as ap
from tests.sudoers_rules import allows

TOOLS = {
    "smartctl": "/usr/local/sbin/smartctl",
    "nvmecontrol": "/sbin/nvmecontrol",
    "bioctl": "/sbin/bioctl",
    "raidctl": "/sbin/raidctl",
}


def _escalating(system):
    seen = []

    def plain(argv):
        seen.append(list(argv))
        return 0, "{}"

    with patch.object(priv, "_tool", side_effect=lambda name: TOOLS.get(name, name)):
        run = priv.privileged_runner(plain, root=False, system=system)
        yield run, seen


@pytest.fixture(name="sudo_here")
def _sudo_here():
    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch(
        "src.sysmanage_agent.core.agent_privileges.shutil.which",
        return_value="/usr/local/bin/sudo",
    ):
        yield


# --- C15 / C16 -------------------------------------------------------------------


@pytest.mark.parametrize(
    "system,argv,family",
    [
        ("FreeBSD", ["nvmecontrol", "logpage", "-p", "2", "nvme0"], "freebsd"),
        ("FreeBSD", ["smartctl", "-j", "-H", "-A", "/dev/ada0"], "freebsd"),
        (
            "FreeBSD",
            ["smartctl", "-d", "sntjmicron", "-j", "-H", "-A", "/dev/da1"],
            "freebsd",
        ),
        ("NetBSD", ["bioctl", "mfi0", "show"], "netbsd"),
        ("NetBSD", ["raidctl", "-s", "raid0"], "netbsd"),
    ],
)
def test_bsd_health_reads_go_through_sudo_and_match_a_rule(
    sudo_here, system, argv, family
):
    del sudo_here
    for run, seen in _escalating(system):
        run(argv)
        elevated = seen[0]
        assert elevated[:2] == ["sudo", "-n"]
        assert elevated[2] == TOOLS[argv[0]]
        assert allows(family, elevated[2:]), elevated


@pytest.mark.parametrize(
    "system,argv",
    [
        ("FreeBSD", ["nvmecontrol", "devlist"]),
        ("FreeBSD", ["smartctl", "--version"]),
        ("FreeBSD", ["geom", "disk", "list"]),
        ("NetBSD", ["envstat", "-x"]),
    ],
)
def test_reads_that_need_no_root_stay_plain(sudo_here, system, argv):
    del sudo_here
    for run, seen in _escalating(system):
        run(argv)
        assert seen == [argv]


def test_a_refused_sudo_falls_back_to_the_plain_read(sudo_here):
    del sudo_here
    calls = []

    def plain(argv):
        calls.append(list(argv))
        if argv[0] == "sudo":
            return 1, "sudo: a password is required"
        return 0, "ok"

    with patch.object(priv, "_tool", side_effect=lambda name: TOOLS.get(name, name)):
        run = priv.privileged_runner(plain, root=False, system="NetBSD")
        assert run(["raidctl", "-s", "raid0"]) == (0, "ok")
    assert calls[-1] == ["raidctl", "-s", "raid0"]


def test_the_sudoers_rules_refuse_a_changing_argument():
    assert not allows("freebsd", ["/usr/local/sbin/smartctl", "-s", "off", "/dev/ada0"])
    assert not allows(
        "freebsd",
        ["/usr/local/sbin/smartctl", "-j", "-H", "-A", "/dev/ada0", "-s", "off"],
    )
    assert not allows("netbsd", ["/sbin/raidctl", "-F", "wd1", "raid0"])
    assert not allows("netbsd", ["/sbin/bioctl", "-R", "wd1", "mfi0"])


def test_the_health_report_names_its_event_source():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection import hardware_health

    with patch.object(hardware_health, "_run", return_value=(-1, "")):
        report = hardware_health.collect_hardware_health(
            system="NetBSD", run=lambda a: (-1, "")
        )
    names = {source["name"]: source for source in report["sources"]}
    assert "hardware_events" in names


def test_describe_says_why_there_is_no_source():
    assert logs.describe("Linux", False)[0] == "journal"
    assert logs.describe("Linux", True)[0] == "kernel"
    assert logs.describe("Darwin", True)[0] == "log"
    assert logs.describe("OpenBSD", True, lambda _p: True)[0] == "syslog"
    name, detail = logs.describe("NetBSD", False, lambda _p: False)
    assert name is None and "/var/log/messages" in detail
    assert logs.describe("SunOS", True)[0] is None


# --- C17: classification ------------------------------------------------------------


@pytest.mark.parametrize(
    "line,category",
    [
        (
            "Dec 13 10:00:01 t480 /bsd: wd0d: uncorrectable data error reading fsbn 1234",
            "storage",
        ),
        (
            "Dec 13 10:00:01 t480 /bsd: softraid0: sd2 is offline, will not be brought online",
            "storage",
        ),
        (
            "Dec 13 10:00:01 nb /netbsd: [ 12.3] raid0: Component /dev/wd1a being failed",
            "storage",
        ),
        ("Dec 13 10:00:01 nb netbsd: ld0: error reading fsbn 99", "storage"),
        (
            "Dec 13 10:00:01 t480 /bsd: acpitz0: critical temperature exceeded 105C, shutting down",
            "thermal",
        ),
        ("Dec 13 10:00:01 t480 /bsd: mce0: machine check", "memory"),
        ("Dec 13 10:00:01 t480 sshd[42]: I/O error from user", None),
        ("Dec 13 10:00:01 t480 /bsd: wd0 at pciide0 channel 0 drive 0", None),
    ],
)
def test_syslog_kernel_lines_are_classified(line, category):
    assert logs.classify_syslog_line(line) == category


def test_macos_kernel_messages_are_classified():
    assert logs.classify_line("disk2s1: I/O error.") == "storage"
    assert logs.classify_line("IONVMeController::timeout occurred") == "storage"
    assert logs.classify_line("Thermal pressure state: heavy -> trapping") == "thermal"
    assert logs.classify_line("AppleKeyStore: operation succeeded") is None


# --- C17: readers ---------------------------------------------------------------------


def _until_exit(reader):
    """Events until the reader's process ends (which it reports as an error,
    so the loop says the source stopped)."""
    events = []
    with pytest.raises(RuntimeError, match="exited"):
        for event in reader:
            events.append(event)
    return events


def _stop_after(count):
    state = {"n": 0}

    def stopped():
        state["n"] += 1
        return state["n"] > count

    return stopped


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes")
def test_the_journal_kernel_reader_classifies_with_the_linux_patterns():
    lines = (
        '{"MESSAGE": "nvme0n1: I/O 12 QID 3 timeout, aborting"}\n'
        '{"MESSAGE": "usb 1-1: new high-speed USB device"}\n'
    )
    command = [sys.executable, "-c", f"import sys; sys.stdout.write({lines!r})"]
    events = _until_exit(logs.linux_journal_kernel(lambda: False, command))
    assert [e["category"] for e in events] == ["storage"]
    assert events[0]["source"] == "kernel"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes")
def test_the_macos_reader_reads_ndjson():
    lines = '{"eventMessage": "disk3: I/O error."}\nFiltering the log data\n'
    command = [sys.executable, "-c", f"import sys; sys.stdout.write({lines!r})"]
    events = _until_exit(logs.macos_log_stream(lambda: False, command))
    assert events == [
        {"source": "log", "category": "storage", "text": "disk3: I/O error."}
    ]


def test_a_missing_tool_ends_the_reader_quietly():
    assert not list(logs.macos_log_stream(lambda: False, ["/nonexistent/log"]))


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="rotation renames the log while the reader holds it open, which "
    "Windows refuses (the reader is BSD-only)",
)
def test_the_syslog_reader_follows_new_lines_and_a_rotation(tmp_path):
    path = tmp_path / "messages"
    path.write_text("Dec 13 09:00:00 h /bsd: wd0d: uncorrectable data error old\n")
    found = []
    stopped = _stop_after(40)

    def sleep(_seconds, _stopped):
        if len(found) == 0 and not path.with_suffix(".0").exists():
            with open(path, "a", encoding="utf-8") as out:
                out.write("Dec 13 10:00:00 h /bsd: sd0: medium error, retrying\n")
        elif len(found) == 1 and not path.with_suffix(".0").exists():
            os.replace(path, path.with_suffix(".0"))
            path.write_text(
                "Dec 13 11:00:00 h /bsd: acpitz0: critical temperature 99C\n"
            )

    with patch.object(he, "_sleep", sleep):
        for event in logs.bsd_syslog(stopped, str(path), interval=0):
            found.append(event)
            if len(found) == 2:
                break
    assert [e["category"] for e in found] == ["storage", "thermal"]
    assert "old" not in found[0]["text"]


def test_an_unreadable_log_raises_for_the_loop_to_report(tmp_path):
    with pytest.raises(OSError):
        next(logs.bsd_syslog(lambda: False, str(tmp_path / "missing")))


def test_the_loop_runs_a_log_source_without_privilege():
    sent = []

    async def send(evidence):
        sent.append(evidence)

    def reader(stopped):
        yield {"source": "syslog", "category": "storage", "text": "wd0: error"}
        while not stopped():
            pass

    loop = HardwareEventLoop(
        send, lambda: False, ("syslog", reader), debounce=0.01, min_gap=0
    )

    async def run_once():
        task = asyncio.ensure_future(loop.run())
        for _ in range(100):
            await asyncio.sleep(0.01)
            if sent:
                break
        task.cancel()

    asyncio.run(run_once())
    assert sent and sent[0][0]["text"] == "wd0: error"


def test_the_loop_still_needs_privilege_for_a_root_source():
    async def send(evidence):  # pragma: no cover - never called
        raise AssertionError(evidence)

    loop = HardwareEventLoop(send, lambda: False, ("kernel", lambda s: iter(())))
    asyncio.run(loop.run())


def test_unprivileged_linux_units_join_the_journal_group():
    for family in ("ubuntu", "centos", "opensuse", "arch"):
        text = Path(f"installer/{family}/sysmanage-agent.service").read_text(
            encoding="utf-8"
        )
        assert "SupplementaryGroups=systemd-journal" in text, family


def test_the_journal_kernel_command_asks_for_new_kernel_messages_only():
    assert logs.journal_kernel_command()[:4] == ["journalctl", "-k", "-f", "-n"]
    assert subprocess  # the readers spawn processes; nothing else here does
