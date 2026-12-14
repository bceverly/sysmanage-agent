# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Hardware-event sources read from the system's own logs (ROADMAP 28.16 C17).

``hardware_events`` had live sources for Linux (as root), FreeBSD and
Windows only.  These add the rest:

* Linux, unprivileged -- the kernel's messages through ``journalctl -k -f``:
  ``/dev/kmsg`` is closed to a non-root user where ``kernel.dmesg_restrict``
  is set (Debian, Ubuntu, Arch), while the journal is readable by the
  ``systemd-journal`` group the packaged unit now puts the agent in
* macOS -- ``log stream`` of the kernel's messages (the .pkg agent is root)
* OpenBSD and NetBSD -- the kernel's lines in ``/var/log/messages``,
  followed across a rotation

plus :func:`describe`, the line the hardware health report carries about
which live source this host has, or why it has none.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # nosec B404
from typing import Callable, Iterator, List, Optional, Tuple

from src.i18n import _

Evidence = dict

STORAGE = "storage"
THERMAL = "thermal"
MEMORY = "memory"

# Kernel lines on the BSDs (wd/sd/ld/nvme/ahci drivers, softraid, RAIDframe,
# acpitz) and on macOS (IOKit storage, APFS, thermal pressure).
_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    (
        STORAGE,
        re.compile(
            r"\b(wd|sd|ld|cd|dk|nvme|ahci|ata|scsibus|mpii|mfii|ciss)\d+[a-p]?: "
            r".*(error|timeout|timed out|reset|failed|uncorrectable|retrying)"
            r"|softraid\d+: .*(offline|failed|degraded|rebuild)"
            r"|raid\d+: .*([Ff]ailed|[Ff]ailing|[Dd]egraded|component .* dead)"
            r"|I/O error|disk\d+s?\d*: .*(I/O error|media error|failed)"
            r"|apfs.*(corrupt|I/O error|failed to read)"
            r"|IOAHCIBlockStorage.*error|IONVMeController.*(timeout|error|reset)",
            re.I,
        ),
    ),
    (
        THERMAL,
        re.compile(
            r"(acpitz|acpithinkpad|cpu)\d*: .*(critical temperature|shutting down|"
            r"overheat)|[Tt]hermal(Pressure)?.*(critical|heavy|trapping|shutdown)"
            r"|CPU_Speed_Limit.*\b([1-6]?\d)\b",
        ),
    ),
    (
        MEMORY,
        re.compile(r"[Mm]achine [Cc]heck|\bmce\d*: |ECC (error|corrected)|EDAC"),
    ),
)

# The syslog tags of kernel lines: OpenBSD "/bsd:", NetBSD "/netbsd:" or
# "netbsd:", and "kernel:" from either.
_KERNEL_TAG = re.compile(r"\s(/bsd|/netbsd|netbsd|kernel)(\[\d+\])?: ")

MESSAGES = "/var/log/messages"


def classify_line(line: str) -> Optional[str]:
    """The hardware category of one kernel line, or None."""
    for category, pattern in _PATTERNS:
        if pattern.search(line):
            return category
    return None


def classify_syslog_line(line: str) -> Optional[str]:
    """A kernel line of /var/log/messages that is a hardware problem (other
    programs' lines are never classified: a user's "I/O error" is not a
    disk failing)."""
    match = _KERNEL_TAG.search(line)
    if not match:
        return None
    return classify_line(line[match.end() :])


def _evidence(source: str, category: str, text: str) -> Evidence:
    return {"source": source, "category": category, "text": text[:500]}


def journal_kernel_command() -> List[str]:
    """New kernel messages from the journal, as JSON."""
    return ["journalctl", "-k", "-f", "-n", "0", "-o", "json", "-q"]


def macos_log_command() -> List[str]:
    """The kernel's messages from now on, one JSON object per line."""
    return [
        "/usr/bin/log",
        "stream",
        "--style",
        "ndjson",
        "--level",
        "default",
        "--predicate",
        'process == "kernel"',
    ]


def _parse_macos_record(line: str) -> Optional[str]:
    try:
        record = json.loads(line)
    except ValueError:
        return None
    message = record.get("eventMessage") if isinstance(record, dict) else None
    return message.strip() if isinstance(message, str) else None


def _parse_journal_message(line: str) -> Optional[str]:
    try:
        record = json.loads(line)
    except ValueError:
        return None
    message = record.get("MESSAGE") if isinstance(record, dict) else None
    if isinstance(message, list):
        message = bytes(b & 0xFF for b in message if isinstance(b, int)).decode(
            "utf-8", errors="replace"
        )
    return message.strip() if isinstance(message, str) else None


def _process_lines(
    argv: List[str],
    stopped: Callable[[], bool],
    parse: Callable[[str], Optional[str]],
    source: Tuple[str, Callable[[str], Optional[str]]],
) -> Iterator[Evidence]:
    """Classified lines from a long-running reader (``source`` = name and
    classifier)."""
    # pylint: disable=import-outside-toplevel  # the pipe helpers live there
    from src.sysmanage_agent.collection.hardware_events import _end, _pipe_lines

    try:
        # pylint: disable-next=consider-using-with  # closed in _end()
        proc = subprocess.Popen(  # nosec B603 # fixed argv
            argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
    except FileNotFoundError:
        return
    try:
        for line in _pipe_lines(proc.stdout, stopped):
            message = parse(line)
            category = source[1](message) if message else None
            if category:
                yield _evidence(source[0], category, message)
        if not stopped():
            raise RuntimeError(f"{argv[0]} exited ({proc.wait(timeout=5)})")
    finally:
        _end(proc)


def _linux_category(message: str) -> Optional[str]:
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.hardware_events import classify_kernel_line

    return classify_kernel_line(message)


def linux_journal_kernel(
    stopped: Callable[[], bool], command: Optional[List[str]] = None
) -> Iterator[Evidence]:
    """Kernel hardware messages through the journal (unprivileged)."""
    yield from _process_lines(
        command or journal_kernel_command(),
        stopped,
        _parse_journal_message,
        ("kernel", _linux_category),
    )


def macos_log_stream(
    stopped: Callable[[], bool], command: Optional[List[str]] = None
) -> Iterator[Evidence]:
    """Kernel hardware messages from the unified log (macOS, root)."""
    yield from _process_lines(
        command or macos_log_command(),
        stopped,
        _parse_macos_record,
        ("log", classify_line),
    )


def _read_new(handle, stopped: Callable[[], bool]) -> Iterator[str]:
    while not stopped():
        line = handle.readline()
        if not line:
            return
        yield line.rstrip("\n")


def _open_log(path: str):
    """The log, held open across reads (closed by bsd_syslog)."""
    # pylint: disable-next=consider-using-with
    return open(path, "r", encoding="utf-8", errors="replace")


def _rotated(path: str, inode: int) -> bool:
    try:
        return os.stat(path).st_ino != inode
    except OSError:
        return False


def bsd_syslog(
    stopped: Callable[[], bool], path: str = MESSAGES, interval: float = 2.0
) -> Iterator[Evidence]:
    """Kernel hardware lines appended to /var/log/messages from now on,
    reopened when newsyslog rotates it.  Unreadable: PermissionError, which
    the loop reports once."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.hardware_events import _sleep

    handle = _open_log(path)
    try:
        handle.seek(0, os.SEEK_END)
        inode = os.fstat(handle.fileno()).st_ino
        while not stopped():
            for line in _read_new(handle, stopped):
                category = classify_syslog_line(line)
                if category:
                    yield _evidence("syslog", category, line)
            if _rotated(path, inode):
                handle.close()
                handle = _open_log(path)
                inode = os.fstat(handle.fileno()).st_ino
                continue
            _sleep(interval, stopped)
    finally:
        handle.close()


def describe(
    system: str, root: bool, readable: Callable[[str], bool] = os.path.exists
) -> Tuple[Optional[str], str]:
    """``(source name, detail)`` for this host's live hardware events, or
    ``(None, why there is none)`` -- the line the health report carries."""
    if system == "Linux":
        if root:
            return "kernel", _("kernel log and storage daemons' journal")
        return "journal", _("kernel messages and storage daemons from the journal")
    named = {
        "FreeBSD": ("devd", _("devd events")),
        "Windows": ("eventlog", _("Windows System event log")),
        "Darwin": ("log", _("macOS unified log (kernel)")),
    }
    if system in named:
        return named[system]
    if system in ("OpenBSD", "NetBSD"):
        if readable(MESSAGES):
            return "syslog", _("kernel lines in /var/log/messages")
        return None, _("/var/log/messages is not there to follow")
    return None, _("no live hardware-event source on %s") % system
