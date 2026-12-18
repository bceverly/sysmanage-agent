# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Bounds on a shell command the agent runs (ROADMAP 28.2).

``execute_shell_command`` takes its timeout and working directory from the
server (``execute_shell``, command-sequence steps) and used to read the
whole output into memory.  Here:

* the timeout is a number of seconds from 1 up to a day (a release upgrade,
  the longest the agent's own code asks for, is 6 hours); anything else,
  including a string that is not a number, is refused before the shell
  starts;
* a working directory is an absolute path to an existing directory (the
  shell can ``cd`` anywhere, so this is a sanity check, not a jail);
* stdout and stderr are each kept up to 16 MiB; the rest is read and
  dropped so the child never blocks on a full pipe, and the result says
  the output was cut.
"""

import asyncio
import os
from typing import Any, Optional, Tuple

from src.i18n import _

DEFAULT_TIMEOUT = 300
MAX_TIMEOUT = 24 * 60 * 60
MAX_OUTPUT = 16 * 1024 * 1024
_CHUNK = 65536


def timeout_seconds(value: Any) -> Optional[float]:
    """The timeout to use, or None when ``value`` is not an allowed one."""
    if value is None:
        return DEFAULT_TIMEOUT
    if isinstance(value, bool):
        return None
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return None
    if not 0 < seconds <= MAX_TIMEOUT:  # also false for NaN
        return None
    return seconds


def working_dir_refusal(value: Any) -> Optional[str]:
    """Why ``value`` is not a usable working directory, or None."""
    if value in (None, ""):
        return None
    if not isinstance(value, str) or "\x00" in value or not os.path.isabs(value):
        return _("The working directory must be an absolute path")
    if not os.path.isdir(value):
        return _("The working directory does not exist")
    return None


async def _read_capped(stream, limit: int) -> Tuple[bytes, bool]:
    """Everything ``stream`` yields, keeping at most ``limit`` bytes."""
    if stream is None:
        return b"", False
    kept = bytearray()
    cut = False
    while True:
        chunk = await stream.read(_CHUNK)
        if not chunk:
            return bytes(kept), cut
        room = limit - len(kept)
        if len(chunk) > room:
            cut = True
            chunk = chunk[: max(room, 0)]
        kept.extend(chunk)


async def communicate_capped(
    process, limit: Optional[int] = None
) -> Tuple[bytes, bytes, bool]:
    """``process.communicate()`` with each stream capped at ``limit`` bytes
    (MAX_OUTPUT by default); the third value says whether either was cut."""
    limit = MAX_OUTPUT if limit is None else limit
    (stdout, out_cut), (stderr, err_cut) = await asyncio.gather(
        _read_capped(process.stdout, limit), _read_capped(process.stderr, limit)
    )
    await process.wait()
    return stdout, stderr, out_cut or err_cut
