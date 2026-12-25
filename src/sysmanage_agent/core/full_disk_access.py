# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Does the agent have Full Disk Access on this Mac?  (ROADMAP 28.17)

macOS gives a program Full Disk Access only when someone grants it (System
Settings, or an MDM's Privacy Preferences Policy Control profile), even to
root, and SIP keeps root from writing the TCC database.  Without it a backup
capture reads everything but the protected folders (Mail, Messages, Safari,
other users' Library data...) and ends "Incomplete" (macbookair, 2026-12-02:
"Files not read: 1574"), and the Notes export cannot open the Notes database.

So the capability report says whether the agent's interpreter has it: one
read-only ``open`` of a file only Full Disk Access may open (the system TCC
database), closed at once; never a write.  restate, started by the agent,
runs with the agent's grant: TCC asks about the responsible process.

``state``:

* ``granted``  -- the protected file opened;
* ``denied``   -- macOS refused with EPERM (TCC), the answer without the grant;
* ``unknown``  -- none of the files exists, or another error (EACCES: an agent
  that is not root cannot tell).

``program`` is the interpreter the grant must name (the real file behind the
venv's ``python3`` link: the signed, bundled Python since 28.17).
"""

import errno
import os
import platform
import sys
from typing import Callable, Dict, Optional, Sequence

GRANTED, DENIED, UNKNOWN = "granted", "denied", "unknown"
# Files only a program with Full Disk Access may open, root or not.
PROBE_PATHS = (
    "/Library/Application Support/com.apple.TCC/TCC.db",
    "/Library/Preferences/com.apple.TimeMachine.plist",
)


def probe(
    paths: Sequence[str] = PROBE_PATHS,
    opener: Callable[..., int] = os.open,
    closer: Callable[[int], None] = os.close,
) -> str:
    """``granted`` / ``denied`` / ``unknown`` from the first file that exists."""
    for path in paths:
        try:
            handle = opener(path, os.O_RDONLY)
        except FileNotFoundError:
            continue
        except PermissionError as error:
            return DENIED if error.errno == errno.EPERM else UNKNOWN
        except OSError:
            return UNKNOWN
        closer(handle)
        return GRANTED
    return UNKNOWN


def program(executable: Optional[str] = None) -> str:
    """The real interpreter file (what TCC sees), not the venv's link."""
    return os.path.realpath(executable or sys.executable)


def section(
    system: Optional[str] = None, prober: Callable[[], str] = probe
) -> Optional[Dict[str, str]]:
    """The capability report's ``full_disk_access`` block on macOS; None
    elsewhere (no such thing to grant)."""
    if (system or platform.system()) != "Darwin":
        return None
    return {"state": prober(), "program": program()}
