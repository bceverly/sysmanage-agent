# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Where restate's own files live: one place, per platform.

On Unix it is ``/etc/restate`` (job files in ``jobs.d``, keys, proxy tokens,
rules).  On Windows restate keeps the same tree under
``%ProgramData%\\restate`` -- its installer makes ``jobs.d`` there, open to
SYSTEM and Administrators only -- so the agent writes its files there, and a
path under ``/etc`` would be a directory on the system drive restate never
reads.
"""

import ntpath
import os
import platform
import posixpath
from typing import Mapping, Optional

UNIX_ROOT = "/etc/restate"
DEFAULT_PROGRAM_DATA = "C:\\ProgramData"


def program_data(environ: Optional[Mapping[str, str]] = None) -> str:
    """``%ProgramData%`` (``C:\\ProgramData`` when the variable is unset)."""
    env = os.environ if environ is None else environ
    return env.get("ProgramData") or DEFAULT_PROGRAM_DATA


def root(
    system: Optional[str] = None, environ: Optional[Mapping[str, str]] = None
) -> str:
    """restate's own directory on ``system`` (this one when not given)."""
    if (system or platform.system()) != "Windows":
        return UNIX_ROOT
    return ntpath.join(program_data(environ), "restate")


ROOT = root()


def etc(name: str, base: str = ROOT) -> str:
    """``name`` under restate's directory: ``/etc/restate/<name>`` on Unix."""
    if base == UNIX_ROOT:
        return posixpath.join(base, name)
    return ntpath.join(base, name)
