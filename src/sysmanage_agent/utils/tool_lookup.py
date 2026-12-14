# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``which <tool>`` that still answers where there is no ``which``.

The collectors asked ``which clamscan`` (and rkhunter, chkrootkit, mdatp,
ufw).  ``which`` is not in Arch's ``base`` nor in minimal Fedora/RHEL
images, and the packages do not depend on it, so there every scanner read
"not installed" (ROADMAP 28.16 C8).  Where ``which`` cannot be run the
answer comes from ``shutil.which`` instead, in the same shape.
"""

import shutil
import subprocess  # nosec B404 # fixed argv, no shell


def which_result(name: str, timeout: float = 5) -> subprocess.CompletedProcess:
    """``which name``'s result; built from ``shutil.which`` when there is
    no ``which`` program.  A timeout propagates as before."""
    try:
        return subprocess.run(  # nosec B603 B607
            ["which", name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        path = shutil.which(name)
        return subprocess.CompletedProcess(
            ["which", name],
            0 if path else 1,
            stdout=f"{path}\n" if path else "",
            stderr="",
        )
