# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The host's own mount namespace, as the agent's privileged steps need it.

Where systemd runs, the agent's unit has PrivateTmp/ProtectHome, which give
it a private mount namespace, and sudo inherits it.  What it reads of the
host's mounts comes from the HOST's mount table (``/proc/1/mountinfo``), and
what must act on the host as a whole runs in the host's namespace.

(A backed-up host once mounted its repository over NFS here; that transport
is gone (28.10) -- a host reaches its repository through restate-proxy alone
and mounts nothing.)
"""

import os
from typing import List

# The host's mount table: what restate's unit sees.  PID 1's, readable
# without privileges; the agent's own (/proc/self) is only the fallback when
# it is not (a container or a hardened /proc).
HOST_MOUNTINFO = "/proc/1/mountinfo"
SELF_MOUNTINFO = "/proc/self/mountinfo"


# Linux with systemd: the agent's unit (PrivateTmp/ProtectHome) gives it a
# private mount namespace, and sudo inherits it.  What must act on the host
# as a whole runs in the host's (PID 1's) namespace instead: Prepare's ZFS
# create (a dataset mounted for the agent alone is not where restate-proxy,
# in the host's namespace, looks -- production, nas, 2026-10-27 and -29),
# and Equip's package installs (add-apt-repository could not write
# /root/.launchpadlib, read-only there -- production, milsurpmonitor,
# 2026-10-30).  Mounts made there propagate back into the agent's.
HOST_NAMESPACE = ("nsenter", "--mount=/proc/1/ns/mnt", "--")


def in_host_namespace(argv: List[str], system: str, systemd: bool) -> List[str]:
    """``argv`` run in the host's mount namespace where the agent has its own
    (Linux under systemd); unchanged elsewhere."""
    return [*HOST_NAMESPACE, *argv] if system == "Linux" and systemd else list(argv)


def systemd_running(isdir=os.path.isdir) -> bool:
    """systemd is PID 1 (sd_booted's test)."""
    return isdir("/run/systemd/system")
