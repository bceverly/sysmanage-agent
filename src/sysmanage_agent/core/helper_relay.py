# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``run`` through OpenBSD's doas: the argv goes to the root helper on its
standard input (ROADMAP 28.3, Bryan's decision 2026-12-18).

doas holds a command to exact words or to none, so doas.conf cannot grant
``pkg_add <names>`` or ``rcctl <action> <service>`` without granting them
with ANY arguments (``pkg_add -D unsigned /tmp/evil.tgz``, ``rcctl set
<daemon> flags ...``).  Instead it grants ``sysmanage-agent-helper`` with no
arguments, and ``core.agent_privileges.elevate`` turns such an argv into::

    python3 -I .../helper_relay.py -- <argv>

which runs as the agent (it has no privilege of its own): it hands
``{"op": "run", "argv": [...]}`` to ``doas -n sysmanage-agent-helper`` on
standard input, and the helper runs the argv only when it has one of the
agent's own forms (installer/common/agent-helper-plan OPENBSD_RUN_SHAPES).
The program's output and exit status come back as they are, so a caller
sees what it would have seen from ``doas -n <argv>``.

Run with ``-I``: this file imports nothing from the agent.
"""

import json
import os
import subprocess  # nosec B404 # fixed argv: doas and the root-owned helper
import sys

# The helper's root-owned names (core.root_helper.HELPER_PATHS).
HELPER_PATHS = (
    "/usr/local/sbin/sysmanage-agent-helper",
    "/usr/sbin/sysmanage-agent-helper",
    "/usr/pkg/sbin/sysmanage-agent-helper",
)
DOAS = "/usr/bin/doas"


def request(argv):
    """The helper's request for ``argv``, as the bytes it reads."""
    return json.dumps({"op": "run", "argv": list(argv)}).encode("utf-8")


def main(argv, run=subprocess.run, exists=os.path.exists) -> int:
    words = argv[1:] if argv[:1] == ["--"] else argv
    helper = next((path for path in HELPER_PATHS if exists(path)), None)
    if not words or helper is None:
        print("helper_relay: no argv, or no sysmanage-agent-helper", file=sys.stderr)
        return 127
    done = run(  # nosec B603 # fixed argv; the request on standard input
        [DOAS if exists(DOAS) else "doas", "-n", helper],
        input=request(words),
        check=False,
    )
    return done.returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
