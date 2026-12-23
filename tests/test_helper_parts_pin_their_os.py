# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""A test that loads the helper's ``run`` part sets its ``SYSTEM`` itself.

The helper takes its run shapes from ``sys.platform``, so a fixture that does
not pin ``SYSTEM`` tests NetBSD's or OpenBSD's shapes when the suite runs in
those VMs, and Linux's everywhere else: 22 Linux-form tests failed only in the
NetBSD VM (2026-12-23), and only in some test orders.
"""

import re
from pathlib import Path

TESTS = Path(__file__).resolve().parent
LOADS_RUN = re.compile(r"""load_part\(["']run["']\)""")
PINS = re.compile(r"""\[["']SYSTEM["']\]\s*=|setitem\([^,]+,\s*["']SYSTEM["']""")


def test_every_run_part_fixture_pins_the_os():
    missing = []
    for path in sorted(TESTS.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for match in LOADS_RUN.finditer(text):
            window = text[match.end() : match.end() + 600]
            if not PINS.search(window):
                line = text.count("\n", 0, match.start()) + 1
                missing.append(f"{path.name}:{line}")
    assert not missing, (
        "These load the helper's run part without setting its SYSTEM, so they test the "
        "shapes of whatever OS runs the suite.  Right after load_part('run'), add: "
        "part['SYSTEM'] = 'linux'  (or the OS the test means): " + ", ".join(missing)
    )
