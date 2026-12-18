# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The restore drill allow-list helper (installer/common/drill-firewall,
server ROADMAP 27.2): every argument is checked, both address families, and
the rules it builds let a drill's VM reach only its own destinations.  Run
in its print mode (not root): nothing is loaded."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

HELPER = (
    Path(__file__).resolve().parent.parent / "installer" / "common" / "drill-firewall"
)
DRILL = "a" * 32

pytestmark = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="POSIX, not root (print mode)"
)


def _run(*args):
    env = dict(os.environ, SYSMANAGE_DRILL_FIREWALL_PRINT="1")
    return subprocess.run([sys.executable, "-IS", str(HELPER), *args], capture_output=True,
                          text=True, env=env, check=False)  # fmt: skip


def test_each_port_gets_an_ipv4_and_an_ipv6_set_and_nothing_else_passes():
    out = _run(
        "apply", DRILL, "8443=10.0.0.5", "80=91.189.91.81,2620:2d:4000:1::101", "443="
    )
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert "table inet sysmanage_drill" in text
    assert 'iifname "smd*" drop' in text and 'oifname "smd*" drop' in text
    assert f"add set inet sysmanage_drill d{DRILL}_p80_6 {{ type ipv6_addr; }}" in text
    assert (
        f"add element inet sysmanage_drill d{DRILL}_p80_6 {{ 2620:2d:4000:1::101 }}"
        in text
    )
    assert f"add element inet sysmanage_drill d{DRILL}_p8443_4 {{ 10.0.0.5 }}" in text
    assert (
        f"ip6 daddr @d{DRILL}_p443_6 tcp dport 443 accept" in text
    )  # filled by dnsmasq
    assert f"add rule inet sysmanage_drill d_{DRILL} drop" in text
    assert (
        f'add element inet sysmanage_drill drills {{ "smd{DRILL[:12]}" : jump d_{DRILL} }}'
        in text
    )


def test_more_addresses_are_added_and_none_taken_away():
    out = _run("add", DRILL, "80=91.189.91.83,2620:2d:4000:1::102")
    assert out.returncode == 0, out.stderr
    assert "flush" not in out.stdout and "add element" in out.stdout


@pytest.mark.parametrize("args", [
    ("apply", DRILL, "80=127.0.0.1"), ("apply", DRILL, "80=::1"), ("apply", DRILL, "80=fe80::1"),
    ("apply", DRILL, "80=ff02::1"), ("apply", DRILL, "80=169.254.1.1"),
    ("apply", DRILL, "80=224.0.0.1"), ("apply", DRILL, "80=0.0.0.0"),
    ("apply", DRILL, "0=10.0.0.5"), ("apply", DRILL, "70000=10.0.0.5"),
    ("apply", DRILL, "80=host.example"), ("apply", DRILL, "80=10.0.0.5;x"),
    ("apply", "xyz", "80=10.0.0.5"), ("apply", DRILL), ("remove",), ("flush",),
    # 28.2: "$" let a final newline into every rule and set name.
    ("apply", DRILL + "\n", "80=10.0.0.5"), ("apply", DRILL, "80=10.0.0.5\n"),
    ("apply", DRILL, "80=10.0.0.5", "80=10.0.0.6"),
])  # fmt: skip
def test_anything_else_is_refused(args):
    out = _run(*args)
    assert out.returncode != 0 and "drill-firewall:" in out.stderr
    assert "table" not in out.stdout


def test_remove_needs_a_drill_id():
    assert _run("remove", DRILL).returncode == 0
