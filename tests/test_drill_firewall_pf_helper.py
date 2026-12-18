# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The BSD restore drill helper (installer/common/drill-firewall-pf, server
ROADMAP 27.2): bhyve on FreeBSD and vmm on OpenBSD get a drill network of
their own and a pf anchor whose allow-list is all the VM may reach.  Run in
its print mode (not root), naming the platform: nothing is made or loaded."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "installer" / "common" / "drill-firewall-pf"
DRILL = "ab" * 16

pytestmark = pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="POSIX, not root (print mode)"
)


def _run(platform, *args):
    env = dict(os.environ, SYSMANAGE_DRILL_FIREWALL_PRINT="1",
               SYSMANAGE_DRILL_FIREWALL_PLATFORM=platform)  # fmt: skip
    return subprocess.run([sys.executable, "-IS", str(HELPER), *args], capture_output=True,
                          text=True, env=env, check=False)  # fmt: skip


@pytest.mark.parametrize("platform,iface", [("freebsd", "smdabababababab"),
                                            ("openbsd", "vport847")])  # fmt: skip
def test_the_anchor_lets_the_drill_reach_its_allow_list_and_nothing_else(
    platform, iface
):
    out = _run(
        platform, "apply", DRILL, "8443=10.0.0.5", "80=91.189.91.81,2620:2d:4000:1::101"
    )
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert f"# pfctl -a sysmanage_drill/{DRILL} -f -" in text
    assert "table <t80_4> persist { 91.189.91.81 }" in text
    assert "table <t80_6> persist { 2620:2d:4000:1::101 }" in text
    assert f"pass in quick on {iface} inet proto tcp to <t8443_4> port 8443" in text
    assert f"pass in quick on {iface} inet6 proto tcp to <t80_6> port 80" in text
    # Everything else in is blocked (the hypervisor and the LAN), nothing opens one to it.
    assert text.index(f"block in quick on {iface} all") > text.index(
        "<t8443_6> port 8443"
    )
    assert f"block out quick on {iface} all" in text
    passes = re.findall(rf"^pass in quick on {iface} .*$", text, re.M)
    assert all(("port 67" in p or "547" in p or "icmp6" in p or "port 53" in p
                or "<t" in p) for p in passes)  # fmt: skip
    # Its own network, IPv4 and IPv6, with DHCP / RA / DNS of its own.
    assert "10.231.171.1/24" in text and "fdab:abab:abab::1/64" in text
    assert f"interface={iface}" in text and "enable-ra" in text
    # The rules load before dnsmasq answers anything on the network.
    assert text.index("# pfctl -a") < text.index("interface=")


def test_freebsd_nats_with_its_nat_rule_and_openbsd_with_nat_to():
    freebsd = _run("freebsd", "apply", DRILL, "443=10.0.0.2").stdout
    openbsd = _run("openbsd", "apply", DRILL, "443=10.0.0.2").stdout
    assert "nat on em0 inet from 10.231.171.0/24 to any -> (em0)" in freebsd
    assert "# ifconfig bridge create name smdabababababab" in freebsd
    assert (
        "pass out quick on em0 inet from 10.231.171.0/24 to any nat-to (em0)" in openbsd
    )
    assert "# ifconfig veb847 add vport847 up" in openbsd


def test_more_addresses_go_into_the_tables_and_remove_flushes_the_anchor():
    added = _run("freebsd", "add", DRILL, "80=91.189.91.83").stdout
    assert f"# pfctl -a sysmanage_drill/{DRILL} -t t80_4 -T add 91.189.91.83" in added
    removed = _run("openbsd", "remove", DRILL).stdout
    assert f"# pfctl -a sysmanage_drill/{DRILL} -F all" in removed


@pytest.mark.parametrize("args", [
    ("apply", DRILL, "80=127.0.0.1"), ("apply", DRILL, "80=fe80::1"),
    ("apply", DRILL, "80=ff02::1"), ("apply", DRILL, "0=10.0.0.5"),
    ("apply", DRILL, "80=host.example"), ("apply", DRILL, "80=10.0.0.5;x"),
    ("apply", "xyz", "80=10.0.0.5"), ("apply", DRILL), ("remove",), ("flush",),
    # 28.2: "$" let a final newline into every rule and set name.
    ("apply", DRILL + "\n", "80=10.0.0.5"), ("apply", DRILL, "80=10.0.0.5\n"),
])  # fmt: skip
def test_anything_else_is_refused(args):
    out = _run("freebsd", *args)
    assert out.returncode != 0 and "sysmanage-drill-firewall:" in out.stderr
    assert "pfctl" not in out.stdout


def test_only_the_bsds():
    out = _run("linux", "apply", DRILL, "80=10.0.0.5")
    assert out.returncode != 0 and "FreeBSD and OpenBSD" in out.stderr


def test_the_bsds_grant_only_the_helper_for_drills():
    sudoers = (ROOT / "installer" / "freebsd" / "sysmanage-agent.sudoers").read_text()
    line = next(l for l in sudoers.splitlines() if "sysmanage-drill-firewall" in l
                and not l.startswith("#"))  # fmt: skip
    assert "^(apply|add) [0-9a-f]{32}" in line and "^remove [0-9a-f]{32}$" in line
    assert "pfctl" not in line and "/sh" not in line
    doas = (
        ROOT / "installer" / "openbsd" / "files" / "sysmanage_agent.doas"
    ).read_text()
    assert (
        "permit nopass _sysmanage as root cmd /usr/local/sbin/sysmanage-drill-firewall"
        in doas
    )
