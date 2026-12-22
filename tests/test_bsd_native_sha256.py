# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""NetBSD and OpenBSD have no sha256sum: the base sha256 instead (ROADMAP
28.3, Bryan's decision 2026-12-22: the OS's own tool, no pkgsrc).

* the restore drill's digest of a file the agent cannot read
  (core/sha256_tool, backup/drill_probe): ``/usr/bin/sha256 -q -- <path>``
  through sudo on NetBSD (exactly that form), ``sha256 -q -- <path>``
  through the root helper's ``run`` on OpenBSD (doas could grant
  /bin/sha256 only with any arguments, and ``sha256 -h <file>`` writes a
  file as root);
* a server plan's ``sudo sha256sum <iso>`` and ``sudo sha256sum -c --quiet
  <list>`` (air-gap ISO and catalog checks): the helper's plan_step runs the
  base sha256 in the equivalent forms (agent-helper-plan, native_step).

Both base tools were checked on OpenBSD 8.0 and NetBSD 10.1 lab VMs: they
read a GNU ``<hex>  <path>`` list and exit 1 on a mismatch, a missing file
or a list with no well-formed line.
"""

# pylint: disable=redefined-outer-name,unused-import  # pytest fixtures

import hashlib
import os

import pytest

from src.sysmanage_agent.backup import drill_probe
from src.sysmanage_agent.core import agent_privileges, sha256_tool
from src.sysmanage_agent.core.sudo_allowlist import tools_for
from tests.agent_run_policy import refusal, run_part
from tests.sudoers_policy import doas_allows, matching_rules, sudo_allows

POSIX = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
SECRET = "/etc/master.passwd"
HEX = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
ISO = "/var/lib/sysmanage-airgap/staging/run-1/disc-1.iso"
LIST = "/var/lib/sysmanage-airgap/staging/run-1.checks/security-catalog.sha256"

# ------------------------------------------------------------ the agent's argv


@pytest.mark.parametrize(
    "system,argv",
    [
        ("Linux", ["sha256sum", "--", SECRET]),
        ("FreeBSD", ["sha256sum", "--", SECRET]),
        ("NetBSD", ["/usr/bin/sha256", "-q", "--", SECRET]),
        ("OpenBSD", ["sha256", "-q", "--", SECRET]),
        ("Darwin", ["sha256sum", "--", SECRET]),
    ],
)
def test_each_os_gets_its_own_base_tool(system, argv):
    built, parse = sha256_tool.sha256_argv(SECRET, system)
    assert built == argv
    assert parse(f"{HEX}\n") == HEX


def test_the_parser_reads_every_output_form():
    parse = sha256_tool.first_word
    assert parse(f"{HEX}  /etc/master.passwd\n") == HEX  # GNU
    assert parse(f"{HEX.upper()}\n") == HEX  # -q
    assert parse(f"\\{HEX}  /etc/a\\\\b\n") == HEX  # GNU, an escaped name
    assert parse("") == "" and parse(None) == ""


def test_the_host_os_is_the_default(monkeypatch):
    monkeypatch.setattr(sha256_tool.platform, "system", lambda: "NetBSD")
    assert sha256_tool.sha256_argv("/x")[0][0] == "/usr/bin/sha256"


@pytest.mark.asyncio
@pytest.mark.parametrize("system", ["Linux", "NetBSD", "OpenBSD"])
async def test_the_drill_probe_asks_the_base_tool_for_an_unreadable_file(
    monkeypatch, system
):
    monkeypatch.setattr(sha256_tool.platform, "system", lambda: system)

    def unreadable(_path):
        raise PermissionError("denied")

    monkeypatch.setattr(drill_probe, "_digest", unreadable)
    ran = []

    async def run(argv):
        ran.append(argv)
        return 0, f"{HEX}\n" if system != "Linux" else f"{HEX}  {SECRET}\n", ""

    found = await drill_probe.run_probes(
        [{"kind": "file", "path": SECRET}], run, lambda argv: ["elevated", *argv]
    )
    assert ran == [["elevated", *sha256_tool.sha256_argv(SECRET, system)[0]]]
    assert found[0]["sha256"] == HEX


@pytest.mark.asyncio
async def test_a_failed_digest_is_an_error_not_a_hash(monkeypatch):
    monkeypatch.setattr(sha256_tool.platform, "system", lambda: "OpenBSD")

    def unreadable(_path):
        raise PermissionError("denied")

    monkeypatch.setattr(drill_probe, "_digest", unreadable)

    async def run(_argv):
        return 64, "", "sysmanage-agent-helper: refused (bad_shape): sha256 -q -- x\n"

    found = await drill_probe.run_probes(
        [{"kind": "file", "path": SECRET}], run, lambda argv: argv
    )
    assert found[0]["sha256"] is None and "refused" in found[0]["error"]


# ------------------------------------------------- where each argv is allowed


@POSIX
@pytest.mark.parametrize("system", ["Linux", "FreeBSD", "NetBSD", "OpenBSD"])
def test_the_drill_digest_is_elevated_and_allowed_on_each_os(system):
    argv, _parse = sha256_tool.sha256_argv(SECRET, system)
    assert agent_privileges.command_tool(argv) in tools_for(system)
    assert refusal(argv, system) is None


@POSIX
def test_netbsd_runs_it_through_sudo_and_openbsd_through_the_helper(monkeypatch):
    monkeypatch.setattr(agent_privileges, "is_root", lambda: False)
    monkeypatch.setattr(agent_privileges, "_sudo_installed", lambda: True)
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import root_helper

    monkeypatch.setattr(root_helper, "find_helper", lambda *a: "/usr/local/sbin/h")
    netbsd = agent_privileges.elevate(
        sha256_tool.sha256_argv(SECRET, "NetBSD")[0], "NetBSD"
    )
    assert netbsd == ["sudo", "-n", "/usr/bin/sha256", "-q", "--", SECRET]
    openbsd = agent_privileges.elevate(
        sha256_tool.sha256_argv(SECRET, "OpenBSD")[0], "OpenBSD"
    )
    assert openbsd[1:] == ["-I", agent_privileges.HELPER_RELAY, "--", "sha256", "-q",
                           "--", SECRET]  # fmt: skip


# NetBSD's sudoers: exactly ``-q -- /<path>``, and no sha256sum rule left.
NETBSD_REFUSED = [
    ["/usr/bin/sha256", SECRET],
    ["/usr/bin/sha256", "-q", SECRET],
    ["/usr/bin/sha256", "-q", "--", "etc/master.passwd"],
    ["/usr/bin/sha256", "-c", SECRET],
    ["/usr/bin/sha256", "-c", "-"],
    ["/usr/bin/sha256", "-t"],
    ["/usr/bin/sha256", "-x"],
    ["/usr/bin/sha256", "-p"],
    ["/usr/bin/sha256", "-s", "x"],
    ["/usr/bin/sha256", "-n", "--", SECRET],
    ["/usr/bin/sha256", "-q", "-t", "--", SECRET],
    ["/usr/bin/sha256", "--", SECRET],
    ["/usr/bin/cksum", "-a", "sha256", SECRET],
    ["/usr/bin/sha512", "-q", "--", SECRET],
    ["/usr/pkg/bin/sha256sum", "--", SECRET],
    ["/usr/pkg/bin/sha256sum", "-c", "-"],
]


def test_netbsd_sudoers_grants_the_drill_form():
    assert sudo_allows("netbsd", ["/usr/bin/sha256", "-q", "--", SECRET])
    assert sudo_allows("netbsd", ["/usr/bin/sha256", "-q", "--", "/var/db/a b"])


@pytest.mark.parametrize(
    "argv", NETBSD_REFUSED, ids=[" ".join(a) for a in NETBSD_REFUSED]
)
def test_netbsd_sudoers_refuses_every_wider_form(argv):
    assert not matching_rules("netbsd", argv), argv


# OpenBSD: doas grants no digest tool; the helper's run takes the one form.
OPENBSD_REFUSED = [
    ["sha256", "-h", "/etc/rc.local", SECRET],
    ["sha256", "-q", "-h", "/etc/rc.local", "--", SECRET],
    ["sha256", "-q", "--", SECRET, "/etc/spwd.db"],
    ["sha256", "-q", SECRET],
    ["sha256", "-q", "--", "etc/master.passwd"],
    ["sha256", "-q", "--", ""],
    ["sha256", "-c", SECRET],
    ["sha256", "-C", SECRET, "/etc/passwd"],
    ["sha256", "-q", "-c", "--", SECRET],
    ["sha256", "-r", "--", SECRET],
    ["sha256", "-t"],
    ["sha256", "-p"],
    ["sha256", "-s", "x"],
    ["sha256", "-q", "--", "/etc/a b", "/etc/c"],
    ["sha256", "-q", "--", "/etc/a\nb"],
    ["sha256", "-q", "--", "/etc/a\tb"],
    ["/usr/local/bin/sha256", "-q", "--", SECRET],
    ["cksum", "-a", "sha256", "-q", "--", SECRET],
    ["sha256sum", "--", SECRET],
    ["md5", "-q", "--", SECRET],
]


@pytest.mark.parametrize(
    "tool", ["/bin/sha256", "/bin/cksum", "/bin/md5", "/usr/bin/sha256"]
)
def test_openbsd_doas_grants_no_digest_tool(tool):
    assert not doas_allows([tool, "-q", "--", SECRET])
    assert not doas_allows([tool, "-h", "/etc/rc.local", SECRET])


@POSIX
def test_openbsd_helper_runs_the_drill_form():
    part = run_part()
    part["SYSTEM"] = "openbsd8"
    try:
        path, words, program = part["run_argv"](["sha256", "-q", "--", SECRET])
        assert program == "sha256" and words == [path, "-q", "--", SECRET]
        assert part["run_argv"](["/bin/sha256", "-q", "--", SECRET])[2] == "sha256"
        assert (
            part["run_argv"](["sha256", "-q", "--", "/var/db/a b"])[1][-1]
            == "/var/db/a b"
        )
    finally:
        part["SYSTEM"] = "linux"


@POSIX
@pytest.mark.parametrize(
    "argv", OPENBSD_REFUSED, ids=[" ".join(a) for a in OPENBSD_REFUSED]
)
def test_openbsd_helper_refuses_every_wider_form(argv):
    part = run_part()
    part["SYSTEM"] = "openbsd8"
    try:
        with pytest.raises(part["Refused"]):
            part["run_argv"](list(argv))
    finally:
        part["SYSTEM"] = "linux"


@POSIX
@pytest.mark.parametrize("system", ["linux", "freebsd14", "netbsd10"])
def test_no_other_os_runs_sha256_through_the_helper(system):
    part = run_part()
    part["SYSTEM"] = system
    try:
        with pytest.raises(part["Refused"]):
            part["run_argv"](["sha256", "-q", "--", SECRET])
    finally:
        part["SYSTEM"] = "linux"


def test_the_digest_matches_what_the_tools_print():
    """The lab's sample (``echo hello``) as both base tools printed it."""
    assert hashlib.sha256(b"hello\n").hexdigest() == HEX
