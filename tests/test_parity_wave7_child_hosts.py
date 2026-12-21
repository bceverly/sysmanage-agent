# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 wave 7: virtual machines and containers on macOS and NetBSD
(G-26), and the console user they are listed as."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.communication import child_host_desktop as chd
from src.sysmanage_agent.communication.child_host_reporter import ChildHostReporter
from src.sysmanage_agent.core import macos_console
from tests.sudoers_rules import allows

USER = ("alice", 501)


# --- the console user ------------------------------------------------------------


def _stat(uid):
    return lambda _path: SimpleNamespace(st_uid=uid)


def test_console_user_is_the_owner_of_dev_console():
    def pw(_uid):
        return SimpleNamespace(pw_name="alice")

    assert macos_console.console_user(_stat(501), pw) == ("alice", 501)
    assert macos_console.console_user(_stat(0), pw) is None  # nobody logged in
    assert macos_console.console_user(_stat(248), pw) is None  # _mbsetupuser


def test_console_user_refuses_odd_names_and_missing_accounts():
    def missing(_uid):
        raise KeyError("no such user")

    def odd(_uid):
        return SimpleNamespace(pw_name="bad name;")

    assert macos_console.console_user(_stat(501), odd) is None
    assert macos_console.console_user(_stat(501), missing) is None

    def no_console(_path):
        raise OSError("no console")

    assert macos_console.console_user(no_console) is None


def test_as_user_runs_in_the_login_session_from_root():
    with patch("os.geteuid", return_value=0, create=True):
        argv = macos_console.as_user(["prlctl", "list"], USER)
    assert argv == ["launchctl", "asuser", "501", "sudo", "-n", "-u", "alice", "-H",
                    "prlctl", "list"]  # fmt: skip
    with patch("os.geteuid", return_value=501, create=True):
        assert macos_console.as_user(["x"], USER) == ["x"]
    with patch("os.geteuid", return_value=502, create=True):
        assert macos_console.as_user(["x"], USER) is None


# --- parsers -------------------------------------------------------------------


@pytest.mark.parametrize("listing", ["null", "5", '{"name": "x"}', '"text"'])
def test_a_json_listing_that_is_no_list_has_no_guests(listing):
    assert chd.parse_prlctl(listing) == []
    assert chd.parse_podman_machines(listing) == []


def test_a_null_state_is_unknown():
    row = chd.parse_prlctl(json.dumps([{"name": "Win11", "status": None}]))
    assert row == [
        {"child_name": "Win11", "child_type": "parallels", "status": "unknown"}
    ]


def test_parsers():
    assert chd.parse_prlctl(json.dumps([{"name": "Win11", "status": "running"},
                                        {"name": "Ubuntu", "status": "stopped"}])) == [
        {"child_name": "Win11", "child_type": "parallels", "status": "running"},
        {"child_name": "Ubuntu", "child_type": "parallels", "status": "stopped"},
    ]  # fmt: skip
    assert chd.parse_prlctl("not json") == []
    vbox = chd.parse_vbox('"dev box" {1}\n"old" {2}\n', '"dev box" {1}\n')
    assert [(r["child_name"], r["status"]) for r in vbox] == [
        ("dev box", "running"), ("old", "stopped")]  # fmt: skip
    assert chd.parse_vmrun(
        "Total running VMs: 1\n/Users/a/VMs/Win.vmwarevm/Win.vmx\n"
    ) == [{"child_name": "Win", "child_type": "vmware", "status": "running"}]
    utm = chd.parse_utmctl("UUID  Status  Name\nAB-12 started My Linux VM\n")
    assert utm == [{"child_name": "My Linux VM", "child_type": "utm",
                    "status": "running"}]  # fmt: skip
    assert chd.parse_docker("web\trunning\ndb\texited\n")[1]["status"] == "stopped"
    machines = chd.parse_podman_machines(json.dumps(
        [{"Name": "podman-machine-default*", "Running": True}]))  # fmt: skip
    assert machines == [{"child_name": "podman-machine-default",
                         "child_type": "podman", "status": "running"}]  # fmt: skip
    assert chd.parse_podman_machines("[") == []


def test_qemu_and_xen_parsers():
    ps = ("  PID COMMAND\n"
          "  812 /usr/pkg/bin/qemu-system-x86_64 -accel nvmm -name guest=web,x=1 -m 2G\n"
          "  900 qemu-system-aarch64 -name build -m 1G\n"
          "  901 qemu-system-x86_64 -m 1G\n"
          "  950 /bin/sh\n")  # fmt: skip
    assert chd.parse_qemu_processes(ps) == [
        {"child_name": "web", "child_type": "nvmm", "status": "running"},
        {"child_name": "build", "child_type": "qemu", "status": "running"},
        {"child_name": "qemu-901", "child_type": "qemu", "status": "running"},
    ]
    xl = ("Name        ID   Mem VCPUs      State   Time(s)\n"
          "Domain-0     0  1024     2     r-----     10.0\n"
          "web          3   512     1     -b----      2.0\n"
          "paused       4   512     1     --p---      2.0\n"
          "dead         5   512     1     ---c--      2.0\n"
          "off          6   512     1     ---s--      2.0\n")  # fmt: skip
    assert [(r["child_name"], r["status"]) for r in chd.parse_xl(xl)] == [
        ("web", "running"), ("paused", "paused"), ("dead", "crashed"),
        ("off", "stopped")]  # fmt: skip


# --- listing ----------------------------------------------------------------------


def test_list_macos_runs_each_installed_tool_as_the_console_user():
    seen = []

    def run(argv):
        seen.append(argv)
        if "prlctl" in argv[-4]:
            return 0, json.dumps([{"name": "Win", "status": "running"}])
        return 1, ""

    def which(name):
        return "/usr/local/bin/prlctl" if name == "prlctl" else None

    with patch("os.geteuid", return_value=0, create=True), patch(
        "os.path.exists", return_value=False
    ):
        rows = chd.list_macos(run=run, user=USER, which=which)
    assert rows == [
        {"child_name": "Win", "child_type": "parallels", "status": "running"}
    ]
    assert seen[0][:8] == [
        "launchctl",
        "asuser",
        "501",
        "sudo",
        "-n",
        "-u",
        "alice",
        "-H",
    ]


def test_list_macos_queries_every_tool_found():
    paths = {name: f"/x/{name}" for name in chd._MACOS_TOOLS}
    queries = chd._macos_queries(paths)
    assert len(queries) == 6
    # VirtualBox: list vms, runningvms and the long listing (its MACs, 28.5).
    assert sum(len(argvs) for argvs, _parser in queries) == 8


def test_list_macos_lists_nothing_with_nobody_logged_in():
    with patch.object(macos_console, "console_user", return_value=None):
        assert chd.list_macos(run=Mock()) == []


def test_list_netbsd_reads_qemu_and_xen(unprivileged_sudo):
    calls = []

    def run(argv):
        calls.append(argv)
        if argv[0] == "ps":
            return 0, "PID COMMAND\n7 qemu-system-x86_64 -accel nvmm -name a\n"
        return 0, "Name ID Mem VCPUs State Time(s)\nweb 3 512 1 r----- 1.0\n"

    with patch("platform.system", return_value="NetBSD"):
        rows = chd.list_netbsd(run=run, exists=lambda p: p == chd.XL)
    assert [r["child_type"] for r in rows] == ["nvmm", "xen"]
    assert calls[1] == ["sudo", "-n", chd.XL, "list"]
    assert chd.list_netbsd(run=run, exists=lambda p: False)[0]["child_type"] == "nvmm"


def test_list_children_dispatches():
    with patch.object(chd, "list_macos", return_value=["m"]), patch.object(
        chd, "list_netbsd", return_value=["n"]
    ):
        assert chd.list_children("darwin") == ["m"]
        assert chd.list_children("netbsd") == ["n"]
        assert chd.list_children("plan9") == []


def test_run_swallows_a_missing_tool():
    assert chd._run(["/nonexistent/tool-xyz"]) == (127, "")


def test_the_netbsd_sudoers_allows_xl_list_only():
    assert allows("netbsd", [chd.XL, "list"])
    assert not allows("netbsd", [chd.XL, "destroy", "web"])


@pytest.mark.asyncio
@pytest.mark.parametrize("system", ["Darwin", "NetBSD"])
async def test_the_reporter_sends_macos_and_netbsd_guests(system):
    agent = Mock()
    agent.registration.get_system_info.return_value = {"hostname": "h"}
    agent.registration_manager.get_host_approval_from_db.return_value = None
    agent.create_message.return_value = {"message_id": "m"}
    agent.send_message = AsyncMock(return_value=True)
    reporter = ChildHostReporter(agent)
    rows = [{"child_name": "a", "child_type": "utm", "status": "running"}]
    with patch("platform.system", return_value=system), patch.object(
        chd, "list_children", return_value=rows
    ) as listed:
        await reporter.send_child_hosts_update()
    listed.assert_called_once_with(system.lower())
    payload = agent.create_message.call_args.args[1]
    assert payload["child_hosts"] == rows and payload["count"] == 1


@pytest.mark.parametrize(
    "state, status",
    [
        ("Running (since 5m)", "running"),
        ("  exited 0", "stopped"),
        ("paused", "paused"),
        ("", "unknown"),
        ("   ", "unknown"),
        (None, "unknown"),
    ],
)
def test_child_status_words(state, status):
    # pylint: disable-next=protected-access
    assert chd._status(state) == status
