# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 parity, collectors and package tools: NetBSD identity (C4),
package-manager health on Arch and Alpine (C20 / A17), listening ports on
unprivileged BSD agents (C21), process owners on Alpine and Arch (C22),
diagnostics per OS (G-23 / C27), the Flatpak's host release (C29), enabling
a package manager on Arch and Alpine (A16), holds (A26) and package sources
(A27) for apk and pacman."""

import socket
import subprocess
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import distro_family
from src.sysmanage_agent.collection import fact_bsd_sockets as bsd_sockets
from src.sysmanage_agent.collection import fact_process_packages as fpp
from src.sysmanage_agent.collection import hardware_identity as hid
from src.sysmanage_agent.collection import package_holds
from src.sysmanage_agent.collection import package_manager_health as pmh
from src.sysmanage_agent.collection import package_sources
from src.sysmanage_agent.core import agent_privileges as ap
from src.sysmanage_agent.diagnostics import diagnostic_commands as dc
from src.sysmanage_agent.operations import package_manager_operations as pmo
from tests.agent_run_policy import refusal
from tests.sudoers_rules import allows

# --- C4: NetBSD identity -----------------------------------------------------------


def test_netbsd_root_only_identity_is_read_through_sudo():
    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "4c4c4544-0042\n", "")

    with patch.object(
        hid, "_sysctl", return_value=(None, hid.UNPRIVILEGED)
    ), patch.object(hid, "_tool", return_value="/sbin/sysctl"), patch.object(
        ap.os, "geteuid", create=True, return_value=1001
    ), patch(
        "src.sysmanage_agent.core.agent_privileges.shutil.which",
        return_value="/usr/pkg/bin/sudo",
    ), patch.object(
        hid.subprocess, "run", fake_run
    ):
        value = hid._netbsd_sysctl(
            "machdep.dmi.system-uuid"
        )  # pylint: disable=protected-access
    assert value == ("4c4c4544-0042", hid.RAN)
    assert seen[0] == ["sudo", "-n", "/sbin/sysctl", "-n", "machdep.dmi.system-uuid"]
    for key in hid._NETBSD_ROOT_ONLY:  # pylint: disable=protected-access
        assert allows("netbsd", ["/sbin/sysctl", "-n", key])
    assert not allows("netbsd", ["/sbin/sysctl", "-w", "kern.securelevel=-1"])


def test_netbsd_readable_keys_are_not_elevated():
    with patch.object(hid, "_sysctl", return_value=("Lenovo", hid.RAN)) as sysctl:
        assert hid._netbsd_sysctl("machdep.dmi.system-vendor") == (
            "Lenovo",
            hid.RAN,
        )  # pylint: disable=protected-access
    sysctl.assert_called_once()


# --- C20 / A17: package-manager health ---------------------------------------------


def _which(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


def test_arch_stale_pacman_lock_is_found_and_repaired(tmp_path):
    lock = tmp_path / "db.lck"
    lock.write_text("")
    with patch.object(pmh, "PACMAN_LOCK", str(lock)):
        found = pmh.check(run=lambda a, t: (0, ""), which=_which("pacman"),
                          listdir=lambda _p: [], system="Linux")  # fmt: skip
    assert found["manager"] == "pacman" and found["needs_repair"]
    assert found["repairable"]
    assert pmh.repair_steps("pacman") == [["rm", "-f", str(pmh.PACMAN_LOCK)]]
    # The lock goes through the root helper (file_remove), not rm (28.24).
    assert not allows("arch", ["/usr/bin/rm", "-f", "/var/lib/pacman/db.lck"])


def test_a_live_pacman_lock_is_left_alone(tmp_path):
    lock = tmp_path / "db.lck"
    lock.write_text("")
    with patch.object(pmh, "PACMAN_LOCK", str(lock)), patch.object(
        pmh, "_pacman_running", return_value=True
    ):
        found = pmh.check(run=lambda a, t: (0, ""), which=_which("pacman"),
                          listdir=lambda _p: [], system="Linux")  # fmt: skip
    assert not found["needs_repair"]


def test_alpine_packages_in_error_are_found():
    out = "(1/1) Reinstalling busybox (1.37.0-r12)\nOK: 9 MiB in 25 packages\n"
    found = pmh.check(run=lambda a, t: (0, out), which=_which("apk"),
                      listdir=lambda _p: [], system="Linux")  # fmt: skip
    assert found["manager"] == "apk" and "busybox" in found["reason"]
    assert pmh.repair_steps("apk") == [["apk", "fix"]]
    clean = pmh.check(run=lambda a, t: (0, "OK: 9 MiB in 25 packages\n"),
                      which=_which("apk"), listdir=lambda _p: [], system="Linux")  # fmt: skip
    assert not clean["needs_repair"]


def test_repair_is_advertised_only_where_there_is_one():
    assert pmh.unavailable_reason(_which("dpkg"), "Linux") is None
    assert pmh.unavailable_reason(_which("pacman"), "Linux") is None
    assert pmh.unavailable_reason(_which("dnf"), "Linux") == "wrong_platform"
    assert pmh.unavailable_reason(_which(), "Linux") == "wrong_platform"
    assert pmh.unavailable_reason(_which(), "OpenBSD") == "wrong_platform"


# --- C21: listening ports on unprivileged BSD agents --------------------------------

FREEBSD_SOCKSTAT = """USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd       812   4   tcp6   *:22                  *:*
root     sshd       812   5   tcp4   *:22                  *:*
root     sendmail   790   4   tcp4   127.0.0.1:25          *:*
ntpd     ntpd       700   21  udp6   ::1:123               *:*
"""
NETBSD_SOCKSTAT = """USER     COMMAND    PID   FD PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd       412   3  tcp    *.22                  *.*
root     sshd       412   4  tcp6   *.22                  *.*
root     syslogd    300   5  udp    127.0.0.1.514         *.*
"""


def test_freebsd_sockstat_rows():
    rows = bsd_sockets.parse_sockstat(FREEBSD_SOCKSTAT, "FreeBSD")
    assert rows[0] == {"pid": 812, "port": 22, "address": "::", "protocol": 6,
                       "family": int(socket.AF_INET6), "fd": 4}  # fmt: skip
    assert rows[2]["address"] == "127.0.0.1" and rows[2]["port"] == 25
    assert rows[3]["protocol"] == 17 and rows[3]["address"] == "::1"


def test_netbsd_sockstat_rows():
    rows = bsd_sockets.parse_sockstat(NETBSD_SOCKSTAT, "NetBSD")
    assert [(r["address"], r["port"]) for r in rows] == [
        ("0.0.0.0", 22), ("::", 22), ("127.0.0.1", 514)]  # fmt: skip


def test_the_sockstat_read_goes_through_sudo_in_the_granted_form():
    seen = []

    def fake_run(argv, **_kwargs):
        seen.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, FREEBSD_SOCKSTAT, "")

    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch(
        "src.sysmanage_agent.core.agent_privileges.shutil.which",
        return_value="/usr/local/bin/sudo",
    ), patch.object(bsd_sockets.subprocess, "run", fake_run):
        rows = bsd_sockets.listening_ports("FreeBSD")
    assert len(rows) == 4 and seen[0][:2] == ["sudo", "-n"]
    assert allows("freebsd", ["/usr/bin/sockstat", "-46l"])
    assert allows("netbsd", ["/usr/bin/sockstat", "-l"])


def test_a_failed_sockstat_is_an_error_not_an_empty_table():
    def fake_run(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "sudo: a password is required")

    with patch.object(bsd_sockets.subprocess, "run", fake_run):
        with pytest.raises(RuntimeError, match="password"):
            bsd_sockets.listening_ports("NetBSD")


def test_the_table_is_served_on_an_unprivileged_bsd_agent_that_can_elevate():
    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch.object(
        ap, "privilege_mode", return_value=ap.PRIV_SUDO
    ):
        assert bsd_sockets.applies("FreeBSD")
        assert not bsd_sockets.applies("OpenBSD")
    with patch.object(ap.os, "geteuid", create=True, return_value=1001), patch.object(
        ap, "privilege_mode", return_value=ap.PRIV_NONE
    ):
        assert not bsd_sockets.applies("NetBSD")


# --- C22: process owners on Alpine and Arch -----------------------------------------

APK_DB = """C:Q1abc=
P:busybox
V:1.37.0-r12
F:bin
R:busybox
F:usr/sbin
R:crond

P:openssh-server
V:9.9_p2-r0
F:usr/sbin
R:sshd
"""


def test_alpine_owners_come_from_the_installed_database(tmp_path):
    db = tmp_path / "installed"
    db.write_text(APK_DB)
    owners = fpp._apk_owners(
        {"/usr/sbin/sshd", "/bin/busybox", "/opt/x"}, str(db)
    )  # pylint: disable=protected-access
    assert owners == {
        "/usr/sbin/sshd": ("openssh-server", "9.9_p2-r0", "apk"),
        "/bin/busybox": ("busybox", "1.37.0-r12", "apk"),
    }


def test_arch_owners_come_from_pacman_even_when_one_path_is_unowned():
    out = "/usr/bin/sshd is owned by openssh 10.0p1-2\n"

    def fake_run(argv, **_kwargs):
        return subprocess.CompletedProcess(
            argv, 1, out, "error: No package owns /opt/x\n"
        )

    with patch.object(fpp.subprocess, "run", fake_run):
        owners = fpp._pacman_owners(
            {"/usr/bin/sshd", "/opt/x"}
        )  # pylint: disable=protected-access
    assert owners == {"/usr/bin/sshd": ("openssh", "10.0p1-2", "pacman")}


def test_alpine_is_asked_before_rpm():
    with patch.object(fpp.platform, "system", return_value="Linux"), patch.object(
        fpp.os.path, "isdir", return_value=False
    ), patch.object(
        fpp.os.path, "isfile", side_effect=lambda p: p == fpp._APK_DB
    ), patch.object(  # pylint: disable=protected-access
        fpp, "_apk_owners", return_value={}
    ):
        assert fpp.resolve_owners({"/bin/sh"})[1] == "apk"


# --- G-23 / C27: diagnostics per OS -------------------------------------------------


def test_each_os_gets_commands_it_has():
    linux = dict((k, c) for c, k in dc.system_logs("Linux", _which("journalctl")))
    assert linux["journalctl_recent"].startswith("journalctl")
    alpine = dict((k, c) for c, k in dc.system_logs("Linux", _which()))
    assert (
        "journalctl_recent" not in alpine
        and "/var/log/messages" in alpine["messages_recent"]
    )
    openbsd = dict((k, c) for c, k in dc.system_logs("OpenBSD", _which()))
    assert "/var/log/authlog" in openbsd["auth_log"]
    mac = dict((k, c) for c, k in dc.system_logs("Darwin", _which()))
    assert mac["log_recent"].startswith("log show")


def test_network_and_process_commands_per_os():
    assert ("ifconfig -a", "interfaces") in dc.network_info("NetBSD", _which())
    assert ("sockstat -46l", "connections") in dc.network_info("FreeBSD", _which())
    assert ("netstat -tuln", "connections") in dc.network_info("Linux", _which())
    assert ("ss -tulpn", "connections") in dc.network_info("Linux", _which("ss"))
    bsd = dict((k, c) for c, k in dc.process_info("FreeBSD", _which()))
    assert "--sort" not in bsd["top_processes_cpu"] and bsd["memory_info"] == "vmstat"
    assert (
        dict((k, c) for c, k in dc.process_info("Darwin", _which()))["memory_info"]
        == "vm_stat"
    )
    with patch.object(dc.os.path, "realpath", return_value="/bin/busybox"):
        busybox = dict((k, c) for c, k in dc.process_info("Linux", _which("ps")))
    assert (
        busybox["memory_info"] == "free -m" and "top -b" in busybox["top_processes_cpu"]
    )
    assert "rc.conf" in dc.network_config("FreeBSD")
    assert "hostname." in dc.network_config("OpenBSD")
    errors = dict((k, c) for c, k in dc.error_logs("NetBSD", _which()))
    assert "journalctl" not in errors["system_errors"]


# --- C29: the Flatpak's host release ------------------------------------------------


def test_the_flatpak_reads_the_hosts_release(tmp_path, monkeypatch):
    host = tmp_path / "os-release"
    host.write_text('NAME="Fedora Linux"\nID=fedora\nVERSION_ID=43\n')
    monkeypatch.setattr(distro_family, "FLATPAK_HOST_OS_RELEASE", str(host))
    monkeypatch.setenv("FLATPAK_ID", "org.sysmanage.Agent")
    assert distro_family.flatpak_host_os_release()["ID"] == "fedora"
    assert distro_family._default_paths()[0] == str(
        host
    )  # pylint: disable=protected-access
    monkeypatch.delenv("FLATPAK_ID")
    assert distro_family.flatpak_host_os_release() == {}


def test_os_info_reports_the_host_inside_the_flatpak(monkeypatch):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.os_info_collection import OSInfoCollector

    monkeypatch.setattr(
        distro_family, "flatpak_host_os_release",
        lambda: {"NAME": "Ubuntu", "VERSION_ID": "26.04", "ID": "ubuntu"},
    )  # fmt: skip
    collector = OSInfoCollector()
    assert collector._get_linux_distribution_info() == (
        "Ubuntu",
        "26.04",
    )  # pylint: disable=protected-access


# --- A16 / A26 / A27 -----------------------------------------------------------------


@pytest.mark.parametrize(
    "tool,args",
    [("pacman", ["-S", "--noconfirm", "--needed"]), ("apk", ["add"])],
)
def test_enabling_a_package_manager_works_on_arch_and_alpine(tool, args):
    with patch.object(
        pmo.shutil,
        "which",
        side_effect=lambda n: f"/usr/bin/{n}" if n == tool else None,
    ):
        assert pmo._get_linux_package_manager() == (
            f"/usr/bin/{tool}",
            args,
        )  # pylint: disable=protected-access
    if tool == "pacman":
        # 28.3: pacman goes through the root helper's run, which checks it.
        assert (
            refusal(["/usr/bin/pacman", *args, "flatpak"], "Linux", ("arch",)) is None
        )


def test_apk_pins_are_holds(tmp_path):
    world = tmp_path / "world"
    world.write_text(
        "alpine-base\nnginx=1.26.2-r0\ncurl<8.12\nopenssl~3.3\nbusybox@edge\n"
    )
    assert package_holds.apk_pinned(str(world)) == {"nginx", "curl", "openssl"}
    assert package_holds.apk_pinned(str(tmp_path / "none")) == set()


def test_pacman_ignores_are_holds(tmp_path):
    conf = tmp_path / "pacman.conf"
    conf.write_text("[options]\nIgnorePkg = linux linux-headers  # kernel stays\n"
                    "#IgnorePkg = nothing\nIgnoreGroup = gnome\n")  # fmt: skip
    with patch.object(package_holds, "_run", return_value="gdm\nmutter\n"):
        held = package_holds.pacman_ignored(str(conf))
    assert held == {"linux", "linux-headers", "gdm", "mutter"}


def test_apk_and_pacman_sources_are_reported():
    files = {
        package_sources.APK_REPOSITORIES: "# main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.22/main\n"
        "@edge https://dl-cdn.alpinelinux.org/alpine/edge/testing\n",
        package_sources.PACMAN_CONF: "[core]\nInclude = /etc/pacman.d/mirrorlist\n"
        "[custom]\nServer = https://repo.example.com/$arch\n",
        "/etc/pacman.d/mirrorlist": "#Server = https://off.example/$repo\n"
        "Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch\n",
    }
    found = package_sources.collect(read=files.get, listing=lambda _p: [])
    assert {
        "url": "https://dl-cdn.alpinelinux.org/alpine/edge/testing",
        "kind": "apk",
    } in found
    assert {
        "url": "https://geo.mirror.pkgbuild.com/$repo/os/$arch",
        "kind": "pacman",
    } in found
    assert {"url": "https://repo.example.com/$arch", "kind": "pacman"} in found
    assert not any("off.example" in s["url"] for s in found)
