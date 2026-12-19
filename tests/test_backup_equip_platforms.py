# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip for backup on each platform restate is packaged for: the commands
run, the release files named, downloaded, checked and removed."""

# pylint: disable=redefined-outer-name

import asyncio
import hashlib
import sys
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release
from tests import sudoers_policy
from tests.agent_run_policy import refusal

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")

V = "2.2.0.13"
FILES = [
    f"restate-{V}-1.el10.x86_64.rpm",
    f"restate-{V}-1.el9.aarch64.rpm",
    f"restate-{V}-1.opensuseleap16.0.x86_64.rpm",
    f"restate-{V}-1.opensusetumbleweed20261020.x86_64.rpm",
    f"restate-{V}-1.opensusetumbleweed20261026.x86_64.rpm",
    f"restate-{V}-netbsd-11.0-amd64.tgz",
    f"restate-{V}-openbsd-8.0-amd64.tgz",
    f"restate-{V}-r0-alpine3.24-aarch64.apk",
    f"restate-doc-{V}-r0-alpine3.24-aarch64.apk",
    f"restate-{V}-freebsd-15.1-amd64.pkg",
    f"restate-{V}-debian12-amd64.deb",
    f"restate-{V}-debian13-arm64.deb",
    f"restate-proxy-{V}-debian13-arm64.deb",
]


def _body(name):
    return f"package {name}".encode()


SUMS = "".join(f"{hashlib.sha256(_body(n)).hexdigest()}  ./{n}\n" for n in FILES)


HOST_NS = ["nsenter", "--mount=/proc/1/ns/mnt", "--"]


def _bare(argv):
    """The command itself: no sudo/doas, no host-namespace wrapper."""
    for prefix in (["sudo", "-n"], ["doas", "-n"]):
        if argv[: len(prefix)] == prefix:
            argv = argv[len(prefix) :]
    if argv[: len(HOST_NS)] == HOST_NS:
        argv = argv[len(HOST_NS) :]
    return argv


@pytest.fixture
def host(monkeypatch, tmp_path):
    """Run equip as a non-root agent with a fake network and fake tools,
    under systemd (Linux steps in the host's mount namespace)."""
    monkeypatch.setattr(equip.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(equip.host_mount, "systemd_running", lambda: True)
    ran, fetched, seen = [], [], {}

    async def run(argv):
        ran.append(argv)
        for arg in argv:  # what was on disk while the tool ran
            if str(tmp_path) in arg:
                with open(arg, "rb") as handle:
                    seen[arg] = handle.read()
        return 0, "ok"

    def fetch(url, _limit):
        fetched.append(url)
        if url.endswith("/latest"):
            return f"{release.RELEASES_URL}/tag/v{V}", b""
        if url.endswith("SHA256SUMS"):
            return url, SUMS.encode()
        return url, _body(url.rsplit("/", 1)[1])

    def go(system, info=None, machine="x86_64", release_text=None, **flags):
        if info is not None:
            monkeypatch.setattr(equip, "_os_release", lambda path="": info)
        monkeypatch.setattr(equip.platform, "machine", lambda: machine)
        return asyncio.run(equip.equip(str(tmp_path), run=run, fetch=fetch,
                                       system=system, release_text=release_text,
                                       **flags))  # fmt: skip

    return SimpleNamespace(go=go, ran=ran, fetched=fetched, seen=seen,
                           folder=tmp_path / "equip")  # fmt: skip


def test_fedora_enables_the_copr_then_installs_restate(host):
    result = host.go("Linux", {"ID": "fedora", "VERSION_ID": "44"})
    assert result == {"success": True, "installed": "copr"}
    assert [_bare(a) for a in host.ran] == equip.fedora_steps()
    assert host.ran[-1][-2:] == ["-y", "restate"] and not host.fetched


def test_el_installs_the_release_rpm(host):
    result = host.go("Linux", {"ID": "almalinux", "VERSION_ID": "10.0"})
    assert result == {"success": True, "installed": V}
    path = str(host.folder / f"restate-{V}-1.el10.x86_64.rpm")
    assert _bare(host.ran[-1]) == ["dnf", "install", "-y", path]
    assert host.seen[path] == _body(f"restate-{V}-1.el10.x86_64.rpm")
    assert not list(host.folder.iterdir())  # removed afterwards


def test_el_without_a_package_for_its_processor_says_which_exist(host):
    result = host.go("Linux", {"ID": "rocky", "VERSION_ID": "10.0"}, machine="aarch64")
    assert result["reason"] == "no_release"
    assert "el9.aarch64" in result["detail"] and "freebsd" not in result["detail"]
    assert host.ran == []


def test_leap_installs_the_rpm(host):
    host.go("Linux", {"ID": "opensuse-leap", "VERSION_ID": "16.0"})
    path = str(host.folder / f"restate-{V}-1.opensuseleap16.0.x86_64.rpm")
    assert _bare(host.ran[-1]) == ["zypper", "--non-interactive", "install",
                                   "--allow-unsigned-rpm", path]  # fmt: skip


def test_tumbleweed_takes_the_newest_snapshots_rpm(host):
    host.go("Linux", {"ID": "opensuse-tumbleweed", "VERSION_ID": "20261029"})
    assert host.ran[-1][-1].endswith(
        f"restate-{V}-1.opensusetumbleweed20261026.x86_64.rpm"
    )


def test_alpine_adds_both_checked_packages(host):
    result = host.go(
        "Linux", {"ID": "alpine", "VERSION_ID": "3.24.1"}, machine="aarch64"
    )
    assert result["success"] is True
    names = [f"restate-{V}-r0-alpine3.24-aarch64.apk",
             f"restate-doc-{V}-r0-alpine3.24-aarch64.apk"]  # fmt: skip
    assert [_bare(a) for a in host.ran] == [
        ["apk", "add", "--allow-untrusted", *[str(host.folder / n) for n in names]],
    ]


def test_debian_installs_the_release_deb(host):
    result = host.go("Linux", {"ID": "debian", "VERSION_ID": "12"})
    assert result == {"success": True, "installed": V}
    path = str(host.folder / f"restate-{V}-debian12-amd64.deb")
    assert [_bare(a) for a in host.ran] == [
        ["apt-get", "update"],
        ["apt-get", "install", "-y", path],
    ]
    assert host.seen[path] == _body(f"restate-{V}-debian12-amd64.deb")
    assert not list(host.folder.iterdir())  # removed afterwards


def test_a_debian_storage_host_gets_restate_proxy_by_dpkgs_processor_name(host):
    result = host.go(
        "Linux", {"ID": "debian", "VERSION_ID": "13"}, machine="aarch64", proxy=True
    )
    assert result["success"] is True
    names = [f"restate-{V}-debian13-arm64.deb", f"restate-proxy-{V}-debian13-arm64.deb"]
    assert _bare(host.ran[-1]) == [
        "apt-get", "install", "-y", *[str(host.folder / n) for n in names]
    ]  # fmt: skip


def test_debian_without_a_package_for_its_release_says_which_exist(host):
    result = host.go("Linux", {"ID": "debian", "VERSION_ID": "13"})  # no amd64 13
    assert result["reason"] == "no_release"
    assert "debian12-amd64" in result["detail"] and ".el" not in result["detail"]
    assert host.ran == []


def test_an_older_debian_is_not_offered():
    assert equip.target("Linux", {"ID": "debian", "VERSION_ID": "11"}, "x86_64") is None


def test_openbsd_saves_the_package_under_its_own_name_and_uses_doas(host):
    result = host.go("OpenBSD", machine="amd64", release_text="8.0")
    assert result["success"] is True
    path = str(host.folder / f"restate-{V}.tgz")
    assert host.ran[-1] == ["doas", "-n", "/usr/sbin/pkg_add", "-D", "unsigned", path]
    assert host.seen[path] == _body(f"restate-{V}-openbsd-8.0-amd64.tgz")


def test_netbsd_adds_the_release_package(host):
    host.go("NetBSD", machine="amd64", release_text="11.0")
    path = str(host.folder / f"restate-{V}-netbsd-11.0-amd64.tgz")
    assert host.ran[-1] == ["sudo", "-n", "/usr/sbin/pkg_add", path]


def test_netbsd_on_a_release_restate_does_not_build_for(host):
    result = host.go("NetBSD", machine="amd64", release_text="9.4")
    assert result["reason"] == "no_release" and "netbsd-11.0" in result["detail"]


def test_a_tampered_package_installs_nothing(host, monkeypatch):
    monkeypatch.setattr(release, "parse_sums",
                        lambda _t: {f: "0" * 64 for f in FILES})  # fmt: skip
    result = host.go(
        "Linux", {"ID": "alpine", "VERSION_ID": "3.24.0"}, machine="aarch64"
    )
    assert result["reason"] == "checksum_mismatch" and host.ran == []


def test_a_failing_install_step_is_reported_and_the_files_removed(
    host, tmp_path, monkeypatch
):
    # NetBSD packages are amd64: never the machine running the tests (arm64 Macs).
    monkeypatch.setattr(equip.platform, "machine", lambda: "amd64")

    async def failing(argv):
        host.ran.append(argv)
        return 1, "error: nothing provides libfoo"

    result = asyncio.run(equip.equip(str(tmp_path), run=failing, fetch=lambda u, l: (
        (f"{release.RELEASES_URL}/tag/v{V}", b"") if u.endswith("/latest") else
        (u, SUMS.encode()) if u.endswith("SHA256SUMS") else
        (u, _body(u.rsplit("/", 1)[1]))), system="NetBSD", release_text="11.0"))  # fmt: skip
    assert result["reason"] == "install_failed" and "libfoo" in result["detail"]
    assert not list((tmp_path / "equip").iterdir())


def _stat(uid):
    return lambda _path: SimpleNamespace(st_uid=uid)


def test_macos_runs_brew_as_homebrews_owner_when_root(monkeypatch):
    monkeypatch.setattr(equip.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        equip.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="bryan")
    )
    ran = []

    async def run(argv):
        ran.append(argv)
        return 0, ""

    result = asyncio.run(equip.equip("/x", run=run, system="Darwin",
                                     exists=lambda p: p == "/opt/homebrew/bin/brew",
                                     stat=_stat(501)))  # fmt: skip
    assert result == {"success": True, "installed": "homebrew"}
    assert ran == [["sudo", "-u", "bryan", "-H", "/opt/homebrew/bin/brew", "install",
                    "bceverly/tap/restate"]]  # fmt: skip


def test_macos_never_runs_brew_as_root(monkeypatch):
    monkeypatch.setattr(equip.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        equip.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="root")
    )
    assert equip.homebrew_argv(lambda p: p == "/usr/local/bin/brew", _stat(0)) is None


def test_macos_as_its_own_user_runs_brew_directly(monkeypatch):
    monkeypatch.setattr(equip.os, "geteuid", lambda: 501)
    assert equip.homebrew_argv(lambda p: p == "/usr/local/bin/brew", _stat(501)) == [
        "/usr/local/bin/brew", "install", "bceverly/tap/restate"]  # fmt: skip


def test_the_package_names_come_only_from_the_host():
    listed = {n: "x" for n in FILES}
    assert release.asset_names(release.EL, V, "10", "x86_64", listed) == [
        f"restate-{V}-1.el10.x86_64.rpm"]  # fmt: skip
    assert release.asset_names(release.EL, V, "10", "aarch64", listed) is None
    assert release.asset_names("anything", V, "1", "x", listed) is None
    assert release.local_name(release.OPENBSD, V, "x.tgz") == f"restate-{V}.tgz"


def _rules(system):
    import os  # pylint: disable=import-outside-toplevel

    name = (
        "sysmanage_agent.sudoers" if system == "netbsd" else "sysmanage-agent.sudoers"
    )
    path = os.path.join(os.path.dirname(__file__), "..", "installer", system, name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()


@pytest.mark.parametrize(
    "system,families,argv",
    [
        ("Linux", ("rhel",), ["dnf", "install", "-y", "restate", "restate-proxy"]),
        ("Linux", ("rhel",), [*HOST_NS, "dnf", "install", "-y", "restate"]),
        ("Linux", ("rhel",), [*HOST_NS, "dnf", "-y", "copr", "enable", equip.COPR]),
        ("Linux", ("suse",),
         ["zypper", "--non-interactive", "install", "restate", "restate-proxy"]),
        ("Linux", ("suse",),
         [*HOST_NS, "zypper", "--non-interactive", "install", "restate"]),
        ("NetBSD", ("netbsd",), ["/usr/sbin/pkg_add", "restate"]),
    ],
)  # fmt: skip
def test_each_systems_sudoers_admits_its_equip_commands(system, families, argv):
    """Fedora and EL, openSUSE and NetBSD install with what the agent's
    package already grants -- since ROADMAP 28.3 the root helper's ``run``
    for dnf and zypper, which checks the shape itself; a narrower rule
    would break Equip."""
    assert refusal(argv, system, families) is None


def test_alpines_equip_commands_run_through_the_helper():
    """Alpine's sample sudoers grants apk only through the root helper's
    ``run`` (ROADMAP 28.3): names, never --allow-untrusted."""
    assert sudoers_policy.sudo_allows(
        "alpine", ["/usr/sbin/sysmanage-agent-helper", "run", "--", "apk", "update"]
    )
    for argv in (["apk", "update"], ["apk", "add", "restate", "restate-proxy"],
                 ["apk", "add", "-u", "restate", "restate-proxy"]):  # fmt: skip
        assert refusal(argv, "Linux", ("debian",)) is None, argv
    assert refusal(["apk", "add", "--allow-untrusted", "/x.apk"], "Linux", ("debian",))
    assert not sudoers_policy.sudo_allows("alpine", ["/sbin/apk", "add", "x"])


def test_openbsds_doas_grants_no_pkg_add_of_its_own():
    """pkg_add goes through the helper (names only); a release package only
    through its package_install, with the server's signed checksum."""
    assert not sudoers_policy.doas_allows(["/usr/sbin/pkg_add", "-D", "unsigned", "/p"])
    assert sudoers_policy.doas_allows(["/usr/local/sbin/sysmanage-agent-helper"])
    assert release.install_steps(release.OPENBSD, ["/p"])[0][0] == "/usr/sbin/pkg_add"
    assert release.HELPER_TOOLS[release.OPENBSD] == "pkg_add"


# An air-gapped site (server ROADMAP 25.9): the host's own repositories only.
@pytest.mark.parametrize(
    "system,info,release_text,machine,expected",
    [
        ("Linux", {"ID": "ubuntu", "VERSION_ID": "24.04"}, None, "x86_64",
         [["apt-get", "update"],
          ["apt-get", "install", "-y", "restate", "restate-proxy"]]),
        ("Linux", {"ID": "fedora", "VERSION_ID": "44"}, None, "x86_64",
         [["dnf", "install", "-y", "restate", "restate-proxy"]]),
        ("Linux", {"ID": "debian", "VERSION_ID": "13"}, None, "x86_64",
         [["apt-get", "update"],
          ["apt-get", "install", "-y", "restate", "restate-proxy"]]),
        ("Linux", {"ID": "alpine", "VERSION_ID": "3.23.4"}, None, "x86_64",
         [["apk", "update"], ["apk", "add", "restate", "restate-proxy"]]),
        ("FreeBSD", None, "15.0-RELEASE", "amd64",
         [["pkg", "install", "-y", "restate", "restate-proxy"]]),
        ("OpenBSD", None, "8.0", "amd64", [["/usr/sbin/pkg_add", "restate"]]),
    ],
    ids=["ubuntu", "fedora", "debian", "alpine", "freebsd", "openbsd"],
)  # fmt: skip
def test_an_air_gapped_site_installs_from_its_own_repositories(
    host, system, info, release_text, machine, expected
):
    result = host.go(system, info, machine=machine, release_text=release_text,
                     proxy=True, local=True)  # fmt: skip
    # FreeBSD restarts a running proxy after the install (none runs here).
    assert result.pop("proxy_restart", None) is None
    assert result == {"success": True, "installed": "local"}
    assert [_bare(a) for a in host.ran] == expected
    assert not host.fetched  # no PPA, COPR or GitHub: nothing from the internet


def test_an_air_gapped_host_installs_restate_and_no_nfs_client(host, monkeypatch):
    # The site's tools repository carries restate and restate-proxy only, and
    # no host mounts NFS any more (28.10): nothing else is installed.
    ran = []

    async def run(argv):
        ran.append(_bare(argv))
        return 0, "ok"

    monkeypatch.setattr(
        equip, "_os_release", lambda path="": {"ID": "ubuntu", "VERSION_ID": "26.04"}
    )
    monkeypatch.setattr(equip.platform, "machine", lambda: "x86_64")
    result = asyncio.run(
        equip.equip("/nonexistent", run=run, system="Linux", local=True)
    )
    assert result == {"success": True, "installed": "local"}
    assert ran == [["apt-get", "update"], ["apt-get", "install", "-y", "restate"]]
    assert not any("nfs" in word for argv in ran for word in argv)


def test_an_air_gapped_restate_that_will_not_install_still_fails(host, monkeypatch):
    async def run(argv):
        return (
            (100, "E: Unable to locate package restate")
            if "restate" in argv
            else (0, "ok")
        )

    monkeypatch.setattr(
        equip, "_os_release", lambda path="": {"ID": "ubuntu", "VERSION_ID": "26.04"}
    )
    monkeypatch.setattr(equip.platform, "machine", lambda: "x86_64")
    result = asyncio.run(
        equip.equip("/nonexistent", run=run, system="Linux", local=True)
    )
    assert result["success"] is False and result["reason"] == "install_failed"


def test_an_air_gapped_mac_says_there_is_no_local_package(host, monkeypatch):
    monkeypatch.setattr(
        equip, "target", lambda *a, **k: equip.Target(equip.MACOS, "", "arm64")
    )
    result = host.go("Darwin", local=True)
    assert result["success"] is False and result["reason"] == "no_local_package"
    assert not host.ran and not host.fetched


@pytest.mark.parametrize(
    "system,info,release_text,machine,expected",
    [
        ("Linux", {"ID": "alpine", "VERSION_ID": "3.23.0"}, None, "x86_64",
         [["apk", "update"], ["apk", "add", "-u", "restate"]]),
        ("OpenBSD", None, "8.0", "amd64", [["/usr/sbin/pkg_add", "-u", "restate"]]),
        ("Linux", {"ID": "ubuntu", "VERSION_ID": "26.04"}, None, "x86_64",
         [["apt-get", "update"], ["apt-get", "install", "-y", "restate"]]),
    ],
    ids=["alpine", "openbsd", "ubuntu"],
)  # fmt: skip
def test_repair_or_upgrade_asks_the_site_repository_to_upgrade(
    host, system, info, release_text, machine, expected
):
    """apk and OpenBSD's pkg_add leave an installed package alone unless told
    to upgrade; apt (and dnf, zypper, pkg, pkgin) install the newest anyway."""
    result = host.go(system, info, machine=machine, release_text=release_text,
                     local=True, upgrade=True)  # fmt: skip
    assert result["success"] is True
    assert [_bare(a) for a in host.ran][: len(expected)] == expected


def test_the_bsd_release_packages_update_an_installed_restate():
    # Never -u with a file: OpenBSD then "finds" nothing and exits 0.
    assert release.install_steps(release.OPENBSD, ["/p"], upgrade=True)[0] == [
        "/usr/sbin/pkg_add", "-D", "unsigned", "/p",
    ]  # fmt: skip
    assert release.install_steps(release.NETBSD, ["/p"], upgrade=True)[0] == [
        "/usr/sbin/pkg_add", "-U", "/p",
    ]  # fmt: skip
    assert release.install_steps(release.NETBSD, ["/p"])[0] == [
        "/usr/sbin/pkg_add",
        "/p",
    ]
    # The others install a newer package over the old by themselves.
    assert release.install_steps(release.FREEBSD, ["/p"], upgrade=True) == (
        release.install_steps(release.FREEBSD, ["/p"])
    )


def test_amazon_linux_swaps_in_the_full_gnupg_then_installs_the_el9_rpm(host):
    result = host.go("Linux", {"ID": "amzn", "VERSION_ID": "2023"}, machine="aarch64")
    assert result == {"success": True, "installed": V}
    bare = [_bare(a) for a in host.ran]
    assert bare[0] == ["rpm", "-q", "gnupg2-minimal"]
    assert bare[1] == equip.GNUPG_SWAP and host.ran[1][:2] == ["sudo", "-n"]
    path = str(host.folder / f"restate-{V}-1.el9.aarch64.rpm")
    assert bare[-1] == ["dnf", "install", "-y", path]


def test_amazon_linux_with_the_full_gnupg_swaps_nothing():
    ran = []

    async def run(argv):
        ran.append(argv)
        return (
            (1, "package gnupg2-minimal is not installed") if "rpm" in argv else (0, "")
        )

    assert asyncio.run(equip.full_gnupg(run)) is None
    assert ran == [["rpm", "-q", "gnupg2-minimal"]]


def test_a_failed_gnupg_swap_stops_the_install():
    async def run(argv):
        return (0, "gnupg2-minimal-2.3") if "rpm" in argv else (1, "conflict")

    result = asyncio.run(equip.full_gnupg(run))
    assert result["success"] is False and result["reason"] == "install_failed"


def test_only_amazon_linux_2023_is_a_target():
    assert equip.target("Linux", {"ID": "amzn", "VERSION_ID": "2"}) is None
    assert (
        equip.target("Linux", {"ID": "amzn", "VERSION_ID": "2023"}, "x86_64").kind
        == equip.AMAZON
    )
