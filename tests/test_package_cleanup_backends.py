# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Package cleanup beyond apt (2026-12-01): each package manager's own dry
run, read as measured in the S0 spike (outputs below are real ones,
trimmed), and the same rules -- protected kernels kept, nothing removed
that the simulation did not name, never what the agent relies on."""

import asyncio

import pytest

from src.sysmanage_agent.operations import package_cleanup as pc
from src.sysmanage_agent.operations import package_cleanup_backends as be

DNF_AUTOREMOVE = """\
Package Arch   Version        Repository      Size
Removing:
 tree   x86_64 0:2.2.1-4.fc44 fedora     120.0 KiB

Transaction Summary:
 Removing:           1 package
Operation aborted by the user.
"""
DNF_KERNEL_SIM = """\
Package              Arch   Version            Repository      Size
Removing:
 kernel-core         x86_64 0:6.19.10-300.fc44 fedora      98.5 MiB
Removing dependent packages:
 kernel-modules-core x86_64 0:6.19.10-300.fc44 fedora      71.2 MiB

Transaction Summary:
 Removing:           2 packages
"""
RPM_QA = (
    "kernel-core\tkernel-core-6.19.10-300.fc44.x86_64\n"
    "kernel-core\tkernel-core-7.3.6-200.fc44.x86_64\n"
    "kernel-modules-core\tkernel-modules-core-6.19.10-300.fc44.x86_64\n"
    "kernel-modules-core\tkernel-modules-core-7.3.6-200.fc44.x86_64\n"
    "kernel-headers\tkernel-headers-7.3.6-200.fc44.x86_64\n"
    "bash\tbash-5.3-1.fc44.x86_64\n"
)
FREEBSD = """\
Checking integrity... done (0 conflicting)
Installed packages to be REMOVED:
\tlsof: 4.99.5,8
\tsudo: 1.9.17p2
\tpy311-yaml: 6.0.2
"""


def _runner(answers):
    calls = []

    async def run(argv):
        calls.append(argv)
        for key, answer in answers.items():
            if key in " ".join(argv):
                return answer
        return (0, "")

    run.calls = calls
    return run


def _cleanup(backend):
    cleanup = pc.PackageCleanup(None)
    cleanup._backend = lambda: backend  # pylint: disable=protected-access
    return cleanup


def test_dnf_reads_its_tables_and_kernel_sets():
    assert be._table_rows(DNF_AUTOREMOVE) == [
        "tree"
    ]  # pylint: disable=protected-access
    assert be._table_rows(DNF_KERNEL_SIM) == [
        "kernel-core",
        "kernel-modules-core",
    ]  # pylint: disable=protected-access
    run = _runner({"autoremove": (1, DNF_AUTOREMOVE), "rpm -qa": (0, RPM_QA),
                   "remove --assumeno": (1, DNF_KERNEL_SIM + DNF_AUTOREMOVE)})  # fmt: skip
    backend = be.Dnf(run, "Linux")
    plan = asyncio.run(
        _cleanup(backend)._plan_with(backend, {"7.3.6-200"})
    )  # pylint: disable=protected-access
    assert plan["status"] == "planned"
    assert [p["name"] for p in plan["packages"]] == [
        "tree", "kernel-core-6.19.10-300.fc44.x86_64",
        "kernel-modules-core-6.19.10-300.fc44.x86_64",
    ]  # fmt: skip
    # The newest kernel is kept, and kernel-headers is never a kernel's own.
    assert {k["name"] for k in plan["kept"]} == {
        "kernel-core-7.3.6-200.fc44.x86_64",
        "kernel-modules-core-7.3.6-200.fc44.x86_64",
    }


def test_a_simulation_that_takes_more_is_refused():
    run = _runner({"autoremove": (1, DNF_AUTOREMOVE), "rpm -qa": (0, ""),
                   "remove --assumeno": (1, DNF_KERNEL_SIM)})  # fmt: skip
    backend = be.Dnf(run, "Linux")
    plan = asyncio.run(
        _cleanup(backend)._plan_with(backend, set())
    )  # pylint: disable=protected-access
    assert plan["status"] == "refused" and "kernel-core" in plan["error"]


def test_freebsd_never_offers_what_the_agent_needs():
    run = _runner({"autoremove": (0, FREEBSD), "delete -n": (0, FREEBSD)})
    backend = be.FreeBsdPkg(run, "FreeBSD")
    plan = asyncio.run(
        _cleanup(backend)._plan_with(backend, set())
    )  # pylint: disable=protected-access
    assert [p["name"] for p in plan["packages"]] == ["lsof"]
    assert {k["name"]: k["reason"] for k in plan["kept"]} == {
        "sudo": "agent_needs",
        "py311-yaml": "agent_needs",
    }


def test_apply_removes_exactly_the_plan_and_nothing_else():
    run = _runner({"pacman -Qdtq": (0, "tree\n"), "--print": (0, "tree\n")})
    backend = be.Pacman(run, "Linux")
    done = asyncio.run(
        _cleanup(backend)._apply_with(backend, set(), ["tree", "bash"], False)
    )  # pylint: disable=protected-access
    assert done["status"] == "done"
    removal = [c for c in run.calls if "-Rns" in c][0]
    assert removal[-2:] == ["--noconfirm", "tree"]  # bash was never planned


def test_openbsd_unneeded_is_leaves_not_installed_by_hand():
    run = _runner({"pkg_info -q -t": (0, "ruby-3.3.12\nvim-9.1\n"),
                   "pkg_info -q -m": (0, "vim-9.1\nbash-5.2\n")})  # fmt: skip
    assert asyncio.run(be.OpenBsd(run, "OpenBSD").unneeded()) == ["ruby-3.3.12"]


def test_netbsd_reads_pkgin_autoremove():
    out = (
        "2 packages to be autoremoved:\ngcc12-libs-12.5.0nb4\npy313-pyparsing-3.3.2\n\n"
    )
    run = _runner({"autoremove": (0, out)})
    assert asyncio.run(be.NetBsd(run, "NetBSD").unneeded()) == [
        "gcc12-libs-12.5.0nb4",
        "py313-pyparsing-3.3.2",
    ]
    assert be.agent_needs("py313-pyparsing-3.3.2")


def test_windows_cleans_its_component_store_only_when_windows_says_so():
    yes = "Number of Reclaimable Packages : 10\nComponent Store Cleanup Recommended : Yes\n"
    run = _runner({"AnalyzeComponentStore": (0, yes)})
    backend = be.WindowsComponentStore(run, "Windows")
    assert asyncio.run(backend.unneeded()) == [be.COMPONENT_STORE]
    assert "/StartComponentCleanup" in backend.remove_argv([be.COMPONENT_STORE])
    assert "/ResetBase" not in backend.remove_argv([be.COMPONENT_STORE])
    run_no = _runner({"AnalyzeComponentStore": (0, yes.replace("Yes", "No"))})
    assert asyncio.run(be.WindowsComponentStore(run_no, "Windows").unneeded()) == []


@pytest.mark.parametrize("name, needed", [
    ("sudo", True), ("doas-6.8", True), ("py311-cryptography", True),
    ("python312-3.12.14", True), ("ca_root_nss", True), ("lsof", False),
    ("gtar", False), ("tree", False), ("gcc12-libs-12.5.0nb4", False),
])  # fmt: skip
def test_what_the_agent_needs(name, needed):
    assert be.agent_needs(name) is needed


def test_every_platform_with_a_package_manager_is_supported():
    which = {"dnf": "/usr/bin/dnf"}.get
    assert isinstance(be.detect(None, "Linux", which), be.Dnf)
    assert isinstance(be.detect(None, "Windows", lambda _t: None),
                      be.WindowsComponentStore)  # fmt: skip
    assert be.detect(None, "Linux", lambda _t: None) is None  # Alpine: cache only


def test_apt_keeps_what_the_agent_needs_too():
    remove, kept = pc.build_plan(["libfoo1", "sudo", "python3-yaml"], [], set())
    assert [p["name"] for p in remove] == ["libfoo1"]
    assert {k["name"] for k in kept if k["reason"] == "agent_needs"} == {
        "sudo",
        "python3-yaml",
    }
