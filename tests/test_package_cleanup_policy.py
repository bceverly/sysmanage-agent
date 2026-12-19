# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The fleet cleanup policy in a package cleanup (ROADMAP 27.8 S5):
``never_remove``, ``orphans`` off, package sizes, and the package cache --
measured always, cleaned only after a removal that took no kernel."""

import asyncio
from pathlib import Path
from unittest.mock import patch

import pytest

from src.sysmanage_agent.operations import package_cleanup as pc
from src.sysmanage_agent.operations import package_cleanup_backends as be
from src.sysmanage_agent.operations import package_cleanup_caches as caches

# 28.16: commands carry ``sudo -n`` only for an unprivileged agent.
pytestmark = pytest.mark.usefixtures("unprivileged_sudo")
from src.sysmanage_agent.operations import package_cleanup_policy as pol

AUTOREMOVE = """NOTE: This is only a simulation!
Purg linux-image-6.8.0-139-generic [6.8.0-139.139]
Purg libfoo1 [1.2-3]
Purg tcl8.6 [8.6.14]
"""
DPKG = (
    "linux-image-6.8.0-139-generic\tii \t14336\n"
    "linux-image-6.8.0-151-generic\tii \t14400\n"
    "libfoo1\tii \t100\n"
    "tcl8.6\tii \t\n"
)
KEEP = {"6.8.0-151"}
DPKG_NAMES = [line.split("\t")[0] for line in DPKG.splitlines()]


class _Apt(pc.PackageCleanup):
    """apt and dpkg answered from strings; records what ran."""

    def __init__(self, clean_answer=(0, "")):
        super().__init__(agent_instance=None)
        self.ran = []
        self.clean_answer = clean_answer

    async def _run(self, argv):
        self.ran.append(argv)
        if argv[:3] == ["apt-get", "-s", "autoremove"]:
            return 0, AUTOREMOVE
        if argv[0] == "dpkg-query":
            return 0, DPKG
        if argv[:3] == ["apt-get", "-s", "remove"]:
            return 0, "".join(f"Purg {n} [1]\n" for n in argv[4:])
        if argv == ["sudo", "-n", "apt-get", "clean"]:
            return self.clean_answer
        return 0, ""


def _execute(cleanup, parameters, cache_dir, backend=None, keep=None):
    cleanup._backend = lambda: backend  # pylint: disable=protected-access
    roots = {"apt": ((str(cache_dir),), ".deb", False)}
    with patch.object(pc, "_unsupported_text", return_value=None), patch.object(
        pc, "protected_abis", return_value=set(keep or KEEP)
    ), patch.object(pc, "boot_path_problems", return_value=[]), patch.dict(
        caches.CACHES, roots
    ):
        return asyncio.run(cleanup.execute(parameters))


@pytest.fixture(name="apt_cache")
def _apt_cache(tmp_path):
    (tmp_path / "a.deb").write_bytes(b"x" * 1000)
    (tmp_path / "b.deb").write_bytes(b"x" * 24)
    (tmp_path / "lock").write_bytes(b"x" * 7)
    (tmp_path / "partial").mkdir()
    (tmp_path / "partial" / "c.deb").write_bytes(b"x" * 500)
    return tmp_path


def test_patterns_are_strings_bounded_in_length_and_count():
    long = "x" * 129
    assert pol.patterns_from(["a*", 3, None, "", long, "b"]) == ("a*", "b")
    assert pol.patterns_from("tcl*") == ()
    assert pol.patterns_from(None) == ()
    assert len(pol.patterns_from([f"p{i}" for i in range(500)])) == 200


def test_never_remove_matches_name_and_base_name():
    policy = pol.Policy(["tcl", "linux-image-*"])
    assert policy.never("tcl-8.6.16")  # base name, a BSD package
    assert policy.never("linux-image-6.8.0-139-generic")
    assert not policy.never("tclx")
    assert not pol.Policy().never("tcl")
    assert pol.Policy(["TCL"]).never("tcl") is False  # case matters


def test_no_policy_plans_exactly_as_before():
    names = pc.simulated_removals(AUTOREMOVE)
    installed = list(DPKG_NAMES)
    assert pc.build_plan(names, installed, KEEP) == pc.build_plan(
        names, installed, KEEP, pol.Policy.from_parameters({})
    )


def test_build_plan_honors_never_remove_and_orphans_off():
    names = pc.simulated_removals(AUTOREMOVE)
    policy = pol.Policy(["tcl*", "linux-image-6.8.0-139-*"], orphans=False)
    remove, kept = pc.build_plan(names, DPKG_NAMES, KEEP, policy)
    assert remove == []
    reasons = {k["name"]: (k["reason"], k["kernel"]) for k in kept}
    assert reasons["tcl8.6"] == ("never_remove", None)
    assert reasons["linux-image-6.8.0-139-generic"] == ("never_remove", "6.8.0-139")
    assert reasons["libfoo1"] == ("orphans_off", None)
    assert reasons["linux-image-6.8.0-151-generic"] == ("protected", "6.8.0-151")


def test_orphans_off_still_removes_old_kernels(apt_cache):
    result = _execute(_Apt(), {"mode": "plan", "orphans": False}, apt_cache)
    assert result["status"] == "planned"
    assert [p["name"] for p in result["packages"]] == ["linux-image-6.8.0-139-generic"]
    assert {k["name"] for k in result["kept"] if k["reason"] == "orphans_off"} == {
        "libfoo1",
        "tcl8.6",
    }


def test_apply_re_plans_with_never_remove(apt_cache):
    cleanup = _Apt()
    result = _execute(cleanup, {"mode": "apply", "approve_plan": True,
                                "never_remove": ["libfoo*"]}, apt_cache)  # fmt: skip
    assert result["status"] == "done"
    removal = [a for a in cleanup.ran if a[:3] == ["sudo", "-n", "apt-get"]][0]
    assert "libfoo1" not in removal and "tcl8.6" in removal


def test_apt_plan_has_sizes_and_cache_measured(apt_cache):
    result = _execute(_Apt(), {"mode": "plan"}, apt_cache)
    sizes = {p["name"]: p.get("bytes") for p in result["packages"]}
    assert sizes == {
        "linux-image-6.8.0-139-generic": 14336 * 1024,
        "libfoo1": 100 * 1024,
        "tcl8.6": None,  # dpkg gave no size: left out, not 0
    }
    assert result["reclaimable_bytes"] == 14436 * 1024
    assert result["cache_bytes"] == 1024  # partial/ and non-.deb not counted
    assert result["cache_status"] == "not_requested"
    assert "cache_error" not in result


def test_plan_with_clean_caches_is_planned_and_changes_nothing(apt_cache):
    cleanup = _Apt()
    result = _execute(cleanup, {"mode": "plan", "clean_caches": True}, apt_cache)
    assert result["cache_status"] == "planned"
    assert ["sudo", "-n", "apt-get", "clean"] not in cleanup.ran


def test_cache_kept_when_the_apply_removed_a_kernel(apt_cache):
    cleanup = _Apt()
    result = _execute(cleanup, {"mode": "apply", "approve_plan": True,
                                "clean_caches": True}, apt_cache)  # fmt: skip
    assert result["status"] == "done"
    assert result["cache_status"] == "kept_kernel_removed"
    assert ["sudo", "-n", "apt-get", "clean"] not in cleanup.ran


def test_cache_cleaned_after_a_removal_without_kernels(apt_cache):
    cleanup = _Apt()
    result = _execute(cleanup, {"mode": "apply", "approved": ["libfoo1"],
                                "clean_caches": True}, apt_cache)  # fmt: skip
    assert result["status"] == "done"
    assert result["cache_status"] == "cleaned" and result["cache_bytes"] == 1024
    assert cleanup.ran[-1] == ["sudo", "-n", "apt-get", "clean"]


def test_cache_cleaned_when_nothing_was_approved(apt_cache):
    cleanup = _Apt()
    result = _execute(cleanup, {"mode": "apply", "approved": [],
                                "clean_caches": True}, apt_cache)  # fmt: skip
    assert result["status"] == "done" and result["packages"] == []
    assert result["reclaimable_bytes"] == 0
    assert result["cache_status"] == "cleaned"


def test_a_failed_clean_keeps_the_removal_status(apt_cache):
    cleanup = _Apt(clean_answer=(100, "E: Could not get lock\n"))
    result = _execute(cleanup, {"mode": "apply", "approved": ["libfoo1"],
                                "clean_caches": True}, apt_cache)  # fmt: skip
    assert result["status"] == "done"
    assert result["cache_status"] == "failed"
    assert result["cache_error"] == "E: Could not get lock"


def test_cache_never_cleaned_after_a_refused_apply(apt_cache):
    class _Refusing(_Apt):
        async def _run(self, argv):
            if argv[:3] == ["apt-get", "-s", "remove"]:
                self.ran.append(argv)
                return 0, "Purg libfoo1 [1]\nPurg linux-generic [1]\n"
            return await super()._run(argv)

    cleanup = _Refusing()
    result = _execute(cleanup, {"mode": "apply", "approved": ["libfoo1"],
                                "clean_caches": True}, apt_cache)  # fmt: skip
    assert result["status"] == "refused"
    assert result["cache_status"] == "skipped"
    assert ["sudo", "-n", "apt-get", "clean"] not in cleanup.ran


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


RPM_SIZES = (
    "kernel-core\tkernel-core-6.19.10-300.fc44.x86_64\t1000\n"
    "kernel-core\tkernel-core-7.3.6-200.fc44.x86_64\t2000\n"
    "tree\ttree-2.2.1-4.fc44.x86_64\t120000\n"
    "bash\tbash-5.3-1.fc44.x86_64\tbad\n"
)
RPM_QA = (
    "kernel-core\tkernel-core-6.19.10-300.fc44.x86_64\n"
    "kernel-core\tkernel-core-7.3.6-200.fc44.x86_64\n"
)
DNF_AUTOREMOVE = """\
Package Arch   Version        Repository      Size
Removing:
 tree   x86_64 0:2.2.1-4.fc44 fedora     120.0 KiB
"""


def test_rpm_sizes_map_idents_and_single_names():
    sizes = pol.rpm_sizes(RPM_SIZES)
    assert sizes["kernel-core-6.19.10-300.fc44.x86_64"] == 1000
    assert sizes["tree"] == 120000 and sizes["tree-2.2.1-4.fc44.x86_64"] == 120000
    assert "kernel-core" not in sizes  # two instances: no plain-name size
    assert "bash" not in sizes


def test_dnf_plan_sizes_never_remove_and_reclaimable(tmp_path):
    run = _runner({"autoremove": (1, DNF_AUTOREMOVE),
                   "%{SIZE}": (0, RPM_SIZES), "rpm -qa": (0, RPM_QA),
                   "remove --assumeno": (1, DNF_AUTOREMOVE + " kernel-core x 0:1 f 1 M\n")})  # fmt: skip
    backend = be.Dnf(run, "Linux")
    cleanup = pc.PackageCleanup(None)
    with patch.dict(caches.CACHES, {"dnf": ((str(tmp_path),), ".rpm", True)}):
        result = _execute(cleanup, {"mode": "plan"}, tmp_path, backend, {"7.3.6-200"})
    assert result["status"] == "planned"
    assert {p["name"]: p["bytes"] for p in result["packages"]} == {
        "tree": 120000, "kernel-core-6.19.10-300.fc44.x86_64": 1000}  # fmt: skip
    assert result["reclaimable_bytes"] == 121000
    assert result["cache_bytes"] == 0 and result["cache_status"] == "not_requested"
    kept = _execute(pc.PackageCleanup(None),
                    {"mode": "plan", "never_remove": ["kernel-core*"], "orphans": False},
                    tmp_path, be.Dnf(run, "Linux"), {"7.3.6-200"})  # fmt: skip
    assert kept["packages"] == [] and kept["reclaimable_bytes"] == 0
    assert {k["name"]: k["reason"] for k in kept["kept"]}[
        "kernel-core-6.19.10-300.fc44.x86_64"] == "never_remove"  # fmt: skip


def test_a_size_lookup_that_fails_never_fails_the_plan():
    async def boom(_argv):
        raise OSError("no rpm")

    assert asyncio.run(pol.package_sizes(boom, "dnf", ["tree"])) == {}
    assert asyncio.run(pol.package_sizes(boom, "pkgin", ["tree"])) == {}
    assert asyncio.run(pol.package_sizes(boom, "dnf", [])) == {}
    assert pol.reclaimable([{"name": "x"}]) is None
    assert pol.reclaimable([]) == 0


def test_pacman_and_freebsd_sizes():
    out = ("Name            : tree\nVersion         : 2.2\n"
           "Installed Size  : 1.50 MiB\n\nName            : lsof\n"
           "Installed Size  : 312.00 KiB\n\nName : odd\nInstalled Size : lots\n")  # fmt: skip
    assert pol.pacman_sizes(out) == {"tree": 1572864, "lsof": 319488}
    assert pol.human_bytes("12 B") == 12 and pol.human_bytes("2 GiB") == 2 * 1024**3
    run = _runner({"pacman -Qi": (1, out)})
    assert asyncio.run(pol.package_sizes(run, "pacman", ["tree"]))["tree"] == 1572864
    assert run.calls[0][:3] == ["env", "LC_ALL=C", "pacman"]
    assert pol.pkg_sizes("lsof\t412345\nsudo\t\nbad\n") == {"lsof": 412345}
    run = _runner({"pkg query": (0, "lsof\t412345\n")})
    assert asyncio.run(pol.package_sizes(run, "pkg", ["lsof"])) == {"lsof": 412345}
    assert run.calls[0] == ["pkg", "query", "%n\t%sb"]


def test_cached_bytes_skips_symlinks_and_unreadable(tmp_path):
    sub = tmp_path / "All"
    sub.mkdir()
    (sub / "lsof-4.99.pkg").write_bytes(b"x" * 300)
    (tmp_path / "lsof.pkg").symlink_to(sub / "lsof-4.99.pkg")
    assert caches.cached_bytes((str(tmp_path), "/nonexistent"), ".pkg", True) == 300
    with patch.object(caches.os, "listdir", side_effect=PermissionError("no")):
        assert caches.cached_bytes((str(tmp_path),), ".pkg", False) is None


def test_brew_estimates():
    say = "==> This operation would free approximately {} of disk space.\n"
    assert caches.brew_bytes(say.format("1.2GB")) == int(1.2 * 1024**3)
    assert caches.brew_bytes(say.format("512KB")) == 512 * 1024
    assert caches.brew_bytes(say.format("90B")) == 90
    assert caches.brew_bytes("") == 0


def test_brew_measures_and_cleans_as_the_owner():
    run = _runner({"--dry-run": (0, "would free approximately 3MB of disk space")})
    backend = be.Brew(run, "Darwin")
    backend._as_owner = lambda argv: ["sudo", "-n", "-u", "me", "-H", "brew"] + argv
    done = {"status": "done", "packages": []}
    step = asyncio.run(caches.cache_step("brew", run, backend, "apply", True, done))
    assert step == {"cache_bytes": 3 * 1024**2, "cache_status": "cleaned"}
    assert run.calls[-1] == ["sudo", "-n", "-u", "me", "-H", "brew", "cleanup", "-s"]


@pytest.mark.parametrize("kind, argv", [
    ("dnf", ["dnf", "clean", "packages"]),
    ("zypper", ["zypper", "-n", "clean"]),
    ("pkg", ["pkg", "clean", "-ay"]),
])  # fmt: skip
def test_clean_commands_are_elevated(kind, argv, unprivileged_sudo):
    # pylint: disable=unused-argument
    backend = be.Backend(None, "FreeBSD" if kind == "pkg" else "Linux")
    assert caches.clean_argv(kind, backend) == ["sudo", "-n"] + argv
    assert caches.clean_argv("apt", None) == ["sudo", "-n", "apt-get", "clean"]


@pytest.mark.parametrize("kind", [None, "pacman", "pkgin", "pkg_delete", "dism"])
def test_unsupported_caches(kind):
    step = asyncio.run(caches.cache_step(kind, None, None, "apply", True, {}))
    assert step == {"cache_bytes": None, "cache_status": "unsupported"}


def test_cache_statuses_without_cleaning():
    status = caches._status_without_cleaning  # pylint: disable=protected-access
    assert status("plan", False, {}) == "not_requested"
    assert status("plan", True, {}) == "planned"
    assert status("apply", False, {"status": "done"}) == "not_requested"
    for failed in ("refused", "failed", "boot_path_broken"):
        assert status("apply", True, {"status": failed}) == "skipped"
    kernel = {"status": "done", "packages": [{"reason": "old_kernel"}]}
    assert status("apply", True, kernel) == "kept_kernel_removed"
    assert status("apply", True, {"status": "done", "packages": []}) is None


def test_freebsd_sudoers_grants_exactly_pkg_clean():
    sudoers = (Path(__file__).resolve().parents[1] / "installer" / "freebsd"
               / "sysmanage-agent.sudoers").read_text(encoding="utf-8")  # fmt: skip
    rules = sudoers.splitlines()
    # pkg only through the root helper's run (28.3, 2026-12-18).
    assert not [r for r in rules if not r.startswith("#") and "/sbin/pkg " in r]
    # pylint: disable-next=import-outside-toplevel
    from tests.agent_run_policy import refusal

    assert refusal(["pkg", "clean", "-ay"], "FreeBSD") is None
    assert refusal(["pkg", "clean", "-ay", "/tmp"], "FreeBSD")
