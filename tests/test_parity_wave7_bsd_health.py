# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 wave 7: FreeBSD base-system patches (A23) and package
manager health on SUSE, OpenBSD and NetBSD (C20)."""

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.sysmanage_agent.collection import package_manager_health as pmh
from src.sysmanage_agent.collection import update_detection_freebsd_base as fb
from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector
from tests.agent_run_policy import refusal
from tests.sudoers_rules import allows

pytestmark = pytest.mark.usefixtures("unprivileged_sudo")

FETCH = """Looking up update.FreeBSD.org mirrors... 3 mirrors found.
Fetching metadata signature for 14.3-RELEASE from update1.freebsd.org... done.
Inspecting system... done.

The following files will be updated as part of updating to
14.3-RELEASE-p4:
/bin/freebsd-version
/boot/kernel/kernel
/usr/lib/libc.so.7
"""


def _done(code=0, out="", err=""):
    return SimpleNamespace(returncode=code, stdout=out, stderr=err)


# --- A23: freebsd-update --------------------------------------------------------


def test_parse_fetch_reads_the_target_and_the_kernel():
    parsed = fb.parse_fetch(FETCH)
    assert parsed["target"] == "14.3-RELEASE-p4"
    assert "/boot/kernel/kernel" in parsed["files"]
    assert parsed["kernel"] is True
    assert (
        fb.parse_fetch("No updates needed to update system to 14.3-RELEASE-p4.")[
            "target"
        ]
        is None
    )


def _detector():
    with patch("platform.system", return_value="FreeBSD"):
        return BSDUpdateDetector()


def test_a_waiting_patch_level_becomes_one_row():
    calls = []

    def run(argv, *_a, **_k):
        calls.append(argv)
        return _done(0, FETCH) if "fetch" in argv else _done(0)

    detector = _detector()
    with patch.object(fb, "run_privileged", side_effect=run), patch.object(
        fb, "_version", return_value="14.3-RELEASE-p2"
    ), patch.object(fb, "upgrade_pending", return_value=False):
        detector._detect_freebsd_base_updates()
    row = detector.available_updates[-1]
    assert row["package_manager"] == "freebsd-update"
    assert row["available_version"] == "14.3-RELEASE-p4"
    assert row["current_version"] == "14.3-RELEASE-p2"
    assert row["requires_reboot"] is True and row["is_system_update"] is True
    assert calls[0] == ["freebsd-update", "--not-running-from-cron", "fetch"]
    assert calls[1] == ["freebsd-update", "updatesready"]


def test_nothing_waiting_adds_no_row():
    detector = _detector()
    with patch.object(
        fb, "run_privileged", side_effect=lambda argv, *a, **k: _done(
            2 if "updatesready" in argv else 0, "")
    ), patch.object(fb, "upgrade_pending", return_value=False):  # fmt: skip
        detector._detect_freebsd_base_updates()
    assert not detector.available_updates


def test_a_failed_fetch_or_a_pending_upgrade_adds_no_row():
    detector = _detector()
    with patch.object(fb, "run_privileged", return_value=_done(1, "", "no net")), \
            patch.object(fb, "upgrade_pending", return_value=False):  # fmt: skip
        detector._detect_freebsd_base_updates()
    with patch.object(fb, "run_privileged") as run, patch.object(
        fb, "upgrade_pending", return_value=True
    ):
        detector._detect_freebsd_base_updates()
        run.assert_not_called()
    with patch.object(fb, "run_privileged", side_effect=OSError("gone")), \
            patch.object(fb, "upgrade_pending", return_value=False):  # fmt: skip
        detector._detect_freebsd_base_updates()
    assert not detector.available_updates


def test_apply_fetches_installs_and_asks_for_a_reboot_for_a_new_kernel():
    detector = _detector()
    results = {"updated_packages": [], "failed_packages": [], "requires_reboot": False}
    versions = {"-k": "14.3-RELEASE-p4", "-r": "14.3-RELEASE-p2"}
    with patch.object(fb, "run_privileged", return_value=_done(0, FETCH)) as run, \
            patch.object(fb, "_version", side_effect=versions.get), \
            patch.object(fb, "upgrade_pending", return_value=False):  # fmt: skip
        detector._process_bsd_manager_updates(
            "freebsd-update", [{"package_name": "freebsd-base"}], results
        )
    assert run.call_args_list[-1].args[0][-1] == "install"
    assert results["updated_packages"][0]["package_manager"] == "freebsd-update"
    assert results["requires_reboot"] is True


@pytest.mark.parametrize(
    "outcome, error",
    [
        (_done(1, "", "boom"), "boom"),
        (_done(2, "No updates are available to install."), None),
        (subprocess.TimeoutExpired("x", 1), "timed out"),
    ],
)
def test_apply_outcomes(outcome, error):
    detector = _detector()

    def run(argv, *_a, **_k):
        if argv[-1] == "install":
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        return _done(0, FETCH)

    with patch.object(fb, "run_privileged", side_effect=run), patch.object(
        fb, "upgrade_pending", return_value=False
    ):
        found = detector._install_base_patches()
    assert (found is None) if error is None else (error in found)


def test_apply_refuses_while_a_release_upgrade_waits():
    detector = _detector()
    results = {"updated_packages": [], "failed_packages": [], "requires_reboot": False}
    with patch.object(fb, "upgrade_pending", return_value=True):
        detector._apply_freebsd_base_updates(
            [{"package_name": "freebsd-base"}], results
        )
    assert results["failed_packages"] and not results["updated_packages"]


def test_upgrade_pending_reads_the_marker(tmp_path):
    from src.sysmanage_agent.operations import release_upgrade_resume as resume

    with patch.object(resume, "_state_dir", return_value=str(tmp_path)):
        assert fb.upgrade_pending() is False
        (tmp_path / resume.MARKER_NAME).write_text("{}")
        assert fb.upgrade_pending() is True


def test_freebsd_detection_calls_the_base_patch_check():
    detector = _detector()
    with patch("platform.system", return_value="FreeBSD"), patch.object(
        detector, "_detect_freebsd_version_upgrades"
    ), patch.object(detector, "_detect_freebsd_base_updates") as base, patch.object(
        detector, "_detect_package_managers", return_value=[]
    ):
        detector.detect_updates()
    base.assert_called_once()


def test_the_freebsd_sudoers_allows_every_freebsd_update_argv():
    for words in (["--not-running-from-cron", "fetch"], ["updatesready"],
                  ["--not-running-from-cron", "install"]):  # fmt: skip
        # 28.3: through the root helper's run (its own merge-free conf).
        assert refusal(["/usr/sbin/freebsd-update", *words], "FreeBSD") is None


# --- C20: zypper, pkg_check, pkg_admin --------------------------------------------


def _which(*present):
    return lambda name: f"/usr/bin/{name}" if name in present else None


def test_each_os_finds_its_manager():
    assert pmh._manager(_which("zypper"), "Linux") == "zypper"
    assert pmh._manager(_which("dnf", "zypper"), "Linux") == "dnf"
    assert pmh._manager(_which("pkg_check"), "OpenBSD") == "pkg_add"
    assert pmh._manager(_which("pkg_admin"), "NetBSD") == "pkgsrc"
    assert pmh._manager(_which(), "Darwin") is None


@pytest.mark.parametrize(
    "out, code, reason",
    [
        ("Dependencies of all installed packages are satisfied.", 0, None),
        ("System management is locked by the application with pid 7", 7, None),
        ("Problem: 1: nothing provides 'libfoo' needed by bar", 4, "Problem: 1"),
        ("The following 2 NEW packages are going to be installed:", 0,
         "Installed packages have unmet dependencies"),
        ("weird failure", 1, "weird failure"),
        ("", 0, None),
    ],
)  # fmt: skip
def test_zypper_verify(out, code, reason):
    seen = []

    def run(argv, _timeout):
        seen.append(argv)
        return code, out

    found = pmh._zypper_problem(run, None)
    assert seen[0][:3] == ["sudo", "-n", "zypper"] and "--dry-run" in seen[0]
    assert (found is None) if reason is None else (reason in found)


@pytest.mark.parametrize(
    "probe, out, code, reason",
    [
        (pmh._pkg_check_problem, "Packing-list sanity: ok\nFiles from packages: ok", 0, None),
        (pmh._pkg_check_problem, "Direct dependencies: ok\nfoo-1.0: missing file /x", 0,
         "missing file"),
        (pmh._pkg_admin_problem, "Checked 120 files from 4 packages.", 0, None),
        (pmh._pkg_admin_problem, "pkg_admin: /usr/pkg/bin/x fails MD5 checksum", 1,
         "fails MD5"),
        (pmh._pkg_admin_problem, "something odd", 1, "something odd"),
    ],
)  # fmt: skip
def test_bsd_package_database_checks(probe, out, code, reason):
    seen = []

    def run(argv, timeout):
        seen.append((argv, timeout))
        return code, out

    found = probe(run, None)
    assert seen[0][1] == pmh.VERIFY_SECONDS
    assert (found is None) if reason is None else (reason in found)


def test_check_reports_a_bsd_problem_as_not_repairable():
    with patch.object(pmh, "_PROBES", {"pkgsrc": lambda run, listdir: "bad"}):
        found = pmh.check(which=_which("pkg_admin"), system="NetBSD")
    assert found == {"manager": "pkgsrc", "needs_repair": True, "reason": "bad",
                     "repairable": False}  # fmt: skip


def test_the_checks_run_in_the_c_locale():
    with patch.object(pmh.subprocess, "run", return_value=_done(0, "x")) as run:
        pmh._run(["true"], 5)
    assert run.call_args.kwargs["env"]["LC_ALL"] == "C"


def test_the_netbsd_sudoers_and_openbsd_doas_allow_the_checks():
    assert allows("netbsd", ["/usr/sbin/pkg_admin", "check"])
    assert allows("netbsd", ["/usr/pkg/sbin/pkg_admin", "check"])
    assert not allows("netbsd", ["/usr/sbin/pkg_admin", "delete", "x"])
    assert refusal(["/usr/bin/zypper", "--non-interactive", "--no-refresh",
                    "verify", "--dry-run"], "Linux", ("suse",)) is None  # fmt: skip
    from pathlib import Path

    doas = (Path(__file__).resolve().parent.parent
            / "installer/openbsd/files/sysmanage_agent.doas").read_text()  # fmt: skip
    assert "cmd /usr/sbin/pkg_check args -I -n -x" in doas


def test_a_slow_bsd_verify_is_kept_until_the_package_database_changes():
    # t480, 2026-12-20: pkg_check took 11 minutes inside every hourly check.
    calls = []

    def run(argv, _timeout):
        calls.append(argv)
        return 0, ""

    later = 30.0 + pmh.VERIFY_CACHE_SECONDS
    clock = iter([0.0, 10.0, 20.0, later, later])
    stamps = iter([1.0, 1.0, 2.0, 2.0])

    def tick():
        return next(clock)

    with patch.object(pmh, "_db_stamp", side_effect=lambda _t: next(stamps)):
        argv = ["pkg_check", "-I", "-n", "-x"]
        assert (
            pmh._bsd_problem(run, argv, tick) is None
        )  # pylint: disable=protected-access
        assert (
            pmh._bsd_problem(run, argv, tick) is None
        )  # kept  # pylint: disable=protected-access
        assert len(calls) == 1
        assert (
            pmh._bsd_problem(run, argv, tick) is None
        )  # database changed  # pylint: disable=protected-access
        assert len(calls) == 2
        assert (
            pmh._bsd_problem(run, argv, tick) is None
        )  # a day later  # pylint: disable=protected-access
        assert len(calls) == 3
