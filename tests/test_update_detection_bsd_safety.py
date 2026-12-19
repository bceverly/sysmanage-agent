# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A detector must not mutate the host it describes (FreeBSD).

``_detect_freebsd_version_upgrades`` used to run
``freebsd-update upgrade -r RELEASE`` -- inside a detection path.

``freebsd-update upgrade`` is not a query: it fetches an entire operating
system release into /var/db/freebsd-update and stages it for install. It is
also interactive, and ``-r RELEASE`` is a literal placeholder rather than a
version, so on FreeBSD 14.4 it sat until the 30-second timeout on every
collection cycle and logged an exception. It only avoided mutating the host
because it was malformed enough to fail.

These tests pin the two properties that matter: detection runs no mutating
command, and the pkg check uses the REMOTE catalog.
"""

import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector

# ``os.geteuid`` is POSIX-only. The sibling file test_update_detection_bsd.py
# skips ENTIRELY on Windows for that reason, but almost nothing here needs it:
# the parse tests and the "a detector must not mutate the host" guard are
# plain Python and are worth running on every platform, since a regression
# there would be just as real on Windows. So the skip is on the ONE test that
# touches geteuid rather than on the file.
_POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32",
    reason="os.geteuid is POSIX-only; the escalation prefix is a BSD concern",
)

# The release index is read over the network (collection/release_targets).
OPENER = "src.sysmanage_agent.collection.release_targets.urllib.request.urlopen"

# Anything here would change the machine rather than describe it.
MUTATING = {
    ("freebsd-update", "upgrade"),
    ("freebsd-update", "install"),
    ("freebsd-update", "fetch"),
    ("pkg", "upgrade"),
    ("pkg", "install"),
    ("pkg", "delete"),
}


def _argv_pairs(calls):
    pairs = set()
    for call in calls:
        argv = call.args[0] if call.args else call.kwargs.get("args")
        if isinstance(argv, (list, tuple)) and len(argv) >= 2:
            pairs.add((str(argv[0]), str(argv[1])))
    return pairs


def test_version_upgrade_detection_runs_nothing_mutating():
    detector = BSDUpdateDetector()
    with patch(
        "src.sysmanage_agent.collection.update_detection_bsd.subprocess.run"
    ) as run:
        with patch(OPENER, side_effect=OSError("offline")):
            detector._detect_freebsd_version_upgrades()  # pylint: disable=protected-access
    assert _argv_pairs(run.call_args_list).isdisjoint(MUTATING)


def test_version_upgrade_detection_claims_nothing_without_evidence():
    """It used to decide on ``"upgrade" in stdout``, which matches usage text
    and most error messages -- a release upgrade reported on no evidence."""
    detector = BSDUpdateDetector()
    detector.available_updates = []
    with patch("src.sysmanage_agent.collection.update_detection_bsd.subprocess.run"):
        with patch(OPENER, side_effect=OSError("offline")):
            detector._detect_freebsd_version_upgrades()  # pylint: disable=protected-access
    assert detector.available_updates == []


def test_the_pkg_check_uses_the_remote_catalog():
    """Without ``-R`` pkg compares against the ports INDEX and fetches it over
    the network: measured at over 400 seconds versus 6 with it, so the timeout
    fired every time and the host reported zero updates while 28 were due.
    The parser underneath matches "remote has", which only -R emits."""
    detector = BSDUpdateDetector()
    with patch(
        "src.sysmanage_agent.collection.update_detection_bsd.subprocess.run"
    ) as run:
        run.return_value.returncode = 0
        run.return_value.stdout = ""
        detector._detect_pkg_updates()  # pylint: disable=protected-access
    version_calls = [
        c.args[0]
        for c in run.call_args_list
        if c.args and c.args[0][:2] == ["pkg", "version"]
    ]
    assert version_calls, "the pkg version check did not run"
    assert "-vRl" in version_calls[0]


class TestPkginReportsOnlyRealUpgrades:
    """``pkgin list -u`` is not an upgrade list -- pkgin has no such flag.

    It ignores ``-u`` and prints the plain installed-package list, byte for
    byte identical to ``pkgin list``. So every installed package was reported
    as having an update available. Measured on NetBSD 10.1 on 2026-09-21: 184
    "updates" on a host with 184 packages installed and 16 genuinely
    upgradable. The old parser's ``available_version: "available"`` placeholder
    was the tell -- the command it read cannot say what you would move to.
    """

    DRY_RUN = (
        "calculating dependencies...done.\n"
        "\n"
        "31 packages to refresh:\n"
        "brotli-1.2.0\n"
        "gmake-4.4.1\n"
        "\n"
        "16 packages to upgrade:\n"
        "chromium-149.0.7827.155nb1\n"
        "gcc12-libs-12.5.0nb4\n"
        "openssl-3.6.3\n"
        "\n"
        "3 packages to install:\n"
        "libfoo-1.0\n"
        "\n"
        "0 to remove, 31 to refresh, 16 to upgrade, 3 to install\n"
    )

    def _parse(self):
        detector = BSDUpdateDetector()
        return detector._parse_pkgin_upgrade_output(  # pylint: disable=protected-access
            self.DRY_RUN
        )

    def test_only_the_upgrade_section_is_read(self):
        """A refresh is a rebuild at the SAME version and an install is a new
        dependency; counting either overstates what an operator must do."""
        names = [u["package_name"] for u in self._parse()]
        assert names == ["chromium", "gcc12-libs", "openssl"]
        assert "brotli" not in names and "libfoo" not in names

    def test_the_target_version_is_real_not_a_placeholder(self):
        by_name = {u["package_name"]: u for u in self._parse()}
        assert by_name["openssl"]["available_version"] == "3.6.3"

    def test_a_hyphenated_package_name_splits_at_the_version(self):
        """pkgsrc names contain hyphens: 'gcc12-libs-12.5.0nb4' is the package
        gcc12-libs at 12.5.0nb4, not gcc12 at 'libs-12.5.0nb4'."""
        by_name = {u["package_name"]: u for u in self._parse()}
        assert by_name["gcc12-libs"]["available_version"] == "12.5.0nb4"

    def test_nothing_to_upgrade_yields_nothing(self):
        detector = BSDUpdateDetector()
        out = detector._parse_pkgin_upgrade_output(  # pylint: disable=protected-access
            "calculating dependencies...done.\n\n0 to remove, 0 to upgrade\n"
        )
        assert out == []

    @_POSIX_ONLY
    def test_escalation_lives_in_one_place(self):
        detector = BSDUpdateDetector()
        with patch("os.geteuid", return_value=0):
            assert detector._pkgin_privileged(  # pylint: disable=protected-access
                ["-n", "upgrade"]
            ) == ["pkgin", "-n", "upgrade"]


class TestARepositoryReportSurvivesItsEdgeCases:
    """The server reads these reports as what the host's repository offers:
    a vulnerability whose fix is not in it is "not in your repository yet",
    not "update available" (2026-12-19).  A report that silently drops an
    upgrade now hides a real fix, so these must hold."""

    def test_one_upgrade_is_still_an_upgrade(self):
        """pkgin's own catalog says "1 package to upgrade:" (pkgin 26.4.0);
        only the plural was matched, so a single upgrade was never reported."""
        detector = BSDUpdateDetector()
        out = detector._parse_pkgin_upgrade_output(  # pylint: disable=protected-access
            "calculating dependencies...done.\n\n"
            "1 package to refresh:\n  brotli-1.2.0\n\n"
            "1 package to upgrade:\n  chromium-157.0.8103.38\n\n"
            "1 package to remove (superseded):\n  oldlib-1.0\n\n"
            "0 to remove, 1 to refresh, 1 to upgrade, 0 to install\n"
        )
        assert [(u["package_name"], u["available_version"]) for u in out] == [
            ("chromium", "157.0.8103.38")
        ]

    @_POSIX_ONLY
    def test_a_refresh_timeout_does_not_end_pkgin_detection(self):
        """Production netbsd, 2026-12-18: ``pkgin update`` timed out, the
        exception ended detection and the report listed no upgrade."""
        detector = BSDUpdateDetector()
        detector.available_updates = []

        def run(cmd, **_kwargs):
            if "update" in cmd:
                raise subprocess.TimeoutExpired(cmd, 60)
            result = Mock(returncode=0, stderr="")
            result.stdout = (
                "2 packages to upgrade:\nchromium-157.0.8103.38\nrclone-1.76.0\n\n"
                if "upgrade" in cmd
                else "chromium-152.0.7977.82nb3 Web browser\n"
            )
            return result

        with patch("subprocess.run", side_effect=run):
            detector._detect_pkgin_updates()  # pylint: disable=protected-access
        assert [u["package_name"] for u in detector.available_updates] == [
            "chromium",
            "rclone",
        ]
        assert detector.available_updates[0]["current_version"] == "152.0.7977.82nb3"

    @_POSIX_ONLY
    def test_a_refresh_timeout_does_not_end_pkg_detection(self):
        detector = BSDUpdateDetector()
        detector.available_updates = []

        def run(cmd, **_kwargs):
            if "update" in cmd:
                raise subprocess.TimeoutExpired(cmd, 60)
            return Mock(
                returncode=0,
                stderr="",
                stdout="curl-8.9.0   <   needs updating (remote has 8.9.1)\n",
            )

        with patch("subprocess.run", side_effect=run), patch(
            "src.sysmanage_agent.collection.update_detection_bsd.package_holds.pkg_locked",
            return_value=set(),
        ):
            detector._detect_pkg_updates()  # pylint: disable=protected-access
        assert [
            (u["package_name"], u["available_version"])
            for u in detector.available_updates
        ] == [("curl", "8.9.1")]
