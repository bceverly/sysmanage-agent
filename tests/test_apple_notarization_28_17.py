# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A Mac installs only packages Apple notarized for SysManage's team
(ROADMAP 28.17): pkgutil's "Notarization:" line, else spctl's assessment;
and since restate 6.0.0.15 ships signed, an unsigned restate package is
refused.  The pkgutil / spctl answers below are macbookair's own
(3.16.1.73, 2026-12-31)."""

import asyncio
import os
import subprocess
import sys

import pytest

from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.core import apple_signature as apple
from src.sysmanage_agent.operations import agent_self_upgrade as up

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="macOS code, POSIX paths"
)

SIGNED = """Package "sysmanage-agent-3.16.1.73-macos.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Signed with a trusted timestamp on: 2026-12-30 20:43:14 +0000
   Certificate Chain:
    1. Developer ID Installer: BCE Associates, Inc. (M2M9W5M6KG)
       Expires: 2028-01-22 17:28:17 +0000
    2. Developer ID Certification Authority
    3. Apple Root CA
"""
NOTARIZED = SIGNED.replace(
    "   Signed with",
    "   Notarization: trusted by the Apple notary service\n   Signed with",
)
SPCTL_OK = """/tmp/x.pkg: accepted
source=Notarized Developer ID
origin=Developer ID Installer: BCE Associates, Inc. (M2M9W5M6KG)
"""


def _run(answers):
    """A synchronous ``argv -> (code, output)`` answering by tool."""
    calls = []

    def run(argv):
        calls.append(argv)
        answer = answers[argv[0]]
        if isinstance(answer, Exception):
            raise answer
        return answer

    run.calls = calls
    return run


def test_pkgutils_notarization_line_is_enough():
    run = _run({apple.PKGUTIL: (0, NOTARIZED)})
    assert apple.pkg_problem("/x.pkg", run) is None
    assert [a[0] for a in run.calls] == [apple.PKGUTIL]


def test_without_the_line_spctl_must_say_notarized_developer_id():
    run = _run({apple.PKGUTIL: (0, SIGNED), apple.SPCTL: (0, SPCTL_OK)})
    assert apple.pkg_problem("/x.pkg", run) is None
    assert run.calls[1] == [apple.SPCTL, "--assess", "--type", "install", "-vv",
                            "/x.pkg"]  # fmt: skip


@pytest.mark.parametrize(
    "code, out",
    [
        (3, "/tmp/x.pkg: rejected\nsource=Unnotarized Developer ID\n"
            "origin=Developer ID Installer: BCE Associates, Inc. (M2M9W5M6KG)\n"),
        (0, "/tmp/x.pkg: accepted\noverride=security disabled\n"),
        (0, SPCTL_OK.replace("M2M9W5M6KG", "OTHERTEAM1")),
        (0, SPCTL_OK.replace("Installer", "Application")),
        (1, SPCTL_OK),
    ],
)  # fmt: skip
def test_anything_spctl_does_not_call_notarized_by_the_team_is_refused(code, out):
    run = _run({apple.PKGUTIL: (0, SIGNED), apple.SPCTL: (code, out)})
    assert "not notarized by Apple" in apple.pkg_problem("/x.pkg", run)


def test_an_spctl_that_cannot_run_is_a_refusal():
    run = _run({apple.PKGUTIL: (0, SIGNED), apple.SPCTL: OSError("gone")})
    assert "notarization could not be checked" in apple.pkg_problem("/x.pkg", run)


def test_a_bad_signature_is_refused_before_spctl_is_asked():
    run = _run({apple.PKGUTIL: (1, "   Status: no signature\n")})
    assert "not signed" in apple.pkg_problem("/x.pkg", run)
    assert len(run.calls) == 1


def test_pkg_notarized_reads_only_pkgutils_line():
    assert apple.pkg_notarized(NOTARIZED)
    assert not apple.pkg_notarized(SIGNED)
    assert not apple.pkg_notarized("")


@posix_only
def test_self_upgrade_refuses_and_deletes_an_unnotarized_package(tmp_path):
    package = tmp_path / "sysmanage-agent-3.16.1.74-macos.pkg"
    package.write_bytes(b"xar!")

    def run(argv, **_kwargs):
        out = SIGNED if argv[0] == apple.PKGUTIL else "rejected\n"
        return subprocess.CompletedProcess(argv, 0 if argv[0] == apple.PKGUTIL else 3,
                                           out, "")  # fmt: skip

    with pytest.raises(up.UpgradeError, match="not notarized"):
        up.check_macos_package(str(package), run)
    assert not package.exists()


# ---------------------------------------------------------------- Equip


def test_unsigned_restate_packages_are_no_longer_accepted():
    assert release.ACCEPT_UNSIGNED_RESTATE_PKG is False


def _equip_run(pkgutil, spctl=(0, SPCTL_OK)):
    calls = []

    async def run(argv):
        calls.append(argv)
        if argv[:2] == [apple.PKGUTIL, "--check-signature"]:
            return pkgutil
        if argv[0] == apple.SPCTL:
            return spctl
        if argv[:2] == [apple.PKGUTIL, "--expand-full"]:
            path = os.path.join(argv[3], "r.pkg/Payload/usr/local/sbin/restate")
            os.makedirs(os.path.dirname(path))
            with open(path, "wb") as handle:
                handle.write(b"\xcf\xfa\xed\xfe")
        return 0, ""

    run.calls = calls
    return run


def _check(tmp_path, run):
    package = tmp_path / "restate-6.0.0.15-macos-universal.pkg"
    package.write_bytes(b"xar!")
    return asyncio.run(
        release.macos_signature_failure(str(package), run, str(tmp_path))
    )


@posix_only
def test_equip_refuses_an_unsigned_restate_package_by_default(tmp_path):
    run = _equip_run((1, 'Package "x.pkg":\n   Status: no signature\n'))
    failure = _check(tmp_path, run)
    assert failure["reason"] == "signature_refused"
    assert "not signed" in failure["detail"]


@posix_only
def test_equip_asks_spctl_when_pkgutil_shows_no_notarization(tmp_path):
    run = _equip_run((0, SIGNED))
    assert _check(tmp_path, run) is None
    assert any(a[0] == apple.SPCTL for a in run.calls)


@posix_only
def test_equip_refuses_an_unnotarized_restate_package(tmp_path):
    run = _equip_run(
        (0, SIGNED), spctl=(3, "rejected\nsource=Unnotarized Developer ID\n")
    )
    failure = _check(tmp_path, run)
    assert failure["reason"] == "signature_refused"
    assert "not notarized" in failure["detail"]
    assert not any(a[1] == "--expand-full" for a in run.calls)


@posix_only
def test_equip_skips_spctl_for_a_stapled_package(tmp_path):
    run = _equip_run((0, NOTARIZED))
    assert _check(tmp_path, run) is None
    assert not any(a[0] == apple.SPCTL for a in run.calls)
