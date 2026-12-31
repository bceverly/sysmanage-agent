# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A Mac installs only what SysManage's Developer ID signed (ROADMAP 28.17):
the agent's self-upgrade refuses a .pkg not signed by Team ID M2M9W5M6KG,
and Equip refuses a restate package (or the restate inside) that is not."""

# pylint: disable=protected-access

import asyncio
import os
import subprocess
import sys
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.core import apple_signature as apple
from src.sysmanage_agent.operations import agent_self_upgrade as up

BASE = "https://repo.sysmanage.org/agent"
# The Mac paths below are POSIX; the Windows CI leg runs this module too.
posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="macOS code, POSIX paths"
)
GOOD = """Package "x.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-12-24 10:00:00 +0000
   Certificate Chain:
    1. Developer ID Installer: BCE Associates, Inc. (M2M9W5M6KG)
       Expires: 2031-12-23 00:00:00 +0000
    2. Developer ID Certification Authority
    3. Apple Root CA
"""


# ---------------------------------------------------------------- verdicts


def test_the_teams_installer_signature_passes():
    assert apple.pkg_verdict(0, GOOD) is None


@pytest.mark.parametrize(
    "code, text, why",
    [
        (1, 'Package "x.pkg":\n   Status: no signature\n', "not signed"),
        (0, 'Package "x.pkg":\n   Status: no signature\n', "not signed"),
        (
            0,
            GOOD.replace("issued by Apple for distribution", "self-signed"),
            "issued by Apple",
        ),
        (
            0,
            GOOD.replace("Developer ID Installer", "Developer ID Application"),
            "Installer",
        ),
        (0, GOOD.replace("(M2M9W5M6KG)", "(OTHERTEAM1)"), "Team ID OTHERTEAM1"),
        (0, "", "not signed with a Developer ID certificate"),
    ],
)
def test_anything_else_is_refused(code, text, why):
    assert why in apple.pkg_verdict(code, text)


def test_a_team_id_further_down_the_chain_does_not_count():
    text = GOOD.replace(
        "1. Developer ID Installer: BCE Associates, Inc. (M2M9W5M6KG)",
        "1. Developer ID Installer: Mallory (EVILTEAM00)\n    2. Developer ID Installer: x (M2M9W5M6KG)",
    )
    assert "EVILTEAM00" in apple.pkg_verdict(0, text)


def test_the_code_requirement_names_identifier_and_team():
    assert apple.requirement("restate") == (
        'identifier "restate" and anchor apple generic and '
        'certificate leaf[subject.OU] = "M2M9W5M6KG"'
    )
    argv = apple.code_argv("/x/restate", "restate")
    assert argv[:3] == ["/usr/bin/codesign", "--verify", "--strict"]
    assert (
        argv[3] == "-R=" + apple.designated_requirement("restate")
        and argv[4] == "/x/restate"
    )
    with pytest.raises(ValueError):
        apple.requirement('x" or true or "')
    assert apple.code_verdict(0, "", "/x", "restate") is None
    assert "does not meet the code requirement of restate" in apple.code_verdict(
        3, "test-requirement: code failed to satisfy", "/x", "restate"
    )


def test_a_pkgutil_that_cannot_run_is_a_refusal():
    def boom(_argv):
        raise OSError("no pkgutil")

    assert "could not be checked" in apple.pkg_problem("/x.pkg", boom)


# ---------------------------------------------------------------- self-upgrade


def _repo(asset, version="3.15.0.29", body=b"xar!pkg"):
    import hashlib  # pylint: disable=import-outside-toplevel

    files = {
        f"{BASE}/mac/latest.txt": (version + "\n").encode(),
        f"{BASE}/mac/packages/{version}/{asset}": body,
        f"{BASE}/mac/packages/{version}/{asset}.sha256":
            f"{hashlib.sha256(body).hexdigest()}  {asset}\n".encode(),
    }  # fmt: skip

    def fetch(url, _limit):
        if url not in files:
            raise up.UpgradeError(f"404 {url}")
        return files[url]

    return fetch


def _pkgutil(code, out):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        assert kwargs["capture_output"] and kwargs["timeout"]
        return subprocess.CompletedProcess(argv, code, out, "")

    run.calls = calls
    return run


@posix_only
def test_a_signed_pkg_is_installed(tmp_path):
    run = _pkgutil(0, GOOD)
    popen = Mock()
    with patch.object(up, "_workdir", return_value=str(tmp_path)):
        out = up.upgrade(None, "3.15.0.28", fetch=_repo("sysmanage-agent-3.15.0.29-macos.pkg"),
                         run=run, popen=popen, system="Darwin")  # fmt: skip
    assert out["started"] is True
    assert run.calls == [["/usr/sbin/pkgutil", "--check-signature",
                          str(tmp_path / "sysmanage-agent-3.15.0.29-macos.pkg")]]  # fmt: skip
    popen.assert_called_once()


@posix_only
@pytest.mark.parametrize(
    "code, out",
    [(1, "Status: no signature"), (0, GOOD.replace("M2M9W5M6KG", "OTHERTEAM1"))],
)
def test_an_unsigned_or_foreign_pkg_is_refused_and_deleted(tmp_path, code, out):
    popen = Mock()
    with patch.object(up, "_workdir", return_value=str(tmp_path)):
        with pytest.raises(up.UpgradeError, match="was refused"):
            up.upgrade(None, "3.15.0.28", fetch=_repo("sysmanage-agent-3.15.0.29-macos.pkg"),
                       run=_pkgutil(code, out), popen=popen, system="Darwin")  # fmt: skip
    popen.assert_not_called()
    assert not os.listdir(tmp_path)


def test_a_hung_pkgutil_is_a_refusal(tmp_path):
    package = tmp_path / "a.pkg"
    package.write_bytes(b"x")

    def run(argv, **_kwargs):
        raise subprocess.TimeoutExpired(argv, 120)

    with pytest.raises(up.UpgradeError, match="could not be checked"):
        up.check_macos_package(str(package), run)


def test_other_systems_are_not_asked(tmp_path):
    run = Mock()
    fetch = _repo("x")
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up, "_download_with_legacy", return_value=str(tmp_path / "p.deb")
    ), patch.object(up, "channel", return_value=("deb", "x-{v}.deb")), patch.object(
        up, "latest_version", return_value="9.0"
    ), patch.object(
        up, "start_runner"
    ), patch.object(
        up, "_steps", return_value=[]
    ):
        up.upgrade(None, "1.0", fetch=fetch, run=run, popen=Mock(), system="Linux")
    run.assert_not_called()


# ---------------------------------------------------------------- equip (restate)


def _expander(tmp_payload_files):
    """An async run() answering pkgutil and codesign like a Mac would."""
    calls = []
    verdicts = {}

    async def run(argv):
        calls.append(argv)
        if argv[:2] == [apple.PKGUTIL, "--check-signature"]:
            return verdicts.get("pkg", (0, GOOD))
        if argv[:2] == [apple.PKGUTIL, "--expand-full"]:
            for rel in tmp_payload_files:
                path = os.path.join(argv[3], rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "wb") as handle:
                    handle.write(b"\xcf\xfa\xed\xfe")
            return verdicts.get("expand", (0, ""))
        if argv[0] == apple.CODESIGN:
            name = os.path.basename(argv[-1])
            return verdicts.get(name, (0, ""))
        return 0, ""

    run.calls = calls
    run.verdicts = verdicts
    return run


PAYLOAD = (
    "restate.pkg/Payload/usr/local/sbin/restate",
    "restate.pkg/Payload/usr/local/sbin/restate-proxy",
    "restate.pkg/Scripts/postinstall",
)


def _check(tmp_path, run):
    package = tmp_path / "restate-6.0.0.2-macos-universal.pkg"
    package.write_bytes(b"xar!")
    return asyncio.run(
        release.macos_signature_failure(str(package), run, str(tmp_path))
    )


@posix_only
def test_a_signed_restate_package_passes_and_leaves_nothing_behind(tmp_path):
    run = _expander(PAYLOAD)
    assert _check(tmp_path, run) is None
    signed = [a for a in run.calls if a[0] == apple.CODESIGN]
    assert [a[3] for a in signed] == [
        "-R=" + apple.designated_requirement("restate"),
        "-R=" + apple.designated_requirement("restate-proxy"),
    ]
    assert sorted(os.listdir(tmp_path)) == ["restate-6.0.0.2-macos-universal.pkg"]


@posix_only
def test_an_unsigned_package_is_refused_once_the_transition_ends(tmp_path):
    run = _expander(PAYLOAD)
    run.verdicts["pkg"] = (1, "Status: no signature")
    with patch.object(release, "ACCEPT_UNSIGNED_RESTATE_PKG", False):
        failure = _check(tmp_path, run)
    assert failure["reason"] == "signature_refused"
    assert not any(a[1] == "--expand-full" for a in run.calls)


@posix_only
def test_the_checksum_only_switch_still_works_when_turned_on(tmp_path, caplog):
    run = _expander(PAYLOAD)
    run.verdicts["pkg"] = (1, 'Package "x.pkg":\n   Status: no signature\n')
    with caplog.at_level("WARNING"), patch.object(
        release, "ACCEPT_UNSIGNED_RESTATE_PKG", True
    ):
        assert _check(tmp_path, run) is None
    assert "not signed" in caplog.text
    assert not any(a[1] == "--expand-full" for a in run.calls)
    assert sorted(os.listdir(tmp_path)) == ["restate-6.0.0.2-macos-universal.pkg"]


@posix_only
@pytest.mark.parametrize(
    "code, out",
    [
        (0, GOOD.replace("M2M9W5M6KG", "OTHERTEAM1")),
        (
            1,
            'Package "x.pkg":\n   Status: signed by a certificate that has been revoked\n',
        ),
        (1, 'Package "x.pkg":\n   Status: invalid signature\n'),
    ],
)
def test_a_foreign_or_broken_signature_is_still_refused(tmp_path, code, out):
    run = _expander(PAYLOAD)
    run.verdicts["pkg"] = (code, out)
    failure = _check(tmp_path, run)
    assert failure["reason"] == "signature_refused"
    assert not any(a[1] == "--expand-full" for a in run.calls)


def test_pkg_unsigned_means_no_signature_at_all():
    assert apple.pkg_unsigned("   Status: no signature\n")
    assert not apple.pkg_unsigned(GOOD)
    assert not apple.pkg_unsigned("   Status: invalid signature\n")
    assert not apple.pkg_unsigned("")


@posix_only
def test_a_restate_not_meeting_its_requirement_is_refused(tmp_path):
    run = _expander(PAYLOAD)
    run.verdicts["restate-proxy"] = (
        3,
        "code failed to satisfy specified code requirement(s)",
    )
    failure = _check(tmp_path, run)
    assert failure["reason"] == "signature_refused"
    assert "/usr/local/sbin/restate-proxy does not meet" in failure["detail"]


@posix_only
def test_a_package_without_restate_is_refused(tmp_path):
    failure = _check(tmp_path, _expander(("restate.pkg/Payload/usr/local/sbin/other",)))
    assert failure == {"success": False, "reason": "signature_refused",
                       "detail": "the package carries no restate program"}  # fmt: skip


@posix_only
def test_an_unexpandable_package_is_refused(tmp_path):
    run = _expander(())
    run.verdicts["expand"] = (1, "Error: corrupt")
    assert _check(tmp_path, run)["detail"].startswith(
        "the package could not be expanded"
    )


@posix_only
def test_programs_outside_a_payload_or_links_are_not_judged(tmp_path):
    root = tmp_path / "x"
    (root / "a.pkg" / "Scripts").mkdir(parents=True)
    (root / "a.pkg" / "Scripts" / "restate").write_bytes(b"x")
    (root / "a.pkg" / "Payload" / "bin").mkdir(parents=True)
    (root / "a.pkg" / "Payload" / "bin" / "restate").write_bytes(b"x")
    (root / "a.pkg" / "Payload" / "bin" / "restate-proxy").symlink_to("restate")
    assert release.macos_programs(str(root)) == [
        str(root / "a.pkg/Payload/bin/restate")
    ]


@posix_only
def test_install_checks_the_signature_before_installing(tmp_path):
    installed = []

    async def run(argv):
        installed.append(argv)
        return 0, ""

    async def refused(*_args):
        return release.failed("signature_refused", "no")

    def get(url, _limit):
        if url.endswith("/latest"):
            return release.RELEASES_URL + "/tag/v6.0.0.2", b""
        if url.endswith("SHA256SUMS"):
            import hashlib  # pylint: disable=import-outside-toplevel

            digest = hashlib.sha256(b"xar!").hexdigest()
            return url, f"{digest}  restate-6.0.0.2-macos-universal.pkg\n".encode()
        return url, b"xar!"

    with patch.object(release, "macos_signature_failure", refused):
        out = asyncio.run(release.install(release.MACOS_PKG, "", "arm64", str(tmp_path),
                                          run, get, lambda a: a))  # fmt: skip
    assert out["reason"] == "signature_refused"
    assert installed == []
    assert os.listdir(tmp_path / "equip") == []


def test_restates_own_designated_requirements_are_checked():
    """Exactly what codesign -d -r- printed on the signed 6.0.0.12 binaries
    (restate session, 2026-12-28), without its /* exists */ comments."""
    for name in ("restate", "restate-proxy"):
        want = (
            f'identifier "com.github.bceverly.restate.{name}" and anchor apple generic and '
            "certificate 1[field.1.2.840.113635.100.6.2.6] and "
            "certificate leaf[field.1.2.840.113635.100.6.1.13] and "
            "certificate leaf[subject.OU] = M2M9W5M6KG"
        )
        assert apple.code_argv(f"/x/{name}", name)[3] == "-R=" + want
        assert "/*" not in want


def test_a_filled_in_designated_requirement_is_the_one_checked():
    exact = 'identifier "restate" and anchor apple generic and certificate 1[x] exists'
    with patch.dict(apple.DESIGNATED_REQUIREMENTS, {"restate": exact}):
        assert apple.code_argv("/x/restate", "restate")[3] == "-R=" + exact
        assert apple.code_argv("/x/p", "other")[3] == "-R=" + apple.requirement("other")
