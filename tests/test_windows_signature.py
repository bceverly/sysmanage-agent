# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The Authenticode check of the Windows self-upgrade (ROADMAP 28.6, decided
2026-12-27: SignPath, built now and off until signed releases exist), with
PowerShell's Get-AuthenticodeSignature stubbed."""

# pylint: disable=protected-access

import json
import subprocess
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.core import windows_signature as ws
from src.sysmanage_agent.operations import agent_self_upgrade as up

SIGNPATH = "CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US"


def _answer(status="Valid", subject=SIGNPATH):
    return json.dumps({"Status": status, "Subject": subject, "Thumbprint": "AB" * 20})


def _run(output, code=0):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, code, output, "")

    run.calls = calls
    return run


def test_it_is_off_until_signed_releases_exist():
    assert ws.REQUIRE_AUTHENTICODE is False


def test_a_valid_signature_by_the_expected_publisher_passes():
    assert ws.verdict(0, _answer()) is None


@pytest.mark.parametrize("status,reason", [
    ("NotSigned", "not signed"),
    ("HashMismatch", "HashMismatch, not Valid"),
    ("NotTrusted", "NotTrusted, not Valid"),
    ("UnknownError", "UnknownError, not Valid"),
    ("", "unknown, not Valid"),
])  # fmt: skip
def test_anything_but_valid_is_refused(status, reason):
    assert reason in ws.verdict(0, _answer(status))


def test_another_publisher_is_refused():
    other = "CN=Mallory Software, O=Mallory Software, C=US"
    assert "signed by CN=Mallory" in ws.verdict(0, _answer(subject=other))
    # A look-alike in another field is not the publisher either.
    sneaky = 'CN=Mallory, OU="CN=SignPath Foundation, O=SignPath Foundation"'
    assert ws.verdict(0, _answer(subject=sneaky)) is not None


def test_unreadable_answers_are_refused():
    assert "could not be read" in ws.verdict(1, _answer())
    assert "could not be read" in ws.verdict(0, "not json")
    assert "could not be read" in ws.verdict(0, "")
    assert "could not be read" in ws.verdict(0, "[1, 2]")


def test_subject_names_keep_quoted_commas():
    assert ws.subject_names('CN=A, O="B, Inc.", C=US') == {
        "CN": "A", "O": "B, Inc.", "C": "US",
    }  # fmt: skip
    assert ws.subject_names("") == {}


def test_the_path_travels_in_the_environment_never_the_command():
    run = _run(_answer())
    path = (
        r"C:\ProgramData\SysManage\upgrade\u1\sysmanage-agent-9.9.9.9-windows-x64.msi"
    )
    assert ws.problem(path, run, environ={"SystemRoot": r"D:\Win"}) is None
    argv, kwargs = run.calls[0]
    assert argv[0] == r"D:\Win\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert argv[1:4] == ["-NoProfile", "-NonInteractive", "-Command"]
    assert path not in " ".join(argv)
    assert (
        "Get-AuthenticodeSignature -LiteralPath $env:SYSMANAGE_SIGNED_FILE" in argv[4]
    )
    assert kwargs["env"][ws.PATH_VARIABLE] == path


def test_powershell_that_cannot_run_is_a_refusal():
    def broken(*_a, **_k):
        raise FileNotFoundError("powershell.exe")

    assert "could not be checked" in ws.problem("x.msi", broken)

    def slow(*_a, **_k):
        raise subprocess.TimeoutExpired("powershell.exe", 120)

    assert "could not be checked" in ws.problem("x.msi", slow)


def test_the_self_upgrade_skips_the_check_while_it_is_off(tmp_path):
    package = tmp_path / "a.msi"
    package.write_bytes(b"msi")
    run = Mock(side_effect=AssertionError("PowerShell must not run"))
    up.check_windows_package(str(package), run)
    assert package.exists()


def test_the_self_upgrade_refuses_and_deletes_a_bad_msi_when_on(tmp_path):
    package = tmp_path / "a.msi"
    package.write_bytes(b"msi")
    with patch.object(ws, "REQUIRE_AUTHENTICODE", True):
        with pytest.raises(up.UpgradeError, match="was refused: the installer is not"):
            up.check_windows_package(str(package), _run(_answer("NotSigned")))
    assert not package.exists()


def test_the_self_upgrade_keeps_a_good_msi_when_on(tmp_path):
    package = tmp_path / "a.msi"
    package.write_bytes(b"msi")
    with patch.object(ws, "REQUIRE_AUTHENTICODE", True):
        up.check_windows_package(str(package), _run(_answer()))
    assert package.exists()


def test_upgrade_on_windows_checks_before_scheduling_the_install(tmp_path):
    """The refusal comes before the SYSTEM task is created."""
    import hashlib  # pylint: disable=import-outside-toplevel

    body = b"the msi"
    asset = "sysmanage-agent-9.9.9.9-windows-x64.msi"
    base = "https://repo.sysmanage.org/agent/windows"
    files = {
        f"{base}/latest.txt": b"9.9.9.9\n",
        f"{base}/packages/9.9.9.9/{asset}": body,
        f"{base}/packages/9.9.9.9/{asset}.sha256": hashlib.sha256(body)
        .hexdigest()
        .encode(),
    }

    def fetch(url, _limit):
        if url not in files:
            raise up.UpgradeError("404")
        return files[url]

    run = _run(_answer("NotSigned"))
    with patch.object(ws, "REQUIRE_AUTHENTICODE", True), patch.object(
        up, "_workdir", return_value=str(tmp_path)
    ), patch.object(up.platform, "machine", return_value="AMD64"):
        with pytest.raises(up.UpgradeError, match="refused"):
            up.upgrade(None, "3.16.1.1", fetch=fetch, run=run, system="windows")
    assert len(run.calls) == 1 and "powershell" in run.calls[0][0][0].lower()
    assert not (tmp_path / "upgrade.cmd").exists()
