# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's own directories on Windows are SYSTEM's and Administrators'
alone (ROADMAP 28.3, core/windows_own_files.py).  Runs on every OS: the
Windows commands are fakes."""

import subprocess
from pathlib import Path

import pytest

from src.sysmanage_agent.core import windows_own_files as wof

REPO = Path(__file__).resolve().parent.parent
PRIVATE = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
# What a folder made under C:\ProgramData gets by default.
PROGRAMDATA_DEFAULT = (
    "O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)"
    "(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)"
)


@pytest.mark.parametrize(
    "sddl, private",
    [
        (PRIVATE, True),
        ("O:SYG:SYD:PAI(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)", True),
        (PROGRAMDATA_DEFAULT, False),
        # Not protected: inheritable entries of the parent would come back.
        ("O:BAG:SYD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", False),
        # Users may read.
        ("O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", False),
        # Owned by a user, who may change the permissions back.
        ("O:S-1-5-21-1-2-3-1001G:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", False),
        # An inherited entry.
        ("O:BAG:SYD:PAI(A;OICIID;FA;;;SY)(A;OICI;FA;;;BA)", False),
        # A deny entry for someone else is harmless.
        ("O:BAG:SYD:PAI(D;OICI;FA;;;BU)(A;OICI;FA;;;SY)", True),
        ("O:BAG:SYD:P", False),
        ("", False),
        (None, False),
    ],
)
def test_is_private(sddl, private):
    assert wof.is_private(sddl) is private


def test_own_directories_never_a_source_checkout():
    env = {"ProgramData": "D:\\Data"}
    plain = wof.own_directories(env, install_dir="C:\\src\\sysmanage-agent")
    assert plain == ["D:\\Data\\SysManage", "D:\\Data\\sysmanage-agent"]
    installed = wof.own_directories(
        env, install_dir="C:\\Program Files\\SysManage Agent\\"
    )
    assert installed[-1] == "C:\\Program Files\\SysManage Agent"


class FakeWindows:
    """powershell Get-Acl and icacls, with one directory's descriptor."""

    def __init__(self, sddl, fixed=PRIVATE, icacls_rc=0):
        self.sddl = sddl
        self.fixed = fixed
        self.icacls_rc = icacls_rc
        self.calls = []
        self.sets = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs.get("env", {}).get("SYSMANAGE_ACL_PATH")))
        if argv[0] == "powershell.exe":
            # The path is never part of the command text.
            assert kwargs["env"]["SYSMANAGE_ACL_PATH"] not in " ".join(argv)
            if "Set-Acl" in argv[-1]:
                self.sets.append(argv[-1])
                self.sddl = self.fixed
                return subprocess.CompletedProcess(argv, self.icacls_rc, "", "")
            return subprocess.CompletedProcess(argv, 0, self.sddl + "\n", "")
        return subprocess.CompletedProcess(argv, self.icacls_rc, "", "")

    def icacls(self):
        return [argv for argv, _path in self.calls if argv[0] == "icacls.exe"]


def test_a_private_directory_is_left_alone(tmp_path):
    fake = FakeWindows(PRIVATE)
    assert wof.secure_directory(str(tmp_path / "state"), fake) == "ok"
    assert (tmp_path / "state").is_dir()
    assert not fake.icacls()


def test_a_default_programdata_directory_is_taken_over(tmp_path):
    (tmp_path / "planted.exe").write_text("x")
    fake = FakeWindows(PROGRAMDATA_DEFAULT)
    assert wof.secure_directory(str(tmp_path), fake) == "fixed"
    owner, children = fake.icacls()
    assert owner[2:4] == ["/setowner", "*S-1-5-32-544"] and "/T" in owner
    # The whole DACL is replaced (a squatter's own entries go too).
    assert len(fake.sets) == 1
    command = fake.sets[0]
    assert (
        "SetSecurityDescriptorSddlForm('D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', 'Access')"
        in command
    )
    assert children[2:4] == ["/reset", "/T"]


def test_a_squatters_explicit_entry_makes_it_not_private():
    squatted = "O:BAG:SYD:PAI(A;OICI;FA;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    assert not wof.is_private(squatted)


def test_an_empty_directory_needs_no_child_reset(tmp_path):
    fake = FakeWindows(PROGRAMDATA_DEFAULT)
    assert wof.secure_directory(str(tmp_path / "new"), fake) == "fixed"
    assert len(fake.icacls()) == 1 and len(fake.sets) == 1


def test_a_directory_that_stays_open_is_reported(tmp_path, caplog):
    fake = FakeWindows(PROGRAMDATA_DEFAULT, fixed=PROGRAMDATA_DEFAULT, icacls_rc=5)
    assert wof.secure_directory(str(tmp_path), fake) == "failed"


def test_secure_own_files_reports_failures_and_does_nothing_off_windows(
    tmp_path, monkeypatch, caplog
):
    assert not wof.secure_own_files(run=None, system="Linux")
    monkeypatch.setenv("ProgramData", str(tmp_path))
    good = FakeWindows(PRIVATE)
    assert not wof.secure_own_files(
        run=good, system="Windows", install_dir=str(tmp_path)
    )
    paths = {path for _argv, path in good.calls}
    assert len(paths) == 2  # the checkout itself is never touched

    bad = FakeWindows(PROGRAMDATA_DEFAULT, fixed=PROGRAMDATA_DEFAULT)
    failed = wof.secure_own_files(run=bad, system="Windows", install_dir=str(tmp_path))
    assert len(failed) == 2
    assert "Could not restrict" in caplog.text


def test_a_command_that_cannot_run_is_a_failure_not_a_crash(tmp_path, monkeypatch):
    monkeypatch.setenv("ProgramData", str(tmp_path))

    def broken(argv, **_kwargs):
        raise FileNotFoundError(argv[0])

    failed = wof.secure_own_files(
        run=broken, system="Windows", install_dir=str(tmp_path)
    )
    assert len(failed) == 2


def test_the_agent_secures_its_files_before_anything_else_at_start():
    text = (REPO / "src/sysmanage_agent/core/agent_lifecycle.py").read_text(
        encoding="utf-8"
    )
    body = text[text.index("async def _start_background_services") :]
    assert body.index("windows_own_files.secure_own_files") < body.index(
        "reconcile_inflight_journal"
    )


def test_installer_restricts_config_state_and_install_folders():
    text = (REPO / "installer/windows/install.ps1").read_text(encoding="utf-8")
    assert '$StateDir = Join-Path $env:ProgramData "sysmanage-agent"' in text
    assert "foreach ($OwnDir in @($ConfigDir, $StateDir, $InstallDir))" in text
    assert '/setowner "*S-1-5-32-544" /T /C /Q' in text
