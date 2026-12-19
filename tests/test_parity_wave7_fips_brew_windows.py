# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 wave 7: FIPS switching on Fedora and SLES (G-19, G-20),
Homebrew installed for the console user (A16), and Scoop and Windows feature
updates applied (A20, A21)."""

import os
import shlex
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import update_detection_windows_extra as wx
from src.sysmanage_agent.collection.update_detection_windows import (
    WindowsUpdateDetector,
)
from src.sysmanage_agent.operations import fips_switch as fs
from src.sysmanage_agent.operations import homebrew_install as hb
from src.sysmanage_agent.operations import release_upgrade_platforms as platforms
from tests.agent_run_policy import refusal as run_refusal
from tests.sudoers_rules import allows

pytestmark = pytest.mark.usefixtures("unprivileged_sudo")
FEDORA = {"ID": "fedora", "VERSION_ID": "43"}
SLES = {"ID": "sles", "VERSION_ID": "15.6", "ID_LIKE": "suse"}


def NO_TOOL(_name):  # pylint: disable=invalid-name
    """``which`` on a host without the tool."""
    return None


def _done(code=0, out="", err=""):
    return SimpleNamespace(returncode=code, stdout=out, stderr=err)


def _argvs(command):
    """The elevated argvs of a ``a && b`` chain (cleanup tail dropped)."""
    chain = command.split("; status=$?")[0]
    words = [shlex.split(part) for part in chain.split(" && ")]
    return [w[2:] if w[:2] == ["sudo", "-n"] else w for w in words]


# --- FIPS --------------------------------------------------------------------------


def test_fips_mode_setup_wins_wherever_it_is_installed():
    command, refusal = fs.rhel_family_command(
        True, which=lambda n: "/usr/bin/" + n, info=FEDORA
    )
    assert command == "sudo -n fips-mode-setup --enable" and refusal is None


@pytest.mark.parametrize("uuid", [None, "1b2c-3d4e"])
def test_fedora_without_fips_mode_setup_uses_crypto_policies_and_grubby(uuid):
    on, _refusal = fs.rhel_family_command(True, NO_TOOL, FEDORA, lambda: uuid)
    argvs = _argvs(on)
    assert argvs[0] == ["update-crypto-policies", "--set", "FIPS"]
    # One grubby per option: the helper's run takes fips=1 or boot=UUID=<uuid>.
    expected = ["fips=1", "boot=UUID=1b2c-3d4e"] if uuid else ["fips=1"]
    assert [a for a in argvs[1:] if a[0] != "grubby"] == []
    assert argvs[1:] == [
        ["grubby", "--update-kernel=ALL", f"--args={o}"] for o in expected
    ]
    off, _refusal = fs.rhel_family_command(False, NO_TOOL, FEDORA, lambda: uuid)
    assert _argvs(off) == [["update-crypto-policies", "--set", "DEFAULT"],
                           ["grubby", "--update-kernel=ALL", "--remove-args=fips=1"]]  # fmt: skip
    for argv in argvs + _argvs(off):
        binary = "/usr/bin/" + argv[0]
        assert run_refusal([binary, *argv[1:]], "Linux", ("rhel",)) is None, argv


@pytest.mark.parametrize("extra", ["--args=init=/bin/sh", "--args=fips=1 init=/bin/sh",
                                   "--args=boot=UUID=1 init=/bin/sh", "--set-default=/x"])  # fmt: skip
def test_grubby_takes_no_other_kernel_option(extra):
    """28.3 lab proof 2026-12-18: ``grubby --update-kernel=ALL --args=fips=1 *``
    in sudoers let the agent's account add any kernel option (init=/bin/sh)."""
    argv = ["/usr/sbin/grubby", "--update-kernel=ALL", "--args=fips=1", extra]
    assert run_refusal(argv, "Linux", ("rhel",)) is not None
    assert not allows("rhel", argv)
    assert run_refusal(
        ["/usr/sbin/grubby", "--update-kernel=ALL", extra], "Linux", ("rhel",)
    )


def test_sles_15_uses_the_pattern_grub_defaults_and_grub2_mkconfig():
    grub = 'GRUB_TIMEOUT=8\nGRUB_CMDLINE_LINUX_DEFAULT="splash=silent quiet"\n'
    command, refusal = fs.sles_command(True, None, read=lambda: grub)
    assert refusal is None
    argvs = _argvs(command)
    assert argvs[0] == [
        "zypper",
        "--non-interactive",
        "install",
        "-t",
        "pattern",
        "fips",
    ]
    staged = argvs[1][7]
    try:
        with open(staged, encoding="utf-8") as handle:
            assert (
                'GRUB_CMDLINE_LINUX_DEFAULT="splash=silent quiet fips=1"'
                in handle.read()
            )
    finally:
        os.unlink(staged)
    assert argvs[1][-1] == fs.GRUB_DEFAULTS
    assert argvs[2] == ["grub2-mkconfig", "-o", "/boot/grub2/grub.cfg"]
    assert command.endswith("exit $status")
    assert allows("suse", ["/usr/sbin/grub2-mkconfig", "-o", "/boot/grub2/grub.cfg"])
    assert run_refusal(["/usr/bin/zypper", *argvs[0][1:]], "Linux", ("suse",)) is None
    # No install grant (28.24): this path is a root agent's; a sudo agent's
    # root helper edits the file (grub_fips).
    assert not allows("suse", ["/usr/bin/install", *argvs[1][1:]])


def test_the_grub_defaults_edit_adds_and_removes_the_options():
    text = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet fips=1 boot=UUID=x"\nOTHER=1\n'
    assert fs.grub_defaults_with(text, False, None).splitlines()[0] == (
        'GRUB_CMDLINE_LINUX_DEFAULT="quiet"'
    )
    assert 'boot=UUID=abc"' in fs.grub_defaults_with("OTHER=1\n", True, "abc")
    assert "GRUB_CMDLINE" not in fs.grub_defaults_with("OTHER=1\n", False, None)


def test_sles_reports_an_unreadable_grub_file():
    def broken():
        raise OSError("denied")

    command, refusal = fs.sles_command(True, None, read=broken)
    assert command is None and "denied" in refusal


def test_a_sles_host_reaches_the_sles_method():
    with patch.object(fs, "sles_command", return_value=("cmd", None)) as sles:
        assert fs.rhel_family_command(False, NO_TOOL, SLES, lambda: None) == (
            "cmd",
            None,
        )
    sles.assert_called_once_with(False, None)


@pytest.mark.parametrize(
    "info, words",
    [
        ({"ID": "rhel", "VERSION_ID": "10.0"}, "only at installation"),
        ({"ID": "rocky", "ID_LIKE": "rhel centos fedora"}, "only at installation"),
        ({"ID": "opensuse-leap"}, "openSUSE"),
        ({"ID": "gentoo"}, "gentoo"),
    ],
)
def test_releases_that_cannot_switch_are_refused_with_the_reason(info, words):
    command, refusal = fs.rhel_family_command(True, NO_TOOL, info, lambda: None)
    assert command is None and words in refusal


def test_command_for_the_other_methods():
    assert (
        fs.command_for("ubuntu-pro", False)[0]
        == "sudo -n pro disable fips --assume-yes"
    )
    assert "FipsAlgorithmPolicy" in fs.command_for("windows", True)[0]
    assert fs.command_for("bogus", True)[0] is None


def test_boot_uuid_of_a_separate_boot():
    assert fs._boot_uuid(lambda *a, **k: _done(0, "abcd-1234\n")) == "abcd-1234"
    assert fs._boot_uuid(lambda *a, **k: _done(1, "")) is None

    def missing(*_a, **_k):
        raise OSError("no findmnt")

    assert fs._boot_uuid(missing) is None


def test_fedora_and_sles_report_fips_as_available():
    assert fs.switchable_vendor(lambda n: "/usr/bin/" + n if n != "fips-mode-setup"
                                else None, FEDORA) == "rhel"  # fmt: skip
    assert fs.switchable_vendor(NO_TOOL, SLES) == "sles"
    assert fs.switchable_vendor(lambda n: "/x", FEDORA) is None
    assert fs.switchable_vendor(NO_TOOL, {"ID": "debian"}) is None
    from src.sysmanage_agent.collection.os_info_collection import OSInfoCollector

    collector = OSInfoCollector()
    with patch("platform.system", return_value="Linux"), patch.object(
        collector, "_detect_fips_kernel_flag"), patch.object(
        collector, "_detect_fips_rhel"), patch.object(
        collector, "_detect_fips_ubuntu_pro"), patch.object(
        fs, "switchable_vendor", return_value="sles"):  # fmt: skip
        info = collector.get_fips_mode_info()
    assert info["available"] is True and info["vendor"] == "sles"
    assert info["status"] == "available"


# --- Homebrew ----------------------------------------------------------------------


USER = ("alice", 501)


SIGNED = """Package "Homebrew.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-12-11 12:54:40 +0000
   Certificate Chain:
    1. Developer ID Installer: Patrick Linnane (927JGANW46)
       Expires: 2029-07-02 15:50:33 +0000
    2. Developer ID Certification Authority
"""


@pytest.mark.asyncio
async def test_homebrew_is_installed_from_the_signed_package(tmp_path):
    package = tmp_path / "dl" / "Homebrew.pkg"
    package.parent.mkdir()
    package.write_bytes(b"xar!")
    with patch("os.geteuid", return_value=0, create=True), patch.object(
        hb, "_download", return_value=str(package)
    ), patch.object(hb, "_check_signature") as check, \
            patch.object(hb, "_run_as", new=AsyncMock(return_value=(0, "ok"))) as run, \
            patch.object(hb, "installed_brew", return_value="/opt/homebrew/bin/brew"):  # fmt: skip
        result = await hb.install(USER)
    assert result["success"] and result["user"] == "alice"
    check.assert_called_once_with(str(package))
    assert run.await_args.args[0] == ["installer", "-pkg", str(package), "-target", "/"]
    assert not package.parent.exists()


def test_only_homebrews_notarized_package_is_accepted():
    assert hb.signature_problem(SIGNED, 0) is None
    other = SIGNED.replace("(927JGANW46)", "(ABCDE12345)")
    assert "ABCDE12345" in hb.signature_problem(other, 0)
    app = SIGNED.replace("Developer ID Installer", "Developer ID Application")
    assert hb.signature_problem(app, 0)
    assert hb.signature_problem(SIGNED.replace("Notarization: trusted", "x"), 0) == (
        "not notarized"
    )
    assert hb.signature_problem('Package "x":\n   Status: no signature\n', 1)
    with patch.object(
        hb.subprocess, "run", return_value=_done(0, "Status: no signature")
    ):
        with pytest.raises(ValueError):
            hb._check_signature("/tmp/x.pkg")


@pytest.mark.asyncio
async def test_homebrew_install_failure_and_refusals(tmp_path):
    with patch("os.geteuid", return_value=0, create=True), patch.object(
        hb, "_download", side_effect=OSError("offline")
    ):
        assert (await hb.install(USER))["error"] == "offline"
    package = tmp_path / "p" / "Homebrew.pkg"
    package.parent.mkdir()
    with patch("os.geteuid", return_value=0, create=True), patch.object(
        hb, "_download", return_value=str(package)
    ), patch.object(hb, "_check_signature", side_effect=ValueError("not Homebrew")), \
            patch.object(hb, "_run_as", new=AsyncMock()) as run:  # fmt: skip
        assert (await hb.install(USER))["error"] == "not Homebrew"
    run.assert_not_awaited()
    assert not package.parent.exists()
    with patch("os.geteuid", return_value=0, create=True), patch.object(
        hb, "_download", return_value=str(tmp_path / "x.pkg")
    ), patch.object(hb, "_check_signature"), patch.object(
        hb, "_run_as", new=AsyncMock(return_value=(1, "boom"))
    ):
        assert (await hb.install(USER))["error"] == "boom"
    with patch.object(hb.macos_console, "console_user", return_value=None):
        assert "logged in" in (await hb.install())["error"]
    with patch("os.geteuid", return_value=777, create=True):
        assert "root" in (await hb.install(USER))["error"]


@pytest.mark.skipif(
    os.name != "posix",
    reason="runs the real /bin/echo and /bin/sleep (the installer is macOS-only)",
)
@pytest.mark.asyncio
async def test_the_installer_process_and_its_timeout():
    assert await hb._run_as(["/bin/echo", "hi"], "/") == (0, "hi\n")
    with patch.object(hb, "INSTALL_SECONDS", 0.01):
        code, text = await hb._run_as(["/bin/sleep", "5"], "/")
    assert code == -1 and "timed out" in text


def _body(chunks):
    body = Mock()
    body.read.side_effect = list(chunks) + [b""]
    body.__enter__ = Mock(return_value=body)
    body.__exit__ = Mock(return_value=False)
    return body


def test_the_download_is_size_capped_and_root_only(monkeypatch, tmp_path):
    monkeypatch.setattr(hb, "PACKAGE_MAX_BYTES", 10)
    failed = tmp_path / "failed"
    failed.mkdir(mode=0o700)
    with patch.object(hb.urllib.request, "urlopen", return_value=_body([b"x" * 6] * 2)), \
            patch.object(hb.tempfile, "mkdtemp", return_value=str(failed)):  # fmt: skip
        with pytest.raises(ValueError):
            hb._download()
    assert not failed.exists()  # a failed download leaves nothing behind
    with patch.object(hb.urllib.request, "urlopen", return_value=_body([b"xar!"])):
        path = hb._download()
    if os.name == "posix":  # Windows has no POSIX modes; the installer is macOS-only
        assert oct(os.stat(os.path.dirname(path)).st_mode & 0o777) == "0o700"
    with open(path, "rb") as handle:
        assert handle.read() == b"xar!"
    os.unlink(path)
    os.rmdir(os.path.dirname(path))


@pytest.mark.asyncio
async def test_enable_homebrew_on_a_mac_installs_it():
    from src.sysmanage_agent.operations.package_manager_operations import (
        PackageManagerOperations,
    )

    ops = PackageManagerOperations(Mock())
    ops.system = "Darwin"
    with patch.object(hb, "installed_brew", return_value=None), patch.object(
        hb, "install", new=AsyncMock(return_value={"success": True})
    ) as install:
        assert (await ops._enable_homebrew())["success"]
    install.assert_awaited_once()


# --- Windows: Scoop and feature updates -------------------------------------------


TABLE = """Scoop is up to date.

Name    Installed Version Latest Version Missing Dependencies Info
----    ----------------- -------------- -------------------- ----
7zip    22.01             23.01
git     2.40.0            2.41.0
nodejs  20.1.0                                                Manifest removed
"""


def test_scoop_status_parsing():
    assert wx.parse_scoop_status(TABLE) == [
        {"name": "7zip", "installed": "22.01", "latest": "23.01"},
        {"name": "git", "installed": "2.40.0", "latest": "2.41.0"},
    ]
    assert wx.parse_scoop_status(
        "Updates are available for:\n    git: 2.40 -> 2.41\n"
    ) == [{"name": "git", "installed": "2.40", "latest": "2.41"}]


def _windows():
    with patch("platform.system", return_value="Windows"):
        return WindowsUpdateDetector()


def test_scoop_detection_uses_the_resolved_shim():
    detector = _windows()
    with patch.object(wx, "scoop_command", return_value="C:/s/scoop.cmd"), patch.object(
        wx, "run_bounded", return_value=_done(0, TABLE)
    ) as run:
        detector._detect_scoop_updates()
    assert run.call_args.args[0] == ["C:/s/scoop.cmd", "status"]
    assert [u["package_name"] for u in detector.available_updates] == ["7zip", "git"]
    detector.available_updates.clear()
    with patch.object(wx, "scoop_command", return_value=None):
        detector._detect_scoop_updates()
    with patch.object(wx, "scoop_command", return_value="s"), patch.object(
        wx, "run_bounded", side_effect=RuntimeError("x")
    ):
        detector._detect_scoop_updates()
    assert not detector.available_updates


def test_scoop_command_finds_the_shim(tmp_path, monkeypatch):
    shim = tmp_path / "scoop" / "shims" / "scoop.cmd"
    shim.parent.mkdir(parents=True)
    shim.write_text("")
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    with patch.object(wx.shutil, "which", return_value=None):
        assert wx.scoop_command() == str(shim)
    monkeypatch.delenv("USERPROFILE")
    monkeypatch.delenv("ProgramData", raising=False)
    with patch.object(wx.shutil, "which", return_value=None):
        assert wx.scoop_command() is None


def test_scoop_updates_are_applied_globally_where_the_app_is_global(
    tmp_path, monkeypatch
):
    (tmp_path / "scoop" / "apps" / "git").mkdir(parents=True)
    monkeypatch.setenv("ProgramData", str(tmp_path))
    detector = _windows()
    results = {"updated_packages": [], "failed_packages": [], "requires_reboot": False}
    outcomes = {"git": _done(0, "git updated"), "7zip": _done(0, "ERROR hash check")}
    with patch.object(wx, "scoop_command", return_value="scoop.cmd"), patch.object(
        wx, "run_bounded", side_effect=lambda argv, **k: outcomes[argv[2]]
    ) as run:
        detector._process_windows_manager_updates(
            "scoop", [{"package_name": "git"}, {"package_name": "7zip"}], results
        )
    assert run.call_args_list[0].args[0] == ["scoop.cmd", "update", "git", "--global"]
    assert [p["package_name"] for p in results["updated_packages"]] == ["git"]
    assert "hash check" in results["failed_packages"][0]["error"]


def test_scoop_apply_without_scoop_and_on_timeout():
    detector = _windows()
    results = {"updated_packages": [], "failed_packages": []}
    with patch.object(wx, "scoop_command", return_value=None):
        detector._apply_scoop_updates([{"package_name": "git"}], results)
    assert results["failed_packages"]
    with patch.object(wx, "run_bounded", side_effect=subprocess.TimeoutExpired("s", 1)):
        assert "timed out" in wx.WindowsExtraUpdatesMixin._run_scoop_update("s", "git")
    with patch.object(wx, "run_bounded", side_effect=OSError("gone")):
        assert wx.WindowsExtraUpdatesMixin._run_scoop_update("s", "git") == "gone"


def test_feature_update_script_targets_the_exact_title_without_rebooting():
    script = platforms.windows_script(
        None, title="Windows 11, version 24H2", reboot=False
    )
    assert "$_.Title -eq 'Windows 11, version 24H2'" in script
    assert "shutdown.exe" not in script and "Reboot required" in script
    assert "shutdown.exe" in platforms.windows_script("24H2")


@pytest.mark.parametrize(
    "outcome, updated, words",
    [
        (_done(0, "Result code: 2"), True, None),
        (_done(3, ""), False, "no longer offers"),
        (_done(1, "", "denied"), False, "denied"),
        (_done(1, "", ""), False, "failed"),
        (subprocess.TimeoutExpired("p", 1), False, "2 hours"),
        (RuntimeError("weird"), False, "weird"),
    ],
)
def test_feature_updates_are_applied_through_the_com_api(outcome, updated, words):
    detector = _windows()
    results = {"updated_packages": [], "failed_packages": [], "requires_reboot": False}
    kwargs = {"side_effect": outcome} if isinstance(outcome, Exception) else {
        "return_value": outcome}  # fmt: skip
    with patch.object(wx.subprocess, "run", **kwargs) as run:
        detector._process_windows_manager_updates(
            "windows-upgrade",
            [{"package_name": "windows-feature-update",
              "available_version": "Windows 11, version 24H2"}],
            results,
        )  # fmt: skip
    argv = run.call_args.args[0]
    assert argv[0] == "powershell.exe" and "-EncodedCommand" in argv
    assert bool(results["updated_packages"]) is updated
    assert results["requires_reboot"] is updated
    if words:
        assert words in results["failed_packages"][0]["error"]
