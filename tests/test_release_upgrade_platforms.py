# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""leapp prerequisites, macOS / Windows commands, and the FreeBSD upgrade
finished after its reboot (ROADMAP 28.16)."""

# pylint: disable=missing-function-docstring,protected-access

import base64
import json
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from src.sysmanage_agent.operations import release_upgrade as ru
from src.sysmanage_agent.operations import release_upgrade_platforms as pf
from src.sysmanage_agent.operations import release_upgrade_resume as resume


def _el(distro="rocky", version="9.5"):
    return {"system": "Linux", "family": "rhel", "id": distro, "id_like": "rhel",
            "codename": "", "version": version}  # fmt: skip


def _has(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


# ------------------------------------------------------------------- leapp


def test_leapp_refuses_a_skipped_major(tmp_path):
    target, problem = pf.leapp_problem(_el(), "11", _has("leapp"), str(tmp_path))
    assert target is None and "next major release (10)" in problem


def test_leapp_refuses_without_elevate(tmp_path):
    target, problem = pf.leapp_problem(_el(), None, _has("dnf"), str(tmp_path))
    assert target is None and "ELevate" in problem


def test_leapp_refuses_el10(tmp_path):
    _target, problem = pf.leapp_problem(_el("rhel", "10.0"), None, _has("leapp"))
    assert "no in-place upgrade" in problem


def test_leapp_target_defaults_to_the_next_major(tmp_path):
    (tmp_path / "elevate.repo").write_text("[elevate]\n")
    target, problem = pf.leapp_problem(_el(), None, _has("dnf"), str(tmp_path))
    assert (target, problem) == ("10", None)


def test_leapp_command_preupgrades_and_stops_on_inhibitors():
    with patch.object(pf.shutil, "which", return_value="/usr/bin/dnf"):
        command = pf.leapp_command(_el("almalinux"), "10.0")
    assert "leapp-upgrade leapp-data-almalinux" in command
    assert "leapp preupgrade --target 10.0" in command
    assert pf.LEAPP_REPORT in command and "exit 1" in command
    assert command.index("preupgrade") < command.index("leapp upgrade")
    assert "shutdown -r +1" in command
    # A bare major lets leapp choose the minor.
    assert "--target" not in pf.leapp_command(_el("rhel"), "10")
    assert "leapp-data" not in pf.leapp_command(_el("rhel"), "10")


def test_command_for_leapp_refusal_reaches_the_caller(tmp_path):
    with patch.object(pf, "YUM_REPOS", str(tmp_path)), patch.object(
        pf.shutil, "which", return_value=None
    ):
        method, command, error = ru.command_for("leapp", "10", _el())
    assert method == ru.LEAPP and command is None and "ELevate" in error


# ----------------------------------------------------------- macOS, Windows


def test_macos_intel_fetches_and_installs_without_interaction():
    command, error = pf.desktop_command(pf.MACOS, "26.1", machine="x86_64")
    assert error is None
    assert "softwareupdate --fetch-full-installer --full-installer-version 26.1" in (
        command
    )
    assert 'startosinstall" --agreetolicense --nointeraction' in command


def test_macos_apple_silicon_is_refused():
    command, error = pf.desktop_command(pf.MACOS, None, machine="arm64")
    assert command is None and "volume owner" in error


def test_windows_feature_update_through_com():
    command, error = pf.desktop_command(pf.WINDOWS, "24H2", edition="Professional")
    assert error is None and "-EncodedCommand" in command
    script = base64.b64decode(command.split()[-1]).decode("utf-16-le")
    assert "Microsoft.Update.Session" in script and pf.WU_UPGRADES in script
    assert "*24H2*" in script and "PSWindowsUpdate" not in script
    assert "AutoReboot" not in script and "shutdown.exe /r /t 60" in script


def test_windows_server_is_refused():
    command, error = pf.desktop_command(pf.WINDOWS, None, edition="ServerDatacenter")
    assert command is None and "Windows Server" in error


def test_command_for_routes_desktop_methods():
    with patch.object(pf, "macos_refusal", return_value=None):
        method, command, _e = ru.command_for(None, None, {"system": "Darwin"})
    assert method == ru.MACOS and "startosinstall" in command
    _m, command, error = ru.command_for(None, "x;y", {"system": "Windows"})
    assert command is None and "Invalid" in error


def test_freebsd_conf_merges_nothing():
    command = pf.freebsd_conf_command("/var/db/a/nomerge.conf")
    assert "/^[[:space:]]*MergeChanges/d" in command
    assert "MergeChanges /nonexistent-sysmanage-nomerge/" in command


# ------------------------------------------------------------ FreeBSD resume


class _Run:
    """A run_privileged double recording each argv."""

    def __init__(self, returncode=0, output=""):
        self.calls = []
        self.returncode = returncode
        self.output = output

    def __call__(self, argv, **_kwargs):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.returncode, self.output, "")


def test_marker_round_trip_and_minor_resume(tmp_path):
    resume.write_marker("14.3-RELEASE", "job-1", "14.2-RELEASE", str(tmp_path))
    run = _Run()
    record = resume.resume_pending(str(tmp_path), "FreeBSD", "14.3-RELEASE", run)
    assert record["status"] == "succeeded" and record["job_id"] == "job-1"
    installs = [argv for argv in run.calls if argv[-1] == "install"]
    assert len(installs) == 2 and not any(argv[0] == "pkg" for argv in run.calls)
    assert not (tmp_path / resume.MARKER_NAME).exists()
    assert resume.last_result(str(tmp_path))["status"] == "succeeded"


def test_major_resume_reinstalls_packages(tmp_path):
    resume.write_marker("15.0-RELEASE", "job-2", "14.3-RELEASE", str(tmp_path))
    run = _Run()
    resume.resume_pending(str(tmp_path), "FreeBSD", "15.0-RELEASE-p1", run)
    assert ["pkg", "upgrade", "-f", "-y"] in run.calls


def test_nothing_to_install_is_not_a_failure(tmp_path):
    resume.write_marker("14.3-RELEASE", "j", "14.2-RELEASE", str(tmp_path))
    run = _Run(returncode=2, output=resume.NOTHING_TO_INSTALL + ".")
    record = resume.resume_pending(str(tmp_path), "FreeBSD", "14.3-RELEASE", run)
    assert record["status"] == "succeeded"


def test_failed_install_is_reported(tmp_path):
    resume.write_marker("14.3-RELEASE", "j", "14.2-RELEASE", str(tmp_path))
    run = _Run(returncode=1, output="boom")
    record = resume.resume_pending(str(tmp_path), "FreeBSD", "14.3-RELEASE", run)
    assert record["status"] == "failed" and "boom" in record["detail"]


def test_not_rebooted_yet_keeps_the_marker(tmp_path):
    resume.write_marker("14.3-RELEASE", "j", "14.2-RELEASE", str(tmp_path))
    run = _Run()
    assert resume.resume_pending(str(tmp_path), "FreeBSD", "14.2-RELEASE", run) is None
    assert (tmp_path / resume.MARKER_NAME).exists() and not run.calls


def test_stale_marker_gives_up(tmp_path):
    old = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    (tmp_path / resume.MARKER_NAME).write_text(
        json.dumps({"to_version": "14.3-RELEASE", "job_id": "j", "written_at": old})
    )
    record = resume.resume_pending(str(tmp_path), "FreeBSD", "14.2-RELEASE", _Run())
    assert record["status"] == "failed" and "never booted" in record["detail"]


@pytest.mark.parametrize("system", ["Linux", "OpenBSD"])
def test_only_freebsd_resumes(system, tmp_path):
    resume.write_marker("14.3-RELEASE", "j", None, str(tmp_path))
    assert resume.resume_pending(str(tmp_path), system, "14.3-RELEASE", _Run()) is None


def test_resume_async_never_raises():
    class _Log:
        def __init__(self):
            self.errors = []

        def exception(self, *args):
            self.errors.append(args)

    log = _Log()
    with patch.object(resume, "resume_pending", side_effect=OSError("x")):
        import asyncio  # pylint: disable=import-outside-toplevel

        asyncio.run(resume.resume_async(log))
    assert log.errors


def test_marker_values_cannot_forge_a_log_line():
    forged = "14.3\nINFO forged record\r"
    # pylint: disable-next=protected-access
    assert resume._for_log(forged) == "14.3\\nINFO forged record\\r"
    # pylint: disable-next=protected-access
    assert resume._for_log(None) == "None"
