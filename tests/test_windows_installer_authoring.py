# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Guards on the Windows installer authoring.

Every assertion here corresponds to a defect that was observed on a real
Windows Server 2022 boot, because that is the only place any of them showed up.
Unit tests could not have caught them and did not: the MSI built, installed,
and reported success through all of it.

The rule these encode: an MSI custom action may DETECT a prerequisite, never
install one.  The Python and VC++ installers are Windows Installer packages,
the parent MSI holds the ``_MSIExecute`` mutex for as long as its custom
actions run, and a nested install is refused with 1618.  That is structural,
not a race.
"""

import importlib.util
import re
import shutil
import sys
import subprocess  # nosec B404  # runs local build tooling only
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET
import pytest

REPO = Path(__file__).resolve().parent.parent
WINDOWS = REPO / "installer" / "windows"
MSI_WXS = WINDOWS / "sysmanage-agent.wxs"
BUNDLE_WXS = WINDOWS / "sysmanage-agent-bundle.wxs"

WIX_NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# The MSI must not try to install prerequisites in-transaction
# ---------------------------------------------------------------------------


def test_check_python_custom_action_defers_to_a_task():
    """The bug: this ran without -DeferToTask and tried a nested install.

    Result on a clean host was 1618 for both the VC++ redistributable and
    Python, no interpreter, no venv, no service -- and msiexec still exited 0,
    so Add/Remove Programs showed the agent installed while nothing would ever
    enroll.
    """
    root = ET.parse(MSI_WXS).getroot()
    actions = [
        a
        for a in root.iter(f"{{{WIX_NS['w']}}}CustomAction")
        if a.get("Id") == "CheckPython"
    ]
    assert len(actions) == 1, "expected exactly one CheckPython custom action"
    command = actions[0].get("ExeCommand", "")
    assert "check-python.ps1" in command
    assert "-DeferToTask" in command, (
        "CheckPython must pass -DeferToTask so the script only DETECTS "
        "prerequisites inside the MSI transaction; installing one there is "
        "refused with 1618"
    )


def test_check_python_still_installs_when_run_standalone():
    """-DeferToTask must be opt-in, not the default.

    The Pro+ provisioning first-boot script (virtualization_engine's
    windows_unattend.pxi) invokes this script with NO arguments and relies on
    it actually installing Python.  Making detect-only the default would break
    that path silently.
    """
    body = _text(WINDOWS / "check-python.ps1")
    assert "[switch]$DeferToTask" in body
    assert "if ($DeferToTask)" in body, "the deferral must be conditional"


@pytest.mark.parametrize("script", ["bootstrap-task.ps1", "bootstrap-state.ps1"])
def test_bootstrap_scripts_are_packaged(script):
    """A payload absent from the MSI is a bootstrap that never runs."""
    root = ET.parse(MSI_WXS).getroot()
    sources = {f.get("Source") for f in root.iter(f"{{{WIX_NS['w']}}}File")}
    assert script in sources, f"{script} is not packaged by the MSI"
    assert (WINDOWS / script).is_file()


# ---------------------------------------------------------------------------
# The deferred bootstrap must wait on the right signal
# ---------------------------------------------------------------------------


def test_bootstrap_waits_on_the_installer_mutex_not_on_msiexec_processes():
    """Measured regression, 2026-08-13.

    The first implementation waited for ``Get-Process msiexec`` to return
    nothing.  msiexec's SERVICE process deliberately stays resident for about
    ten minutes after an install completes, so the wait never ended promptly:
    the install finished at 14:32:22 and an msiexec process was still present
    300 seconds later, with the mutex long since released.  The bootstrap sat
    idle until its ten-minute timeout expired -- the service appeared, but only
    after ten minutes of looking broken.

    ``Global\\_MSIExecute`` is the mutex that actually returns 1618, so it is
    the only thing worth waiting on.
    """
    body = _text(WINDOWS / "bootstrap-task.ps1")
    assert "Global\\_MSIExecute" in body, "must query the Windows Installer mutex"
    assert not re.search(r"Get-Process\s+(-Name\s+)?['\"]?msiexec", body), (
        "waiting on msiexec PROCESSES is the regression this test exists for; "
        "the service process outlives the transaction by ~10 minutes"
    )


def test_bootstrap_never_exits_non_zero():
    """A non-zero return from a Return=\"check\" custom action rolls the whole
    MSI back -- files removed, no ARP entry -- which is the winget-pkgs
    PR #375773 burn.  Bad news belongs in the state key, not the exit code.
    """
    body = _text(WINDOWS / "bootstrap-task.ps1")
    assert "exit 0" in body
    assert not re.search(r"^\s*exit\s+[1-9]", body, re.M)


# ---------------------------------------------------------------------------
# The bundle
# ---------------------------------------------------------------------------


def test_bundle_chains_prerequisites_before_the_agent():
    """Order is the entire point of the bundle.

    Burn installs each chain entry in its own transaction, so the runtime must
    come BEFORE the MSI; afterwards would leave the MSI's detect pass finding
    nothing and deferring to a task it did not need.  Python is not chained:
    the MSI carries the pinned build (ROADMAP 28.18).
    """
    root = ET.parse(BUNDLE_WXS).getroot()
    chain = root.find(f".//{{{WIX_NS['w']}}}Chain")
    assert chain is not None, "bundle has no Chain"
    ids = [child.get("Id") for child in chain]
    assert ids == [
        "VcRedist",
        "SysManageAgentMsi",
    ], f"unexpected chain order {ids}; the runtime must precede the agent MSI"


def test_bundle_embeds_its_prerequisites():
    """Compressed payloads are what make the bundle work air-gapped.

    A bundle that downloads Python mid-install is useless in exactly the
    estates that most need one self-contained installer -- and "no route to
    python.org" is the most common cause of the original failure.
    """
    root = ET.parse(BUNDLE_WXS).getroot()
    chain = root.find(f".//{{{WIX_NS['w']}}}Chain")
    for child in chain:
        assert (
            child.get("Compressed") == "yes"
        ), f"{child.get('Id')} must be embedded, not downloaded at install time"


def test_bundle_leaves_python_behind_on_uninstall():
    """Removing the agent must not break unrelated software.

    Other things on the box may have started depending on the interpreter we
    installed.  A stray Python is a far smaller sin than a broken application.
    """
    root = ET.parse(BUNDLE_WXS).getroot()
    chain = root.find(f".//{{{WIX_NS['w']}}}Chain")
    for child in chain:
        if child.get("Id") in {"VcRedist", "Python"}:
            assert (
                child.get("Permanent") == "yes"
            ), f"{child.get('Id')} must be Permanent so uninstall leaves it"


def test_the_msi_carries_the_pinned_python_and_uses_it_first():
    """Post-quantum key exchange needs OpenSSL 3.5 (ROADMAP 28.18).

    python.org's Windows Python links OpenSSL 3.0, so the MSI ships the pinned
    build and every place that picks an interpreter takes it first.
    """
    wxs = _text(MSI_WXS)
    assert '<Directory Id="PYTHONFOLDER" Name="python" />' in wxs
    assert '<ComponentGroupRef Id="PythonComponents" />' in wxs
    assert "python\\**" in wxs
    build = _text(WINDOWS / "build-msi.ps1")
    assert "pinned_python.py" in build and "aarch64-pc-windows-msvc" in build
    for script, needle in (
        ("bootstrap-state.ps1", "SysManage Agent\\python\\python.exe"),
        ("install.ps1", '"python\\python.exe"'),
    ):
        assert needle in _text(WINDOWS / script), script
    find = _text(WINDOWS / "bootstrap-state.ps1").split("function Find-SmPython", 1)[1]
    assert find.index("$bundled") < find.index("foreach ($cmd")


# ---------------------------------------------------------------------------
# Icon
# ---------------------------------------------------------------------------


def test_icon_is_committed_and_referenced():
    """Windows CI has no SVG rasteriser, so the .ico must be in the tree."""
    assert (WINDOWS / "sysmanage-agent.ico").is_file()
    assert (WINDOWS / "sysmanage-agent-icon.svg").is_file()
    assert "sysmanage-agent.ico" in _text(BUNDLE_WXS)
    assert "ARPPRODUCTICON" in _text(MSI_WXS)


def test_icon_matches_its_svg_source():
    """A committed binary that has drifted from its source is a mystery blob.

    Needs BOTH an SVG rasteriser and Pillow. The first version checked only for
    ImageMagick and shelled out to a literal "python3", which on the Windows CI
    runner resolved to an interpreter without Pillow -- so the job failed with
    ModuleNotFoundError on a machine that was never going to be able to run this
    check. sys.executable is the interpreter running the tests, and therefore the
    one whose environment the suite was installed into.
    """
    if not shutil.which("magick"):
        pytest.skip("ImageMagick not installed; cannot re-render the icon")
    if importlib.util.find_spec("PIL") is None:
        pytest.skip("Pillow not installed; cannot re-render the icon")

    script = REPO / "scripts" / "build_windows_icon.py"
    result = subprocess.run(  # nosec B603  # fixed local script, no user input
        [sys.executable, str(script), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# PowerShell syntax, checked by PowerShell
# ---------------------------------------------------------------------------


def test_installer_powershell_parses():
    """Ask the consumer, not a regex.

    pwsh exists on the Windows CI leg and on any developer box with PowerShell
    installed; elsewhere this skips rather than pretending to have checked.
    """
    pwsh = shutil.which("pwsh") or shutil.which("powershell")
    if not pwsh:
        pytest.skip("PowerShell not installed; cannot parse-check the scripts")

    scripts = sorted(WINDOWS.glob("*.ps1"))
    assert scripts, "no installer PowerShell scripts found"

    # The paths are embedded in the script rather than passed as arguments:
    # with -Command, trailing arguments are appended to the command TEXT rather
    # than bound to $args, so a path like /home/... parses as a division.
    quoted = ",".join("'" + str(s).replace("'", "''") + "'" for s in scripts)
    checker = (
        f"$bad=0; foreach ($f in @({quoted})) {{ $t=$null; $e=$null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile("
        "$f,[ref]$t,[ref]$e); "
        'if ($e -and $e.Count -gt 0) { $bad++; Write-Output "FAIL $f"; '
        "foreach ($x in $e) { Write-Output $x.Message } } }; exit $bad"
    )
    result = subprocess.run(  # nosec B603  # fixed argv, paths from the repo
        [pwsh, "-NoProfile", "-Command", checker],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# Uninstall leaves nothing in Program Files -- but an upgrade keeps identity
# ---------------------------------------------------------------------------


def _custom(action: str) -> Any:
    root = ET.parse(MSI_WXS).getroot()
    found = [
        c for c in root.iter(f"{{{WIX_NS['w']}}}Custom") if c.get("Action") == action
    ]
    assert len(found) == 1, action
    return found[0]


def test_only_a_full_uninstall_purges_runtime_files():
    """x13s, 2026-10-30: the folder outlived the uninstall with logs and
    agent.db.  The purge must never run during an upgrade, where agent.db
    holds the host's identity token."""
    purge = _custom("RemoveServicePurge")
    plain = _custom("RemoveService")
    assert purge.get("Condition") == 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'
    assert plain.get("Condition") == 'REMOVE="ALL" AND UPGRADINGPRODUCTCODE'
    assert purge.get("Before") == plain.get("Before") == "RemoveFiles"
    root = ET.parse(MSI_WXS).getroot()
    commands = {
        a.get("Id"): a.get("ExeCommand")
        for a in root.iter(f"{{{WIX_NS['w']}}}CustomAction")
    }
    assert commands["RemoveServicePurge"].endswith('remove-service.ps1" -PurgeRuntime')
    assert "-PurgeRuntime" not in commands["RemoveService"]


def test_runtime_files_go_only_after_the_service_and_only_on_purge():
    script = _text(WINDOWS / "remove-service.ps1")
    assert re.search(r"^param\(\[switch\]\$PurgeRuntime\)", script, re.M)
    leftovers = script.index("$Leftovers = @(")
    # After the service has been stopped and removed, never before.
    assert script.index("Stop-Service -Name $ServiceName") < leftovers
    assert script.index("& $nssmPath remove $ServiceName") < leftovers
    purge = script[leftovers : script.index("foreach ($leftover in $Leftovers)")]
    assert "if ($PurgeRuntime)" in purge and "'agent.db'" in purge and "'logs'" in purge
    # The operator's configuration in ProgramData is never removed.
    assert "Remove-Item -Path 'C:\\ProgramData" not in script
    assert "Remove-Item -LiteralPath $LogPath" not in script
