# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip on Windows: Microsoft Defender's process exclusion for restate.
PowerShell is faked; what matters is that the path never reaches a command
line, that the list is read first (idempotent) and again afterwards, and
that nothing here ever fails Equip."""

# pylint: disable=redefined-outer-name

import asyncio
import hashlib

import pytest

from src.sysmanage_agent.backup import av_exclusion as av
from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release

EXE = "C:\\Program Files\\restate\\restate.exe"
PROXY = "C:\\Program Files\\restate\\restate-proxy.exe"


class FakePowerShell:
    """Defender's exclusion list, kept (or dropped, under a policy)."""

    def __init__(self, defender=True, excluded=(), products=(), keeps=True):
        self.defender, self.keeps = defender, keeps
        self.excluded, self.products = list(excluded), list(products)
        self.calls = []

    async def __call__(self, argv, env):
        self.calls.append((argv, dict(env)))
        script = argv[-1]
        if script == av.READ_SCRIPT:
            lines = [f"AV:{name}" for name in self.products]
            if self.defender:
                lines += ["DEFENDER"] + [f"EXCL:{p}" for p in self.excluded]
            return 0, "\r\n".join(lines)
        assert script == av.ADD_SCRIPT
        if self.keeps:
            self.excluded.append(env[av.PATH_VARIABLE])
            return 0, ""
        return 1, "Operation failed: tamper protection"


def _exclude(shell, path=EXE, exists=lambda p: False):
    return asyncio.run(av.exclude_restate(path, run=shell, exists=exists))


@pytest.mark.parametrize(
    "path,ok",
    [(EXE, True), (PROXY, True), ("D:\\Tools\\RESTATE.EXE", True),
     ("restate.exe", False), ("\\\\nas\\share\\restate.exe", False),
     ("C:\\Program Files\\restate\\evil.exe", False),
     ("C:\\x\\notrestate.exe", False), ("C:\\x\"; Remove-Item\\restate.exe", False),
     ("C:\\x\nrestate.exe", False), ("C:\\x\\..\\restate.exe", True), (None, False),
     ("/usr/local/bin/restate", False), ("d:\\x\\restate.exe", True),
     ("1:\\x\\restate.exe", False), ("_:\\x\\restate.exe", False)],
)  # fmt: skip
def test_only_an_absolute_restate_exe_is_accepted(path, ok):
    assert av.valid_exe(path) is ok


def test_an_exclusion_is_added_and_the_path_never_reaches_a_command_line():
    shell = FakePowerShell()
    result = _exclude(shell)
    assert result == {"defender_exclusion": av.ADDED, "antivirus_exclusions": []}
    adds = [(a, e) for a, e in shell.calls if a[-1] == av.ADD_SCRIPT]
    assert adds and adds[0][1] == {av.PATH_VARIABLE: EXE}
    for argv, _env in shell.calls:
        assert argv[0].lower().endswith("\\powershell.exe")
        assert argv[1:4] == ["-NoProfile", "-NonInteractive", "-Command"]
        assert EXE not in " ".join(argv)
    assert shell.calls[-1][0][-1] == av.READ_SCRIPT  # read back afterwards


def test_an_exclusion_already_there_is_left_alone():
    shell = FakePowerShell(excluded=[EXE.upper()])
    assert _exclude(shell)["defender_exclusion"] == av.PRESENT
    assert len(shell.calls) == 1


def test_restate_proxy_beside_it_is_excluded_too():
    shell = FakePowerShell(excluded=[EXE])
    result = _exclude(shell, exists=lambda p: p == PROXY)
    assert result["defender_exclusion"] == av.ADDED
    assert shell.excluded == [EXE, PROXY]


def test_no_defender_changes_nothing():
    shell = FakePowerShell(defender=False)
    assert _exclude(shell)["defender_exclusion"] == av.NO_DEFENDER
    assert len(shell.calls) == 1


def test_tamper_protection_or_policy_is_reported_not_failed():
    result = _exclude(FakePowerShell(keeps=False))
    assert result["defender_exclusion"] == av.BLOCKED
    assert "tamper" in result["defender_exclusion_detail"]


def test_an_exclusion_a_policy_drops_silently_is_blocked():
    shell = FakePowerShell()

    async def drops(argv, env):
        code, out = await shell(argv, env)
        shell.excluded.clear()
        return code, out

    assert _exclude(drops)["defender_exclusion"] == av.BLOCKED


def test_a_bad_path_or_missing_powershell_fails_softly():
    shell = FakePowerShell()
    assert _exclude(shell, path=None)["defender_exclusion"] == av.FAILED
    assert not shell.calls

    async def missing(_argv, _env):
        raise FileNotFoundError("powershell.exe")

    assert _exclude(missing)["defender_exclusion"] == av.FAILED

    async def broken(_argv, _env):
        return 1, "PowerShell broke"

    assert _exclude(broken)["defender_exclusion"] == av.FAILED


def test_other_products_are_reported_never_changed():
    shell = FakePowerShell(products=[
        "Windows Defender", "CrowdStrike Falcon Sensor", "SentinelOne Agent",
        "Norton 360", "Norton 360"])  # fmt: skip
    result = _exclude(shell)
    assert result["antivirus_exclusions"] == [
        {"product": "CrowdStrike Falcon Sensor", "status": av.MANUAL,
         "vendor": "crowdstrike", "exclude": EXE},
        {"product": "SentinelOne Agent", "status": av.MANUAL,
         "vendor": "sentinelone", "exclude": EXE},
        {"product": "Norton 360", "status": av.NOT_SUPPORTED},
    ]  # fmt: skip


def test_a_console_product_with_no_known_vendor_names_none():
    entries = av.others(
        ["Cortex XDR", "McAfee Endpoint Security", "Symantec Endpoint"], EXE
    )
    assert entries[0] == {"product": "Cortex XDR", "status": av.MANUAL}
    assert entries[1]["vendor"] == "trellix" and entries[2]["vendor"] == "symantec"


def test_linux_and_macos_console_products_come_from_detection():
    detected = [
        {"product_name": "CrowdStrike Falcon", "vendor": "crowdstrike"},
        {"product_name": "Microsoft Defender for Endpoint", "vendor": "defender"},
        {"product_name": "CrowdStrike Falcon", "vendor": "crowdstrike"},
        {"product_name": "", "vendor": "sophos"},
    ]
    assert av.console_products(detected, "/usr/sbin/restate") == [
        {"product": "CrowdStrike Falcon", "status": av.MANUAL,
         "vendor": "crowdstrike", "exclude": "/usr/sbin/restate"},
    ]  # fmt: skip
    assert "exclude" not in av.console_products(detected, None)[0]


def test_a_linux_equip_lists_console_products(monkeypatch):
    async def install(*_args, **_kwargs):
        return {"success": True, "installed": "ppa"}

    monkeypatch.setattr(equip, "_install", install)
    monkeypatch.setattr(equip.restate_probe, "locate", lambda: "/usr/sbin/restate")

    def detect():
        return [{"product_name": "Sophos Protection for Linux", "vendor": "sophos"}]

    result = asyncio.run(equip.equip("/tmp/x", system="Linux", detect=detect))
    assert result["antivirus_exclusions"][0]["exclude"] == "/usr/sbin/restate"

    def broken():
        raise RuntimeError("no")

    assert "antivirus_exclusions" not in asyncio.run(
        equip.equip("/tmp/x", system="Linux", detect=broken)
    )
    assert "antivirus_exclusions" not in asyncio.run(
        equip.equip("/tmp/x", system="Linux")
    )


def test_powershell_by_its_full_path():
    assert av.powershell({"SystemRoot": "C:\\WINDOWS"}) == (
        "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    )
    assert av.powershell({}).startswith("C:\\Windows\\System32\\")


# --- Equip on Windows ---------------------------------------------------------


def _windows_equip(monkeypatch, tmp_path, code=0):
    body, name = b"msi", "restate-3.6.0.0-windows-x86_64.msi"
    sums = f"{hashlib.sha256(body).hexdigest()}  ./{name}\n".encode()

    def get(url, _limit):
        if url.endswith("/latest"):
            return release.RELEASES_URL + "/tag/v3.6.0.0", b""
        return url, sums if url.endswith("SHA256SUMS") else body

    async def run(_argv):
        return code, "msiexec"

    seen = []

    async def exclude(path):
        seen.append(path)
        return {"defender_exclusion": av.ADDED, "antivirus_exclusions": []}

    monkeypatch.setattr(equip.platform, "machine", lambda: "AMD64")
    monkeypatch.setattr(equip.windows_backup, "locate_restate", lambda _which: EXE)
    result = asyncio.run(equip.equip(str(tmp_path), run=run, fetch=get,
                                     system="Windows", exclude=exclude))  # fmt: skip
    return result, seen


def test_windows_equip_excludes_the_installed_restate(monkeypatch, tmp_path):
    result, seen = _windows_equip(monkeypatch, tmp_path)
    assert result["success"] is True and seen == [EXE]
    assert result["defender_exclusion"] == av.ADDED


def test_a_failed_install_excludes_nothing(monkeypatch, tmp_path):
    result, seen = _windows_equip(monkeypatch, tmp_path, code=1603)
    assert result["success"] is False and not seen
    assert "defender_exclusion" not in result
