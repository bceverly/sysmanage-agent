# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""CrowdStrike Falcon, SentinelOne, Sophos, Trellix / McAfee and Symantec
detection (2026-12-02).

None of these products was in the lab.  The fixtures are the vendors'
published sample output (or reputable secondary sources where the vendor
publishes none), copied verbatim where a sample exists; each is named.
"""

# pylint: disable=missing-function-docstring,protected-access

import subprocess

import pytest

from src.sysmanage_agent.collection import commercial_av_parsers as parse
from src.sysmanage_agent.collection import commercial_av_vendors as vendors
from src.sysmanage_agent.collection import commercial_av_windows as windows

# insights-core's falconctl parser docstrings (verbatim, trailing dots too).
FALCON_VERSION = "version = 7.14.16703.0\n"
FALCON_RFM = "rfm-state=false.\n"
# Duke OIT, falconctl stats agent_info on macOS.
FALCON_STATS = """=== agent_info ===

version: 6.35.14801.0
agentID: 96A00E4A-64E5-43B7-95A6-703939F7CB7C
customerID: F858934F-17DC-46B6-A1BF-A69994AF93F8
Sensor operational: true
"""
# guardz.com, SentinelOne on Linux.
S1_CONTROL = """Agent state      Enabled
Process Name     PID
orchestrator     41586
network          41587
scanner          41588
agent            41589
firewall         41590
"""
S1_VERSION = """Agent version: 23.3.2.12
SentinelCTL version: 23.3.2.12
Ranger version: 22.3.0.7
Git hash: 0123abc
"""
# Sophos's own sample of sophosctl status (abridged as Sophos shows it).
SOPHOSCTL = """Overall health: Good
\u251c\u2500 \u25cf Communication
\u2502      Name                                 Status          Value
\u2502      Central Poll Server                  Good
\u251c\u2500 \u25cf Components
\u2502      Name                                 Status          Value
\u2502      Base-Component                       Info            1.6.1.63
\u2502      Anti-Virus-Plugin                    Info            1.2.2.33
\u2502      Runtime-Detection-Plugin             Info            5.20.0.264
\u251c\u2500 \u25cf Operations
\u2502      Threat Detector health               Good
\u2502      OnAccess health                      Good
\u251c\u2500 \u25cf Services
\u2502      Name                                 Status
\u2502      Sophos MCS Client                    Good
\u2502      Sophos Anti-Virus                    Good
\u2514\u2500 \u25cf Update
    Last agent update                    Info            2026-08-25 10:31:42 UTC
"""
SAVDSTATUS = "Sophos Anti-Virus is active and on-access scanning is running\n"
# Trellix's ENSL CLI guide (--getoasconfig --summary is verbatim; --version
# is described, not shown: this layout is an assumption).
MFETPCLI_OAS = """On-Access Scan: Enabled
On-Access Scan Compliance status: Compliant
Profile Setting: Standard
Maximum scan time: 45
GTI: Enabled
"""
MFETPCLI_VERSION = """Trellix Endpoint Security for Linux Threat Prevention Version : 10.7.13.123
License Status : Licensed
DAT Version : 5512.0
DAT Date : 24-11-2026
Engine Version : 6700.10107
"""
# Broadcom KB 258849, status.sh.
SYMANTEC_STATUS = """Symantec Agent for Linux
Symantec Endpoint Protection (SEPM) 14.3.3075.5000
Daemon status:
  cafagent             running
  sisamdagent          running
  sisidsagent          running
  sisipsagent          running
Module status:
  sisevt               loaded
  sisap                loaded
"""


class FakeHost:
    """A host with these files, these processes and these command outputs."""

    def __init__(self, files=(), processes=(), outputs=None, euid=998, files_read=None):
        self.files = set(files)
        self.outputs = outputs or {}
        self.calls = []
        self.probe = vendors.Probe(
            "Linux", runner=self.runner, exists=lambda p: p in self.files,
            processes=lambda: set(processes), euid=euid,
            reader=lambda p: (files_read or {}).get(p, ""),
        )  # fmt: skip

    def runner(self, argv, _timeout):
        self.calls.append(argv)
        key = " ".join(argv[2:] if argv[:2] == ["sudo", "-n"] else argv)
        out = self.outputs.get(key)
        if out is None:
            raise FileNotFoundError(argv[0])
        return subprocess.CompletedProcess(argv, 0, out, "")


# --- parsers ------------------------------------------------------------------


def test_falconctl_outputs():
    both = parse.parse_falconctl(FALCON_VERSION + FALCON_RFM)
    assert both == {"version": "7.14.16703.0", "rfm": False}
    assert parse.parse_falconctl("rfm-state=true.\n")["rfm"] is True
    assert parse.parse_falcon_stats(FALCON_STATS) == {
        "version": "6.35.14801.0", "operational": True}  # fmt: skip
    # macOS 10.15 prints no "Sensor operational" line: unknown, not False.
    assert parse.parse_falcon_stats("version: 6.1.0.0\n")["operational"] is None


def test_sentinelone_outputs():
    assert parse.parse_sentinelctl_version(S1_VERSION) == "23.3.2.12"
    assert parse.parse_sentinelctl_control(S1_CONTROL) is True
    assert parse.parse_sentinelctl_control("Agent state      Disabled\n") is False
    win = parse.parse_sentinelctl_windows(
        "SentinelMonitor is loaded\nSentinelAgent is not loaded\nSelf-Protection status: Off\n"
    )
    assert win == {"loaded": False, "self_protection": False}


def test_sophos_outputs():
    status = parse.parse_sophosctl(SOPHOSCTL)
    assert status == {"healthy": True, "base_version": "1.6.1.63",
                      "av_version": "1.2.2.33", "on_access": True,
                      "av_service": True}  # fmt: skip
    assert parse.parse_savdstatus(SAVDSTATUS) == {"active": True, "on_access": True}
    assert parse.parse_savdstatus("")["active"] is None


def test_trellix_outputs():
    assert parse.parse_mfetpcli_oas(MFETPCLI_OAS) is True
    assert parse.parse_mfetpcli_oas("On-Access Scan: Disabled") is False
    version = parse.parse_mfetpcli_version(MFETPCLI_VERSION)
    assert version == {"version": "10.7.13.123", "dat_version": "5512.0",
                       "dat_date": "2026-11-24T00:00:00"}  # fmt: skip


def test_symantec_outputs():
    status = parse.parse_symantec_status(SYMANTEC_STATUS)
    assert status["version"] == "14.3.3075.5000"
    assert status["daemons"]["sisamdagent"] is True
    assert "sisevt" not in status["daemons"]  # a module, not a daemon
    assert parse.parse_sisap_mode("version=1\nmode=ENA\n") is True
    assert parse.parse_sisap_mode("mode=DIS") is False
    # kerneltalks.com, legacy SEP for Linux.
    assert parse.parse_sav_info_a("Enabled\n") is True
    assert parse.parse_sav_info_d("11/24/2019 rev. 2\n") == {
        "version": "11/24/2019 rev. 2", "date": "2019-11-24T00:00:00"}  # fmt: skip
    assert parse.parse_sav_info_d("garbage") == {"version": None, "date": None}


def test_system_extensions():
    listing = ("* * X9E956P446 com.crowdstrike.falcon.Agent (6.35/148.01) Agent "
               "[activated enabled]\n"
               "  2H5GFH3774 com.sophos.endpoint.scanextension (1.0) [activated waiting for user]\n")  # fmt: skip
    assert parse.parse_systemextensions(listing, vendors.FALCON_MAC_EXTENSION) is True
    assert parse.parse_systemextensions(listing, vendors.SOPHOS_MAC_EXTENSION) is False
    assert parse.parse_systemextensions(listing, "com.other") is None


# --- Linux ---------------------------------------------------------------------


def test_nothing_installed_runs_nothing():
    host = FakeHost()
    assert vendors.detect("Linux", host.probe) == []
    assert not host.calls


@pytest.mark.usefixtures("unprivileged_sudo")
def test_crowdstrike_on_linux_through_exact_sudo_rules():
    host = FakeHost(
        files={vendors.FALCONCTL_LINUX}, processes={"falcon-sensor"},
        outputs={f"{vendors.FALCONCTL_LINUX} -g --version": FALCON_VERSION,
                 f"{vendors.FALCONCTL_LINUX} -g --rfm-state": "rfm-state=true.\n"},
    )  # fmt: skip
    (falcon,) = vendors.detect("Linux", host.probe)
    assert (
        falcon["vendor"] == "crowdstrike"
        and falcon["product_version"] == "7.14.16703.0"
    )
    assert falcon["service_enabled"] is True and falcon["antivirus_enabled"] is True
    assert falcon["mode"] == "reduced_functionality"
    assert falcon["on_demand_scan"] is False  # no local scan command
    assert host.calls[0][:2] == ["sudo", "-n"]


def test_a_refused_sudo_leaves_fields_unknown_but_reports_the_product():
    host = FakeHost(files={vendors.FALCONCTL_LINUX}, outputs={})
    (falcon,) = vendors.detect("Linux", host.probe)
    assert falcon["product_version"] is None and falcon["mode"] is None
    assert falcon["service_enabled"] is False  # falcon-sensor is not running


def test_sudo_saying_no_is_not_output():
    host = FakeHost(files={vendors.SENTINELCTL_LINUX}, processes={"s1-agent"},
                    outputs={f"{vendors.SENTINELCTL_LINUX} version":
                             "sudo: a password is required\n",
                             f"{vendors.SENTINELCTL_LINUX} control status": S1_CONTROL})  # fmt: skip
    (s1,) = vendors.detect("Linux", host.probe)
    assert s1["product_version"] is None and s1["antivirus_enabled"] is True


def test_sophos_trellix_and_symantec_on_one_linux_host():
    host = FakeHost(
        files={vendors.SOPHOS_SPL_DIR, vendors.SOPHOS_AVSCANNER, vendors.MFETPCLI,
               vendors.SYMANTEC_AGENT_DIR, vendors.SEP_LEGACY_SAV},
        processes={"mfetpd", "rtvscand"},
        outputs={f"{vendors.SOPHOSCTL} status": SOPHOSCTL,
                 f"{vendors.MFETPCLI} --version": MFETPCLI_VERSION,
                 f"{vendors.MFETPCLI} --getoasconfig --summary": "On-Access Scan: Disabled\n",
                 vendors.SYMANTEC_STATUS: SYMANTEC_STATUS,
                 f"{vendors.SEP_LEGACY_SAV} info -a": "Enabled\n",
                 f"{vendors.SEP_LEGACY_SAV} info -d": "11/24/2019 rev. 2\n"},
        files_read={vendors.SISAP_STATUS: "mode=ENA\n"},
    )  # fmt: skip
    found = {p["product_name"]: p for p in vendors.detect("Linux", host.probe)}
    sophos = found["Sophos Protection for Linux"]
    assert sophos["product_version"] == "1.6.1.63" and sophos["on_demand_scan"] is True
    assert sophos["realtime_protection_enabled"] is True
    trellix = found["Trellix Endpoint Security for Linux"]
    # Running, but on-access scanning off: not protecting.
    assert trellix["service_enabled"] is True and trellix["antivirus_enabled"] is False
    assert trellix["signature_version"] == "5512.0"
    agent = found["Symantec Agent for Linux"]
    assert agent["product_version"] == "14.3.3075.5000"
    assert agent["realtime_protection_enabled"] is True
    legacy = found["Symantec Endpoint Protection for Linux"]
    assert legacy["signature_last_updated"] == "2019-11-24T00:00:00"
    # status.sh takes no arguments, so it runs WITHOUT sudo (a bare sudoers
    # rule would allow it any arguments).
    assert [vendors.SYMANTEC_STATUS] in host.calls


def test_legacy_sophos_av_for_linux():
    host = FakeHost(files={vendors.SAVDSTATUS, vendors.SAVSCAN},
                    outputs={vendors.SAVDSTATUS: SAVDSTATUS})  # fmt: skip
    (sav,) = vendors.detect("Linux", host.probe)
    assert sav["antivirus_enabled"] is True and sav["on_demand_scan"] is True
    assert [vendors.SAVDSTATUS] in host.calls


def test_the_bsds_have_none_of_these_vendors():
    assert vendors.detect("FreeBSD", FakeHost().probe) == []


# --- macOS -----------------------------------------------------------------------


def test_macos_products_as_root():
    listing = (
        "  2H5GFH3774 com.sophos.endpoint.scanextension (1.0) [activated enabled]\n"
    )
    app = vendors.SEP_MAC_APPS[0]
    host = FakeHost(
        files={vendors.FALCONCTL_MAC, vendors.SENTINEL_MAC_DIR, app},
        processes={"sentineld", "symdaemon"}, euid=0,
        outputs={f"{vendors.FALCONCTL_MAC} stats agent_info": FALCON_STATS,
                 "/usr/bin/systemextensionsctl list": listing},
    )  # fmt: skip
    plist = (b'<?xml version="1.0"?><plist version="1.0"><dict>'
             b"<key>CFBundleShortVersionString</key><string>14.2.4806.1100</string>"
             b"</dict></plist>")  # fmt: skip
    found = {p["vendor"]: p for p in vendors.detect_macos(host.probe, lambda _p: plist)}
    assert found["crowdstrike"]["product_version"] == "6.35.14801.0"
    assert found["sentinelone"]["service_enabled"] is True
    assert found["sophos"]["service_enabled"] is True
    assert found["symantec"]["product_version"] == "14.2.4806.1100"
    assert all(call[0] != "sudo" for call in host.calls)  # macOS agent is root


# --- Windows -----------------------------------------------------------------------

ENV = {"ProgramFiles": "C:\\Program Files", "ProgramFiles(x86)": "C:\\Program Files (x86)",
       "SystemRoot": "C:\\Windows"}  # fmt: skip


def test_windows_runs_nothing_without_a_vendor_folder():
    host = FakeHost()
    assert windows.detect(host.probe, ENV, finder=lambda _p: []) == []
    assert not host.calls


def test_windows_products_from_one_status_script():
    s1 = "C:\\Program Files\\SentinelOne\\Sentinel Agent 23.4.2.14"
    files = {"C:\\Program Files\\CrowdStrike", "C:\\Program Files\\SentinelOne",
             "C:\\Program Files\\Sophos\\Endpoint Defense",
             "C:\\Program Files\\Sophos\\Endpoint Defense\\sophosinterceptxcli.exe",
             "C:\\Program Files\\McAfee\\Endpoint Security\\Threat Prevention",
             "C:\\Program Files (x86)\\Symantec\\Symantec Endpoint Protection"}  # fmt: skip
    script = "\n".join([
        "SVC:CSFalconService|Running", "SVC:csagent|Running",
        "SVC:SentinelAgent|Running", "SVC:SepMasterService|Running", "SVC:Sophos|Stopped",
        "VER:C:\\Program Files\\CrowdStrike\\CSFalconService.exe|7.18.17106.0",
        "VER:C:\\Program Files\\Sophos\\Endpoint Defense\\SEDService.exe|2024.3.1.2",
        "SEP:AVRunningStatus|1", "SEP:LatestVirusDefsDate|2026-12-01",
        "SEP:LatestVirusDefsRevision|3", "SEP:ProductVersion|14.3.10148.8000",
    ])  # fmt: skip

    def runner(argv, _timeout):
        if argv[0].endswith("powershell.exe"):
            assert "C:\\Program Files" not in " ".join(argv)  # paths via env only
            return subprocess.CompletedProcess(argv, 0, script, "")
        if argv[0].endswith("SentinelCtl.exe"):
            return subprocess.CompletedProcess(
                argv, 0, "Self-Protection status: On\n", ""
            )
        raise FileNotFoundError(argv[0])

    probe = vendors.Probe("Windows", runner=runner, exists=lambda p: p in files,
                          processes=lambda: {"mfetp.exe"}, euid=0)  # fmt: skip
    found = {p["vendor"]: p for p in windows.detect(probe, ENV, finder=lambda _p: [s1])}
    assert found["crowdstrike"]["product_version"] == "7.18.17106.0"
    assert found["crowdstrike"]["antivirus_enabled"] is True
    assert found["sentinelone"]["product_version"] == "23.4.2.14"  # from its folder
    assert found["sentinelone"]["tamper_protection_enabled"] is True
    assert found["sophos"]["service_enabled"] is False
    assert found["sophos"]["on_demand_scan"] is True
    assert found["trellix"]["service_enabled"] is True
    sep = found["symantec"]
    assert sep["product_version"] == "14.3.10148.8000"
    assert sep["realtime_protection_enabled"] is True
    assert sep["signature_version"] == "2026-12-01 rev. 3"
    assert sep["signature_last_updated"] == "2026-12-01T00:00:00"


def test_windows_status_lines_are_parsed_strictly():
    status = windows.parse_status("junk\nSVC:x|Running\nVER:C:\\A.exe|1.2\nSEP:noBar\n")
    assert status == {"SVC": {"x": "Running"}, "VER": {"c:\\a.exe": "1.2"}, "SEP": {}}
