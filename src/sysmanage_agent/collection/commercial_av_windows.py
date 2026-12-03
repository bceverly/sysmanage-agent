# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Commercial endpoint products on Windows, beyond Defender (2026-12-02).

The evidence, per vendor (each from its vendor's documentation unless
marked otherwise):

* CrowdStrike Falcon -- ``Program Files\\CrowdStrike\\CSFalconService.exe``;
  services ``CSFalconService`` and ``csagent`` (the sensor's driver).
* SentinelOne -- ``Program Files\\SentinelOne\\Sentinel Agent <version>\\``
  (a versioned folder; secondary sources), service ``SentinelAgent``,
  ``SentinelCtl.exe status`` (``Self-Protection status``).
* Sophos -- ``Program Files\\Sophos\\Endpoint Defense\\SEDService.exe``,
  service "Sophos Endpoint Defense Service" (by display name: its short
  name is not documented); ``sophosinterceptxcli.exe`` beside it is the
  on-demand scanner the vendor leg runs.
* Trellix / McAfee -- ``Program Files\\McAfee\\Endpoint Security\\Threat
  Prevention\\mfetp.exe`` running (Endpoint Security Threat Prevention).
* Symantec -- ``Program Files[ (x86)]\\Symantec\\Symantec Endpoint
  Protection\\``, service ``SepMasterService``, and its own state in the
  registry (``...\\CurrentVersion\\Public-Opstate``: ``AVRunningStatus``,
  ``LatestVirusDefsDate``, ``LatestVirusDefsRevision``; Broadcom KB 181033).

Product versions are the executables' own file versions.  Nothing runs at
all unless one of these folders exists, and then ONE fixed PowerShell
script reads services, versions and Symantec's registry values; the paths
it reads go in its environment, never on its command line.
"""

import glob
import ntpath
import os
import re
from datetime import datetime
from typing import Dict, List, Mapping, Optional

from src.sysmanage_agent.collection import commercial_av_parsers as parse
from src.sysmanage_agent.collection.commercial_av_vendors import Probe, product

PATHS_VARIABLE = "SYSMANAGE_AV_PATHS"
SERVICES = ("CSFalconService", "csagent", "SentinelAgent", "SepMasterService")
SOPHOS_SERVICE = "Sophos Endpoint Defense Service"
_SEP_KEY = "SOFTWARE\\Symantec\\Symantec Endpoint Protection"
STATUS_SCRIPT = (
    "$ErrorActionPreference = 'SilentlyContinue'; "
    "foreach ($n in @('" + "','".join(SERVICES) + "')) { "
    "$s = Get-Service -Name $n; if ($s) { 'SVC:' + $n + '|' + $s.Status } }; "
    f"$s = Get-Service -DisplayName '{SOPHOS_SERVICE}'; "
    "if ($s) { 'SVC:Sophos|' + $s.Status }; "
    f"foreach ($p in ($env:{PATHS_VARIABLE} -split '\\|')) {{ "
    "if ($p -and (Test-Path -LiteralPath $p)) { "
    "'VER:' + $p + '|' + (Get-Item -LiteralPath $p).VersionInfo.ProductVersion } }; "
    "foreach ($root in @('HKLM:\\SOFTWARE', 'HKLM:\\SOFTWARE\\Wow6432Node')) { "
    "$o = Get-ItemProperty ($root + '\\Symantec\\Symantec Endpoint Protection"
    "\\CurrentVersion\\Public-Opstate'); "
    "if ($o) { foreach ($v in @('AVRunningStatus', 'LatestVirusDefsDate', "
    "'LatestVirusDefsRevision')) { if ($null -ne $o.$v) { 'SEP:' + $v + '|' + $o.$v } } }; "
    "$m = Get-ItemProperty ($root + '\\Symantec\\Symantec Endpoint Protection\\SMC'); "
    "if ($m -and $m.ProductVersion) { 'SEP:ProductVersion|' + $m.ProductVersion } }"
)


def folders(environ: Optional[Mapping[str, str]] = None) -> Dict[str, List[str]]:
    """Where each vendor installs, under this host's Program Files."""
    env = os.environ if environ is None else environ
    pf = env.get("ProgramFiles") or "C:\\Program Files"
    pf86 = env.get("ProgramFiles(x86)") or "C:\\Program Files (x86)"
    return {
        "crowdstrike": [ntpath.join(pf, "CrowdStrike")],
        "sentinelone": [ntpath.join(pf, "SentinelOne")],
        "sophos": [ntpath.join(pf, "Sophos", "Endpoint Defense")],
        "trellix": [ntpath.join(pf, "McAfee", "Endpoint Security", "Threat Prevention")],
        "symantec": [ntpath.join(base, "Symantec", "Symantec Endpoint Protection")
                     for base in (pf, pf86)],  # fmt: skip
    }


def sentinel_folder(root: str, finder=glob.glob) -> Optional[str]:
    """The newest ``Sentinel Agent <version>`` folder."""
    found = sorted(finder(ntpath.join(root, "Sentinel Agent *")))
    return found[-1] if found else None


def parse_status(text: str) -> Dict[str, Dict[str, str]]:
    """The script's ``SVC:``, ``VER:`` and ``SEP:`` lines."""
    out: Dict[str, Dict[str, str]] = {"SVC": {}, "VER": {}, "SEP": {}}
    for raw in (text or "").splitlines():
        kind, sep, rest = raw.strip().partition(":")
        if sep and kind in out:
            key, separator, value = rest.rpartition("|")
            if separator:
                out[kind][
                    key.strip().lower() if kind == "VER" else key.strip()
                ] = value.strip()
    return out


def _running(status: Dict[str, Dict[str, str]], *names: str) -> Optional[bool]:
    states = [status["SVC"].get(name) for name in names if name in status["SVC"]]
    if not states:
        return None
    return all(state.lower() == "running" for state in states)


def _version(status, path: str) -> Optional[str]:
    return status["VER"].get(path.lower()) or None


def _sep_date(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(value.strip(), fmt).isoformat()
        except ValueError:
            continue
    return None


def _symantec(status) -> Dict[str, object]:
    sep = status["SEP"]
    running = sep.get("AVRunningStatus")
    realtime = {"1": True, "0": False}.get((running or "").strip())
    date, revision = sep.get("LatestVirusDefsDate"), sep.get("LatestVirusDefsRevision")
    signature = " rev. ".join(v for v in (date, revision) if v) or None
    return product(
        "Symantec Endpoint Protection", "symantec", sep.get("ProductVersion"),
        _running(status, "SepMasterService"), realtime,
        signature_version=signature, signature_last_updated=_sep_date(date),
    )  # fmt: skip


def detect(probe: Probe, environ=None, finder=glob.glob) -> List[Dict[str, object]]:
    """Every one of the five vendors' products on this Windows host."""
    where = folders(environ)
    present = {vendor: next((f for f in paths if probe.exists(f)), None)
               for vendor, paths in where.items()}  # fmt: skip
    if not any(present.values()):
        return []
    sentinel = (
        sentinel_folder(present["sentinelone"], finder)
        if present["sentinelone"]
        else None
    )
    exes = {
        "crowdstrike": ntpath.join(present["crowdstrike"] or "", "CSFalconService.exe"),
        "sentinelone": ntpath.join(sentinel or "", "SentinelAgent.exe"),
        "sophos": ntpath.join(present["sophos"] or "", "SEDService.exe"),
        "trellix": ntpath.join(present["trellix"] or "", "mfetp.exe"),
    }
    status = parse_status(
        _script(probe, [p for v, p in exes.items() if present[v]], environ)
    )
    found: List[Dict[str, object]] = []
    if present["crowdstrike"]:
        found.append(product("CrowdStrike Falcon", "crowdstrike",
                             _version(status, exes["crowdstrike"]),
                             _running(status, "CSFalconService", "csagent")))  # fmt: skip
    if present["sentinelone"]:
        found.append(_sentinelone(probe, status, sentinel, exes["sentinelone"]))
    if present["sophos"]:
        cli = ntpath.join(present["sophos"], "sophosinterceptxcli.exe")
        found.append(product("Sophos Endpoint", "sophos", _version(status, exes["sophos"]),
                             _running(status, "Sophos"),
                             on_demand_scan=probe.exists(cli)))  # fmt: skip
    if present["trellix"]:
        found.append(product("Trellix Endpoint Security", "trellix",
                             _version(status, exes["trellix"]),
                             probe.process("mfetp.exe")))  # fmt: skip
    if present["symantec"]:
        found.append(_symantec(status))
    return found


def _sentinelone(probe, status, folder, exe) -> Dict[str, object]:
    version = _version(status, exe)
    if not version and folder:
        match = re.search(r"Sentinel Agent (\d+(?:\.\d+)+)$", folder)
        version = match.group(1) if match else None
    ctl = parse.parse_sentinelctl_windows(
        probe.run([ntpath.join(folder, "SentinelCtl.exe"), "status"]) if folder else ""
    )
    running = _running(status, "SentinelAgent")
    if ctl["loaded"] is False:
        running = False
    return product("SentinelOne", "sentinelone", version, running,
                   tamper_protection_enabled=ctl["self_protection"])  # fmt: skip


def _script(probe: Probe, paths: List[str], environ=None) -> str:
    """Run the fixed status script, the paths in its environment."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.backup import av_exclusion

    shell = av_exclusion.powershell(environ)
    os.environ[PATHS_VARIABLE] = "|".join(paths)
    try:
        return probe.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", STATUS_SCRIPT]
        )
    finally:
        os.environ.pop(PATHS_VARIABLE, None)
