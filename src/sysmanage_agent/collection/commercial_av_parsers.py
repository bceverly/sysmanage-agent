# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Parsing what commercial endpoint products' own tools print (2026-12-02).

Pure functions over text, so every one is tested against recorded output.
None of these products was in the lab: each parser is written to the output
its vendor documents (or, where the vendor documents none, to what
reputable secondary sources show), and the sources are named beside it.
Anything a parser does not recognize is left as None -- unknown, never
guessed.

* CrowdStrike Falcon -- Linux ``falconctl -g --version`` / ``--rfm-state``
  (``version = 7.14.16703.0``, ``rfm-state=false.``: insights-core's
  falconctl parser), macOS ``falconctl stats agent_info`` (``version:``,
  ``Sensor operational: true``: Duke OIT).
* SentinelOne -- ``sentinelctl version`` (``Agent version: 23.3.2.12``),
  Linux ``sentinelctl control status`` (``Agent state      Enabled``),
  Windows ``SentinelCtl.exe status`` (``SentinelAgent is not loaded``,
  ``Self-Protection status: Off``).
* Sophos -- Protection for Linux ``sophosctl status`` (Sophos's sample:
  ``Overall health: Good``, components with versions, ``OnAccess health``),
  legacy Anti-Virus for Linux ``savdstatus``.
* Trellix / McAfee -- ENS for Linux ``mfetpcli --version`` (product, DAT
  version and date; no verbatim sample published) and ``mfetpcli
  --getoasconfig --summary`` (``On-Access Scan: Enabled``: the CLI guide).
* Symantec -- Agent for Linux ``/usr/lib/symantec/status.sh`` (Broadcom KB
  258849), ``/proc/sisap/status`` (``mode=ENA``), legacy SEP for Linux
  ``sav info -a`` / ``sav info -d`` (``Enabled``, ``11/24/2019 rev. 2``).
"""

import re
from datetime import datetime
from typing import Dict, Optional

_VERSION = re.compile(r"\b(\d+(?:\.\d+){1,3})\b")
_DMY = re.compile(r"\b(\d{1,2})-(\d{1,2})-(\d{4})\b")
_MDY = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")


def _bool(text: str) -> Optional[bool]:
    word = text.strip().strip(".\"'").lower()
    if word in ("true", "yes", "on", "enabled", "good", "running", "loaded", "ena"):
        return True
    if word in ("false", "no", "off", "disabled", "bad", "stopped", "dis"):
        return False
    return None


def _clean(value: str) -> str:
    return value.strip().rstrip(".").strip().strip('"')


def _iso(day: int, month: int, year: int) -> Optional[str]:
    try:
        return datetime(year, month, day).isoformat()
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# CrowdStrike Falcon
# ---------------------------------------------------------------------------


def parse_falconctl(text: str) -> Dict[str, object]:
    """Linux ``falconctl -g --version`` and ``--rfm-state`` (one option per
    call; their outputs may be joined): ``{"version", "rfm"}``."""
    out: Dict[str, object] = {"version": None, "rfm": None}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line.startswith("version"):
            _key, _sep, value = line.partition("=")
            match = _VERSION.search(value)
            out["version"] = match.group(1) if match else None
        elif line.startswith("rfm-state"):
            _key, _sep, value = line.partition("=")
            out["rfm"] = _bool(_clean(value))
    return out


def parse_falcon_stats(text: str) -> Dict[str, object]:
    """macOS ``falconctl stats agent_info``: ``{"version", "operational"}``
    ("Sensor operational" is missing on macOS 10.15: None)."""
    out: Dict[str, object] = {"version": None, "operational": None}
    for raw in (text or "").splitlines():
        key, sep, value = raw.strip().partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key == "version":
            match = _VERSION.search(value)
            out["version"] = match.group(1) if match else None
        elif key == "sensor operational":
            out["operational"] = _bool(value)
    return out


# ---------------------------------------------------------------------------
# SentinelOne
# ---------------------------------------------------------------------------


def parse_sentinelctl_version(text: str) -> Optional[str]:
    """``Agent version: 23.3.2.12`` -> ``23.3.2.12``."""
    for raw in (text or "").splitlines():
        key, sep, value = raw.strip().partition(":")
        if sep and key.strip().lower() == "agent version":
            match = _VERSION.search(value)
            return match.group(1) if match else None
    return None


def parse_sentinelctl_control(text: str) -> Optional[bool]:
    """Linux ``sentinelctl control status``: ``Agent state      Enabled``."""
    for raw in (text or "").splitlines():
        parts = raw.split()
        if (
            len(parts) >= 3
            and parts[0].lower() == "agent"
            and parts[1].lower() == "state"
        ):
            return _bool(parts[2])
    return None


def parse_sentinelctl_windows(text: str) -> Dict[str, Optional[bool]]:
    """Windows ``SentinelCtl.exe status``: ``{"loaded", "self_protection"}``."""
    out: Dict[str, Optional[bool]] = {"loaded": None, "self_protection": None}
    for raw in (text or "").splitlines():
        line = raw.strip()
        lower = line.lower()
        if lower.startswith("sentinelagent is"):
            out["loaded"] = "not loaded" not in lower
        elif lower.startswith("self-protection status"):
            out["self_protection"] = _bool(line.partition(":")[2])
    return out


# ---------------------------------------------------------------------------
# Sophos
# ---------------------------------------------------------------------------


def _version_in(text: str) -> Optional[str]:
    match = _VERSION.search(text)
    return match.group(1) if match else None


# sophosctl rows: name -> the key its version (from the value) or its state
# (from the status) goes in.
_SOPHOS_VERSIONS = {"base-component": "base_version", "anti-virus-plugin": "av_version"}
_SOPHOS_STATES = {"onaccess health": "on_access", "sophos anti-virus": "av_service"}


def _sophosctl_row(line: str, out: Dict[str, object]) -> None:
    """One ``Name  Status  [Value]`` row into ``out``, when it is one."""
    cells = re.split(r"\s{2,}", line)
    if len(cells) < 2:
        return
    name, status = cells[0].lower(), cells[1]
    if name in _SOPHOS_VERSIONS:
        out[_SOPHOS_VERSIONS[name]] = _version_in(cells[2] if len(cells) > 2 else "")
    elif name in _SOPHOS_STATES:
        out[_SOPHOS_STATES[name]] = _bool(status)


def parse_sophosctl(text: str) -> Dict[str, object]:
    """Sophos Protection for Linux ``sophosctl status``: ``{"healthy",
    "base_version", "av_version", "on_access", "av_service"}``.  The output
    draws a tree with box-drawing characters; each row is ``Name  Status
    [Value]`` once they are stripped."""
    out: Dict[str, object] = {"healthy": None, "base_version": None, "av_version": None,
                              "on_access": None, "av_service": None}  # fmt: skip
    for raw in (text or "").splitlines():
        line = re.sub(r"[─-╿●]", " ", raw).strip()
        if line.lower().startswith("overall health:"):
            out["healthy"] = _bool(line.partition(":")[2])
        else:
            _sophosctl_row(line, out)
    return out


def parse_savdstatus(text: str) -> Dict[str, Optional[bool]]:
    """Legacy Sophos Anti-Virus for Linux ``savdstatus``: "Sophos
    Anti-Virus is active and on-access scanning is running"."""
    lower = (text or "").lower()
    active = None
    if "is active" in lower:
        active = True
    elif "not running" in lower or "is not active" in lower or "inactive" in lower:
        active = False
    on_access = None
    if "on-access scanning is running" in lower:
        on_access = True
    elif "on-access scanning is not running" in lower:
        on_access = False
    return {"active": active, "on_access": on_access}


# ---------------------------------------------------------------------------
# Trellix / McAfee
# ---------------------------------------------------------------------------


def _mfetpcli_dat(raw: str, out: Dict[str, Optional[str]]) -> None:
    """A line naming the DAT: its date (the first one seen) or else its
    version (the first one seen)."""
    date = _DMY.search(raw)
    if date and not out["dat_date"]:
        day, month, year = (int(g) for g in date.groups())
        out["dat_date"] = _iso(day, month, year)
        return
    match = re.search(r"\b(\d+(?:\.\d+)*)\b", raw.partition(":")[2] or raw)
    if match and not out["dat_version"]:
        out["dat_version"] = match.group(1)


def parse_mfetpcli_version(text: str) -> Dict[str, Optional[str]]:
    """ENS for Linux ``mfetpcli --version``: the product version, the DAT
    version and the DAT date (dd-mm-yyyy).  Trellix documents what it
    prints, not its layout: the product version is the first version on a
    line naming the product or "version" (and not the DAT or engine), the
    DAT one is on a line naming the DAT."""
    out: Dict[str, Optional[str]] = {"version": None, "dat_version": None,
                                     "dat_date": None}  # fmt: skip
    for raw in (text or "").splitlines():
        lower = raw.lower()
        if "dat" in lower.split() or "dat version" in lower or "dat date" in lower:
            _mfetpcli_dat(raw, out)
        elif "engine" in lower or "license" in lower:
            continue
        elif "version" in lower and not out["version"]:
            out["version"] = _version_in(raw)
    return out


def parse_mfetpcli_oas(text: str) -> Optional[bool]:
    """``mfetpcli --getoasconfig --summary``: ``On-Access Scan: Enabled``."""
    for raw in (text or "").splitlines():
        key, sep, value = raw.strip().partition(":")
        if sep and key.strip().lower() == "on-access scan":
            return _bool(value)
    return None


# ---------------------------------------------------------------------------
# Symantec / Broadcom
# ---------------------------------------------------------------------------


# The status.sh section headings: daemons are listed under the first.
_SYMANTEC_SECTIONS = ("daemon status", "module status")


def parse_symantec_status(text: str) -> Dict[str, object]:
    """Symantec Agent for Linux ``status.sh``: ``{"version", "daemons"}``
    (daemon -> running?)."""
    out: Dict[str, object] = {"version": None, "daemons": {}}
    daemons: Dict[str, Optional[bool]] = {}
    section = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        lower = line.lower()
        if "endpoint protection" in lower and out["version"] is None:
            out["version"] = _version_in(line)
            continue
        if lower.startswith(_SYMANTEC_SECTIONS):
            section = "daemons" if lower.startswith("daemon status") else None
        elif section == "daemons" and len(line.split()) == 2:
            name, state = line.split()
            daemons[name] = _bool(state)
    out["daemons"] = daemons
    return out


def parse_sisap_mode(text: str) -> Optional[bool]:
    """``/proc/sisap/status``: ``mode=ENA`` (Auto-Protect on) or ``mode=DIS``."""
    match = re.search(r"mode\s*=\s*(\w+)", text or "", re.I)
    return _bool(match.group(1)) if match else None


def parse_sav_info_a(text: str) -> Optional[bool]:
    """Legacy SEP for Linux ``sav info -a``: ``Enabled`` / ``Disabled``."""
    first = (text or "").strip().splitlines()
    return _bool(first[0]) if first else None


def parse_sav_info_d(text: str) -> Dict[str, Optional[str]]:
    """``sav info -d``: ``11/24/2019 rev. 2`` -> the definitions' version
    (as printed) and date."""
    line = (text or "").strip().splitlines()
    if not line or not _MDY.search(line[0]):
        return {"version": None, "date": None}
    month, day, year = (int(g) for g in _MDY.search(line[0]).groups())
    return {"version": line[0].strip(), "date": _iso(day, month, year)}


def parse_systemextensions(text: str, identifier: str) -> Optional[bool]:
    """macOS ``systemextensionsctl list``: is ``identifier`` there and
    ``[activated enabled]``?  None when it is not listed at all."""
    for raw in (text or "").splitlines():
        if identifier in raw:
            return "activated enabled" in raw
    return None
