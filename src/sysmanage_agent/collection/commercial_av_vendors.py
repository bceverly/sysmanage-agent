# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Commercial endpoint products beyond Microsoft Defender (2026-12-02).

CrowdStrike Falcon, SentinelOne, Sophos, Trellix / McAfee and Symantec, on
each platform the vendor ships for, detected from evidence on the host --
the product's install path first (nothing else runs unless it is there),
then its own status tool and whether its processes run.  Never behind a
setting: every host, every collection.

WHAT IS READ, PER VENDOR
------------------------
================  ===========================  ==========================
vendor            Linux                        macOS
================  ===========================  ==========================
CrowdStrike       falconctl -g --version,      falconctl stats agent_info
                  -g --rfm-state; falcon-sensor
SentinelOne       sentinelctl version,         sentinelctl version;
                  control status; s1-agent     sentineld
Sophos            sophosctl status (SPL);      its system extension
                  savdstatus (legacy SAV)
Trellix / McAfee  mfetpcli --version,          -- (not detected: Trellix
                  --getoasconfig --summary     publishes no local tool)
Symantec          status.sh, /proc/sisap;      the app's Info.plist;
                  legacy sav info -a / -d      SymDaemon
================  ===========================  ==========================

Windows is ``commercial_av_windows``.  On Linux the status tools need root:
the agent runs them through ``sudo -n`` with exact-argument rules in its
sudoers file (refused = the field stays unknown, the product is still
reported from its install path and processes).  Two take no arguments
(``savdstatus``, Symantec's ``status.sh``) and run as the agent's own user:
a sudoers rule naming a command alone allows it ANY arguments.  On macOS the
agent is root.

ON-DEMAND SCANS
---------------
``on_demand_scan`` says whether SysManage's malware scans run the product's
own scanner on this host (``malware_scan_vendors``): Sophos's ``avscanner``
(Protection for Linux), ``savscan`` (legacy Anti-Virus for Linux) and
``sophosinterceptxcli.exe`` (Windows).  CrowdStrike Falcon has no local scan
command at all; SentinelOne's, Trellix's and Symantec's either report only
to their own logs or need a scan task made in the product first, so for
them SysManage reports status only.
"""

import logging
import os
import plistlib
import shutil
import subprocess  # nosec B404  # fixed argv lists, no shell
from typing import Callable, Dict, List, Optional, Set

from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.collection import commercial_av_parsers as parse

logger = logging.getLogger(__name__)

FALCONCTL_LINUX = "/opt/CrowdStrike/falconctl"
FALCONCTL_MAC = "/Applications/Falcon.app/Contents/Resources/falconctl"
SENTINELCTL_LINUX = "/opt/sentinelone/bin/sentinelctl"
SENTINELCTL_MAC = "/usr/local/bin/sentinelctl"
SENTINEL_MAC_DIR = "/Library/Sentinel"
SOPHOS_SPL_DIR = "/opt/sophos-spl"
SOPHOSCTL = "/opt/sophos-spl/bin/sophosctl"
SOPHOS_AVSCANNER = "/opt/sophos-spl/plugins/av/bin/avscanner"
SAVDSTATUS = "/opt/sophos-av/bin/savdstatus"
SAVSCAN = "/opt/sophos-av/bin/savscan"
SOPHOS_MAC_EXTENSION = "com.sophos.endpoint.scanextension"
FALCON_MAC_EXTENSION = "com.crowdstrike.falcon.Agent"
MFETPCLI = "/opt/McAfee/ens/tp/bin/mfetpcli"
SYMANTEC_STATUS = "/usr/lib/symantec/status.sh"
SYMANTEC_AGENT_DIR = "/opt/Symantec/sdcssagent"
SISAP_STATUS = "/proc/sisap/status"
SEP_LEGACY_SAV = "/opt/Symantec/symantec_antivirus/sav"
SEP_MAC_APPS = (
    "/Applications/Symantec Endpoint Protection.app",
    "/Applications/Symantec Solutions/Symantec Endpoint Protection.app",
)
_TIMEOUT = 30


def product(  # pylint: disable=too-many-arguments
    name: str,
    vendor: str,
    version: Optional[str] = None,
    running: Optional[bool] = None,
    realtime: Optional[bool] = None,
    **extra,
) -> Dict[str, object]:
    """One product in the commercial antivirus report's shape.  Protection
    is on when its service runs and (where the product says) its real-time
    scanning is on."""
    protecting = running
    if running and realtime is False:
        protecting = False
    entry: Dict[str, object] = {
        "product_name": name,
        "product_version": version,
        "vendor": vendor,
        "service_enabled": running,
        "antivirus_enabled": protecting,
        "realtime_protection_enabled": realtime,
        "antispyware_enabled": None,
        "tamper_protection_enabled": None,
        "full_scan_age": None,
        "quick_scan_age": None,
        "full_scan_end_time": None,
        "quick_scan_end_time": None,
        "signature_version": None,
        "signature_last_updated": None,
        "on_demand_scan": False,
        "mode": None,
    }
    entry.update(extra)
    return entry


def _run(argv: List[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(  # nosec B603  # fixed argv, absolute vendor paths
        argv, capture_output=True, text=True, timeout=timeout, check=False,
        errors="replace",
    )  # fmt: skip


def _process_names() -> Set[str]:
    # pylint: disable=import-outside-toplevel
    import psutil

    names = set()
    for proc in psutil.process_iter(["name"]):
        name = (proc.info or {}).get("name")
        if name:
            names.add(name.lower())
    return names


class Probe:
    """What the detectors may ask of the host, injectable for tests."""

    def __init__(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        system: str,
        runner: Callable = _run,
        exists: Callable = os.path.exists,
        processes: Optional[Callable[[], Set[str]]] = None,
        reader: Optional[Callable[[str], str]] = None,
        euid: Optional[int] = None,
    ):
        self.system = system
        self.runner = runner
        self.exists = exists
        self._processes = processes or _process_names
        self._names: Optional[Set[str]] = None
        self.reader = reader or _read
        if euid is None:
            # Windows has no geteuid: the agent runs as LocalSystem there.
            euid = os.geteuid() if hasattr(os, "geteuid") else 0
        self.euid = euid

    def run(self, argv: List[str]) -> str:
        """The command's standard output, or "" when it did not run."""
        try:
            result = self.runner(argv, _TIMEOUT)
        except (OSError, subprocess.SubprocessError) as error:
            logger.debug("%s did not run: %s", argv[0], error)
            return ""
        if result.returncode != 0:
            logger.debug("%s exited %s", argv[0], result.returncode)
        return result.stdout or ""

    def root(self, argv: List[str]) -> str:
        """As root: directly when the agent is root (macOS), else through
        ``sudo -n`` and the agent's exact-argument sudoers rules."""
        if self.euid == 0:
            return self.run(argv)
        out = self.run(elevate(argv, self.system))
        return "" if out.lstrip().lower().startswith("sudo:") else out

    def process(self, *names: str) -> bool:
        if self._names is None:
            try:
                self._names = self._processes()
            except Exception:  # pylint: disable=broad-exception-caught
                self._names = set()
        return any(name.lower() in self._names for name in names)

    def unit_active(self, unit: str) -> Optional[bool]:
        systemctl = shutil.which("systemctl") or "/usr/bin/systemctl"
        state = self.run([systemctl, "is-active", unit]).strip()
        return {"active": True, "inactive": False, "failed": False}.get(state)


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(65536)
    except OSError:
        return ""


def _first(*values):
    return next((value for value in values if value is not None), None)


# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------


def falcon_linux(probe: Probe) -> Optional[Dict[str, object]]:
    if not probe.exists(FALCONCTL_LINUX):
        return None
    version = parse.parse_falconctl(probe.root([FALCONCTL_LINUX, "-g", "--version"]))
    rfm = parse.parse_falconctl(probe.root([FALCONCTL_LINUX, "-g", "--rfm-state"]))[
        "rfm"
    ]
    mode = {True: "reduced_functionality", False: "normal"}.get(rfm)
    return product("CrowdStrike Falcon", "crowdstrike", version["version"],
                   probe.process("falcon-sensor"), mode=mode)  # fmt: skip


def sentinelone_linux(probe: Probe) -> Optional[Dict[str, object]]:
    if not probe.exists(SENTINELCTL_LINUX):
        return None
    version = parse.parse_sentinelctl_version(
        probe.root([SENTINELCTL_LINUX, "version"])
    )
    state = parse.parse_sentinelctl_control(
        probe.root([SENTINELCTL_LINUX, "control", "status"])
    )
    # "Agent state Enabled" when it answered; else whether s1-agent runs.
    return product("SentinelOne", "sentinelone", version,
                   _first(state, probe.process("s1-agent")))  # fmt: skip


def sophos_linux(probe: Probe) -> List[Dict[str, object]]:
    found = []
    if probe.exists(SOPHOS_SPL_DIR):
        status = parse.parse_sophosctl(probe.root([SOPHOSCTL, "status"]))
        running = _first(status["av_service"], probe.unit_active("sophos-spl"))
        found.append(product(
            "Sophos Protection for Linux", "sophos",
            _first(status["base_version"], status["av_version"]),
            running, status["on_access"],
            on_demand_scan=probe.exists(SOPHOS_AVSCANNER),
        ))  # fmt: skip
    if probe.exists(SAVDSTATUS):
        # No sudo for a command without arguments: a sudoers rule naming
        # it alone would let it run with ANY arguments.  As the agent's user.
        status = parse.parse_savdstatus(probe.run([SAVDSTATUS]))
        found.append(product(
            "Sophos Anti-Virus for Linux", "sophos", None,
            _first(status["active"], probe.process("savd")), status["on_access"],
            on_demand_scan=probe.exists(SAVSCAN),
        ))  # fmt: skip
    return found


def trellix_linux(probe: Probe) -> Optional[Dict[str, object]]:
    if not probe.exists(MFETPCLI):
        return None
    version = parse.parse_mfetpcli_version(probe.root([MFETPCLI, "--version"]))
    on_access = parse.parse_mfetpcli_oas(
        probe.root([MFETPCLI, "--getoasconfig", "--summary"])
    )
    # mfetpd since ENSLTP 10.6.6; isectpd before.
    return product(
        "Trellix Endpoint Security for Linux", "trellix", version["version"],
        probe.process("mfetpd", "isectpd"), on_access,
        signature_version=version["dat_version"],
        signature_last_updated=version["dat_date"],
    )  # fmt: skip


def symantec_linux(probe: Probe) -> List[Dict[str, object]]:
    found = []
    if probe.exists(SYMANTEC_AGENT_DIR) or probe.exists(SYMANTEC_STATUS):
        # As the agent's user, for the same reason as savdstatus; without
        # its answer the daemons' processes say whether it runs.
        status = parse.parse_symantec_status(probe.run([SYMANTEC_STATUS]))
        running = status["daemons"].get("sisamdagent")  # the antimalware daemon
        found.append(product(
            "Symantec Agent for Linux", "symantec", status["version"],
            _first(running, probe.process("sisamdagent", "sisamddaemon")),
            parse.parse_sisap_mode(probe.reader(SISAP_STATUS)),
        ))  # fmt: skip
    if probe.exists(SEP_LEGACY_SAV):
        defs = parse.parse_sav_info_d(probe.root([SEP_LEGACY_SAV, "info", "-d"]))
        found.append(product(
            "Symantec Endpoint Protection for Linux", "symantec", None,
            probe.process("rtvscand"),
            parse.parse_sav_info_a(probe.root([SEP_LEGACY_SAV, "info", "-a"])),
            signature_version=defs["version"], signature_last_updated=defs["date"],
        ))  # fmt: skip
    return found


def detect_linux(probe: Probe) -> List[Dict[str, object]]:
    found: List[Dict[str, object]] = []
    for single in (falcon_linux, sentinelone_linux, trellix_linux):
        entry = single(probe)
        if entry:
            found.append(entry)
    found += sophos_linux(probe)
    found += symantec_linux(probe)
    return found


# ---------------------------------------------------------------------------
# macOS
# ---------------------------------------------------------------------------


def _bundle_version(app: str, reader: Callable = None) -> Optional[str]:
    try:
        if reader is not None:
            data = plistlib.loads(reader(os.path.join(app, "Contents", "Info.plist")))
        else:
            with open(os.path.join(app, "Contents", "Info.plist"), "rb") as handle:
                data = plistlib.load(handle)
    except (OSError, ValueError):  # plistlib.InvalidFileException is a ValueError
        return None
    version = data.get("CFBundleShortVersionString") or data.get("CFBundleVersion")
    return str(version) if version else None


def detect_macos(
    probe: Probe, plist_reader: Callable = None
) -> List[Dict[str, object]]:
    found: List[Dict[str, object]] = []
    extensions = None

    def extension(identifier: str) -> Optional[bool]:
        nonlocal extensions
        if extensions is None:
            extensions = probe.run(["/usr/bin/systemextensionsctl", "list"])
        return parse.parse_systemextensions(extensions, identifier)

    if probe.exists(FALCONCTL_MAC):
        stats = parse.parse_falcon_stats(
            probe.root([FALCONCTL_MAC, "stats", "agent_info"])
        )
        found.append(product("CrowdStrike Falcon", "crowdstrike", stats["version"],
                             _first(stats["operational"], extension(FALCON_MAC_EXTENSION))))  # fmt: skip
    if probe.exists(SENTINEL_MAC_DIR) or probe.exists(SENTINELCTL_MAC):
        version = None
        if probe.exists(SENTINELCTL_MAC):
            version = parse.parse_sentinelctl_version(
                probe.root([SENTINELCTL_MAC, "version"])
            )
        found.append(product("SentinelOne", "sentinelone", version,
                             probe.process("sentineld")))  # fmt: skip
    sophos = extension(SOPHOS_MAC_EXTENSION)
    if sophos is not None:
        found.append(product("Sophos Endpoint", "sophos", None, sophos))
    app = next((path for path in SEP_MAC_APPS if probe.exists(path)), None)
    if app:
        found.append(product("Symantec Endpoint Protection", "symantec",
                             _bundle_version(app, plist_reader),
                             probe.process("SymDaemon")))  # fmt: skip
    return found


# ---------------------------------------------------------------------------
# every platform
# ---------------------------------------------------------------------------


def detect(system: str, probe: Optional[Probe] = None) -> List[Dict[str, object]]:
    """Every one of the five vendors' products detected on this host."""
    probe = probe or Probe(system)
    if system == "Linux":
        return detect_linux(probe)
    if system == "Darwin":
        return detect_macos(probe)
    if system == "Windows":
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.collection import commercial_av_windows

        return commercial_av_windows.detect(probe)
    return []  # the BSDs: none of these vendors ships for them
