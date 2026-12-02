# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip on Windows: a Microsoft Defender process exclusion for restate.

With real-time protection on, Defender scans every file restate opens: on
x13s (2026-12-02) MsMpEng used 19.1 s of CPU in 20 s against restate's
1.4 s, and an estimate walked about 3,700 paths a minute; with restate.exe
excluded as a PROCESS it walked about 90,000.  A process exclusion only stops
Defender scanning what restate itself opens: there are no path exclusions,
so the same files are still scanned when anything else opens them, and by
scheduled scans.

Only the restate.exe the installer reports (and restate-proxy.exe beside it,
should Windows ever ship one) is excluded; its path must be an absolute
drive path ending in ``\\restate.exe``.  PowerShell gets fixed scripts and
reads the path from its environment, never from the command line.  The
exclusion list is read first (idempotent) and again afterwards: tamper
protection or a policy may refuse the change, or accept it and drop it, and
neither fails Equip -- the result says ``blocked`` instead.

Other antivirus products (Security Center's list, Windows client editions
only) are reported, never changed: an endpoint product whose exclusions are
set in its management console is ``manual``; any other is ``not_supported``.

WHAT TO EXCLUDE, AND WHERE (2026-12-02)
---------------------------------------
For CrowdStrike Falcon, SentinelOne, Sophos, Trellix / McAfee and Symantec
a ``manual`` entry also names the product's ``vendor`` and the executable
to ``exclude`` (restate's own path), so the Backups page can say which
process to add in which console.  On Linux and macOS -- where Security
Center does not exist -- the same entries come from the agent's own
detection of those products (``console_products``): their exclusions are
set centrally too, and restate is never excluded locally there.
"""

import asyncio
import ntpath
import os
import re
from typing import Callable, Dict, List, Mapping, Optional, Tuple

ADDED, PRESENT, BLOCKED, FAILED, NO_DEFENDER = (
    "added", "present", "blocked", "failed", "no_defender"
)  # fmt: skip
MANUAL, NOT_SUPPORTED = "manual", "not_supported"
PATH_VARIABLE = "SYSMANAGE_EXCLUDE_PROCESS"
SECONDS = 60

_EXE = re.compile(
    r"^[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n\x00]+\\)*restate(?:-proxy)?\.exe$", re.I
)

# What Defender excludes now, and every other product Security Center knows.
READ_SCRIPT = (
    "$ErrorActionPreference = 'SilentlyContinue'; "
    "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
    "| ForEach-Object { 'AV:' + $_.displayName }; "
    "$service = Get-Service -Name WinDefend; "
    "if ((Get-Command Get-MpPreference) -and $service "
    "-and $service.Status -eq 'Running') { 'DEFENDER'; "
    "(Get-MpPreference).ExclusionProcess | ForEach-Object { 'EXCL:' + $_ } }"
)
ADD_SCRIPT = (
    f"Add-MpPreference -ExclusionProcess $env:{PATH_VARIABLE} -ErrorAction Stop"
)

# Endpoint products whose exclusions live in the vendor's management console
# (lower-case fragments of Security Center's display name).
CONSOLE_MANAGED = (
    "crowdstrike", "sentinelone", "carbon black", "cortex xdr", "cylance",
    "sophos", "trend micro", "symantec endpoint", "trellix", "mcafee endpoint",
    "bitdefender gravityzone", "eset", "webroot", "cisco secure endpoint",
)  # fmt: skip
_DEFENDER_NAMES = ("windows defender", "microsoft defender")
# A console product's vendor, from a fragment of its name (Security Center's
# display name or the agent's own detection).
VENDOR_MARKS = (
    ("crowdstrike", "crowdstrike"), ("sentinelone", "sentinelone"),
    ("sentinel agent", "sentinelone"), ("sophos", "sophos"),
    ("trellix", "trellix"), ("mcafee", "trellix"), ("symantec", "symantec"),
)  # fmt: skip
CONSOLE_VENDORS = ("crowdstrike", "sentinelone", "sophos", "trellix", "symantec")


def valid_exe(path: object) -> bool:
    """An absolute Windows path ending in ``\\restate.exe`` (or
    ``\\restate-proxy.exe``), with nothing a shell or PowerShell treats
    specially."""
    return isinstance(path, str) and bool(_EXE.match(path))


def executables(restate_exe: str, exists: Callable = os.path.exists) -> List[str]:
    """restate.exe, and restate-proxy.exe where it is installed beside it."""
    proxy = ntpath.join(ntpath.dirname(restate_exe), "restate-proxy.exe")
    return [restate_exe] + ([proxy] if exists(proxy) else [])


def powershell(environ: Optional[Mapping[str, str]] = None) -> str:
    """Windows PowerShell by its full path (the service's PATH may lag)."""
    env = os.environ if environ is None else environ
    root = env.get("SystemRoot") or "C:\\Windows"
    return ntpath.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def argv(script: str, environ: Optional[Mapping[str, str]] = None) -> List[str]:
    return [powershell(environ), "-NoProfile", "-NonInteractive", "-Command", script]


async def _run(command: List[str], extra_env: Dict[str, str]) -> Tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env={**os.environ, **extra_env},
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), SECONDS)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return 124, f"PowerShell did not finish in {SECONDS} seconds"
    return proc.returncode or 0, out.decode("utf-8", "replace")


def parse(output: str) -> Tuple[bool, List[str], List[str]]:
    """``(Defender running, its excluded processes, other products)``."""
    defender, excluded, products = False, [], []
    for line in (output or "").splitlines():
        line = line.strip()
        if line == "DEFENDER":
            defender = True
        elif line.startswith("EXCL:") and line[5:]:
            excluded.append(line[5:])
        elif line.startswith("AV:") and line[3:]:
            products.append(line[3:])
    return defender, excluded, products


def classify(product: str) -> str:
    """How another product's exclusion is made: ``manual`` (its console)
    or ``not_supported``."""
    name = product.lower()
    return MANUAL if any(mark in name for mark in CONSOLE_MANAGED) else NOT_SUPPORTED


def vendor_of(product: str) -> Optional[str]:
    """The console vendor a product name belongs to, or None."""
    name = product.lower()
    return next((vendor for mark, vendor in VENDOR_MARKS if mark in name), None)


def _entry(product: str, status: str, exclude: Optional[str]) -> Dict[str, str]:
    entry = {"product": product, "status": status}
    vendor = vendor_of(product) if status == MANUAL else None
    if vendor:
        entry["vendor"] = vendor
        if exclude:
            entry["exclude"] = exclude
    return entry


def others(products: List[str], exclude: Optional[str] = None) -> List[Dict[str, str]]:
    """Every product but Defender itself, once each, with its status (and,
    for a console vendor's, the vendor and ``exclude``, restate's path)."""
    seen: Dict[str, Dict[str, str]] = {}
    for product in products:
        if any(mark in product.lower() for mark in _DEFENDER_NAMES):
            continue
        seen.setdefault(product, _entry(product, classify(product), exclude))
    return list(seen.values())


def console_products(
    detected: List[Dict[str, object]], restate: Optional[str]
) -> List[Dict[str, str]]:
    """Linux and macOS: the console-managed products the agent detected
    (commercial_antivirus_collection), each ``manual`` with restate's path."""
    out: Dict[str, Dict[str, str]] = {}
    for product in detected:
        name = str(product.get("product_name") or "")
        if name and product.get("vendor") in CONSOLE_VENDORS:
            entry = {"product": name, "status": MANUAL,
                     "vendor": str(product["vendor"])}  # fmt: skip
            if restate and restate.startswith("/"):
                entry["exclude"] = restate
            out.setdefault(name, entry)
    return list(out.values())


def _missing(paths: List[str], excluded: List[str]) -> List[str]:
    have = {ntpath.normcase(path) for path in excluded}
    return [path for path in paths if ntpath.normcase(path) not in have]


async def exclude_restate(
    restate_exe: Optional[str],
    run: Callable = _run,
    exists: Callable = os.path.exists,
) -> Dict[str, object]:
    """Exclude restate's process(es) from Defender's real-time scanning;
    ``{"defender_exclusion": status, "antivirus_exclusions": [...]}`` and,
    when it did not work, ``defender_exclusion_detail``.  Never raises."""
    if not valid_exe(restate_exe):
        return {"defender_exclusion": FAILED, "antivirus_exclusions": [],
                "defender_exclusion_detail": f"not restate.exe: {restate_exe!r}"}  # fmt: skip
    try:
        return await _exclude(executables(str(restate_exe), exists), run, restate_exe)
    except OSError as error:  # PowerShell missing or not startable
        return {"defender_exclusion": FAILED, "antivirus_exclusions": [],
                "defender_exclusion_detail": str(error)[-800:]}  # fmt: skip


async def _exclude(
    paths: List[str], run: Callable, restate_exe: Optional[str] = None
) -> Dict[str, object]:
    code, out = await run(argv(READ_SCRIPT), {})
    defender, excluded, products = parse(out)
    result: Dict[str, object] = {"antivirus_exclusions": others(products, restate_exe)}
    if code:
        return {**result, "defender_exclusion": FAILED,
                "defender_exclusion_detail": out[-800:]}  # fmt: skip
    if not defender:
        return {**result, "defender_exclusion": NO_DEFENDER}
    missing = _missing(paths, excluded)
    if not missing:
        return {**result, "defender_exclusion": PRESENT}
    detail = ""
    for path in missing:
        code, out = await run(argv(ADD_SCRIPT), {PATH_VARIABLE: path})
        detail = out if code else detail
    # Read again: a policy or tamper protection may drop it silently.
    _code, out = await run(argv(READ_SCRIPT), {})
    if _missing(paths, parse(out)[1]):
        return {**result, "defender_exclusion": BLOCKED,
                "defender_exclusion_detail": (detail or "not kept")[-800:]}  # fmt: skip
    return {**result, "defender_exclusion": ADDED}
