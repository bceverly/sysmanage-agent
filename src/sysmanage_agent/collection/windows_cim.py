# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""WMI queries on a Windows that no longer ships ``wmic``.

Windows 11 24H2 and later removed ``wmic.exe`` (x13s, 2026-12-01: no CPU,
memory or disks reached the server, and the error entry the storage
collector sent in their place made the server refuse the whole hardware
update).  ``query`` runs ``wmic`` where it exists and otherwise asks CIM
through PowerShell, answering in WMIC's own ``/format:csv`` shape -- a
``Node`` column, then the properties in alphabetical order -- so the
callers' parsers read either the same way.
"""

import json
import os
import platform
import subprocess  # nosec B404  # fixed argv lists, no shell
from typing import Any, Iterable, List

POWERSHELL = "powershell"


def _ordered(props: Iterable[str]) -> List[str]:
    return sorted(props, key=str.lower)


def _cell(value: Any) -> str:
    """A CSV cell WMIC's positional parsers can split: no commas or breaks."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    return " ".join(str(value).replace(",", " ").split())


def to_wmic_csv(rows: Any, props: Iterable[str], node: str) -> str:
    """``ConvertTo-Json`` output (one object or a list) as WMIC CSV text."""
    names = _ordered(props)
    if isinstance(rows, dict):
        rows = [rows]
    lines = [",".join(["Node"] + names)]
    for row in rows or []:
        if isinstance(row, dict):
            lines.append(",".join([node] + [_cell(row.get(n)) for n in names]))
    return "\n".join(lines) + "\n"


def _cim(wmi_class: str, props: List[str], timeout: int):
    script = (
        f"Get-CimInstance -ClassName {wmi_class} | "
        f"Select-Object -Property {','.join(props)} | ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )  # nosec B603 B607  # fixed class and property names
    if result.returncode != 0:
        return result
    try:
        rows = json.loads(result.stdout) if result.stdout.strip() else []
    except ValueError:
        return subprocess.CompletedProcess(result.args, 1, "", "unreadable CIM")
    node = os.environ.get("COMPUTERNAME") or platform.node()
    return subprocess.CompletedProcess(
        result.args, 0, to_wmic_csv(rows, props, node), result.stderr
    )


def query(alias: str, wmi_class: str, props: Iterable[str], timeout: int = 30):
    """``wmic <alias> get <props> /format:csv``, or the same from CIM."""
    if isinstance(props, str):
        raise TypeError("props must be a list of property names")
    props = _ordered(props)
    try:
        return subprocess.run(
            ["wmic", alias, "get", ",".join(props), "/format:csv"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )  # nosec B603, B607
    except FileNotFoundError:
        return _cim(wmi_class, props, timeout)
