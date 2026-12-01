# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Windows 11 24H2 has no wmic: the same answers come from CIM (x13s sent no
CPU, memory or disks, and its error entry sank the whole hardware update,
2026-12-01)."""

import json
import subprocess
from unittest.mock import patch

from src.sysmanage_agent.collection import windows_cim
from src.sysmanage_agent.collection.hardware_collector_windows import (
    HardwareCollectorWindows,
)

CPU = {
    "Name": "Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU",
    "Manufacturer": "Qualcomm Technologies Inc",
    "NumberOfCores": 12,
    "NumberOfLogicalProcessors": 12,
    "MaxClockSpeed": 3417,
}
DISKS = [
    {"DeviceID": "C:", "FileSystem": "NTFS", "FreeSpace": 100, "Size": 1000,
     "VolumeName": "Windows, main"},
    {"DeviceID": "D:", "FileSystem": None, "FreeSpace": None, "Size": None,
     "VolumeName": ""},
]  # fmt: skip


def _no_wmic(answers):
    """subprocess.run as on a host without wmic.exe; PowerShell answers."""
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        if argv[0] == "wmic":
            raise FileNotFoundError(2, "wmic")
        script = argv[-1]
        for cls, rows in answers.items():
            if cls in script:
                return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")
        return subprocess.CompletedProcess(argv, 1, "", "no such class")

    return run, calls


def test_cim_answers_in_wmic_csv_shape():
    csv = windows_cim.to_wmic_csv(DISKS, ["Size", "DeviceID", "VolumeName",
                                          "FreeSpace", "FileSystem"], "X13S")  # fmt: skip
    lines = csv.splitlines()
    assert lines[0] == "Node,DeviceID,FileSystem,FreeSpace,Size,VolumeName"
    assert lines[1] == "X13S,C:,NTFS,100,1000,Windows main"  # no stray comma
    assert lines[2] == "X13S,D:,,,,"
    assert windows_cim.to_wmic_csv(CPU, CPU.keys(), "X").count("\n") == 2


def test_the_collector_reads_cpu_memory_and_disks_without_wmic():
    run, calls = _no_wmic({
        "Win32_Processor": CPU,
        "Win32_ComputerSystem": {"TotalPhysicalMemory": 34359738368},
        "Win32_DiskDrive": [{"DeviceID": r"\\.\PHYSICALDRIVE0",
                             "InterfaceType": "SCSI", "Model": "NVMe disk",
                             "Size": 1024209543168}],
        "Win32_LogicalDisk": DISKS[:1],
    })  # fmt: skip
    collector = HardwareCollectorWindows()
    with patch("subprocess.run", side_effect=run):
        cpu = collector.get_cpu_info()
        memory = collector.get_memory_info()
        disks = collector.get_storage_info()
    assert cpu["vendor"] == "Qualcomm Technologies Inc"
    assert cpu["cores"] == 12 and cpu["frequency_mhz"] == 3417
    assert memory["total_mb"] == 32768
    assert [d["name"] for d in disks] == [r"\\.\PHYSICALDRIVE0", "C:"]
    assert all("error" not in d for d in disks)
    assert any(c[0] == windows_cim.POWERSHELL for c in calls)


def test_wmic_is_used_where_it_still_exists():
    seen = []

    def run(argv, **_kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "Node,TotalPhysicalMemory\n", "")

    with patch("subprocess.run", side_effect=run):
        windows_cim.query("computersystem", "Win32_ComputerSystem",
                          ["TotalPhysicalMemory"])  # fmt: skip
    assert [a[0] for a in seen] == ["wmic"]


def test_an_unreadable_cim_answer_is_a_failed_query():
    def run(argv, **_kwargs):
        if argv[0] == "wmic":
            raise FileNotFoundError(2, "wmic")
        return subprocess.CompletedProcess(argv, 0, "not json", "")

    with patch("subprocess.run", side_effect=run):
        result = windows_cim.query("cpu", "Win32_Processor", ["Name"])
    assert result.returncode != 0
