# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""BSD storage: real disks and their partitions, not every partition node as
a zero-size disk (t480), and FreeBSD's nda NVMe disks (ROADMAP 28.16 C2/C3)."""

# pylint: disable=missing-function-docstring,protected-access

from types import SimpleNamespace
from unittest.mock import patch

from src.sysmanage_agent.collection import bsd_disks
from src.sysmanage_agent.collection.hardware_collector_bsd import (
    HardwareCollectorBSD,
)

OPENBSD_DMESG = """\
OpenBSD 8.0 (GENERIC.MP) #1: Sat Oct  3 12:00:00 MDT 2026
sd0 at scsibus1 targ 0 lun 0: <ATA, Samsung SSD 860, RVT0> naa.5002538e4
sd0: 476940MB, 512 bytes/sector, 976773168 sectors, thin
cd0 at scsibus2 targ 0 lun 0: <TSSTcorp, DVD+-RW> removable
sd1 at scsibus3 targ 1 lun 0: <OPENBSD, SR CRYPTO, 006>
sd1: 476937MB, 512 bytes/sector, 976767473 sectors
"""

OPENBSD_LABEL = """\
# /dev/rsd1c:
type: SCSI
label: SR CRYPTO
duid: 4f8c0e5e8a0b1c2d
bytes/sector: 512
total sectors: 976767473

16 partitions:
#                size           offset  fstype [fsize bsize   cpg]
  a:          2097152               64  4.2BSD   2048 16384 12960 # /
  b:         16777216          2097216    swap                    # none
  c:        976767473                0  unused
  d:          8388608         18874432  4.2BSD   2048 16384 12960 # /tmp
  e:                0                0  unused
"""

NETBSD_DMESG = """\
wd0 at atabus0 drive 0
wd0: <Samsung SSD 870 EVO 500GB>
wd0: 465 GB, 969021 cyl, 16 head, 63 sec, 512 bytes/sect x 976773168 sectors
dk0 at wd0: "EFI system", 262144 blocks at 2048, type: msdos
dk1 at wd0: "netbsd-root", 976508928 blocks at 264192, type: ffs
ld0 at nvme0 nsid 1
ld0: 238 GB, 31130 cyl, 255 head, 63 sec, 512 bytes/sect x 500118192 sectors
"""

FREEBSD_CONFTXT = """\
0 DISK nda0 512110190592 512 hd 0 sc 0
1 PART nda0p1 272629760 512 i 1 o 20480 ty efi xs GPT xt c12a7328
1 PART nda0p2 4294967296 512 i 2 o 273678336 ty freebsd-swap xs GPT xt 516e7cb5
1 PART nda0p3 507541536768 512 i 3 o 4568645632 ty freebsd-zfs xs GPT xt 516e7cba
0 DISK ada0 1000204886016 512 hd 16 sc 63
1 PART ada0s1 1000204853760 512 i 1 o 32256 ty freebsd xs MBR xt 165
2 PART ada0s1a 1000204853760 512 i 1 o 0 ty freebsd-ufs xs BSD xt 7
0 DISK cd0 0 2048 hd 0 sc 0
"""


def _runner(table):
    def run(argv):
        key = " ".join(argv[-2:]) if argv[0] == "sysctl" else argv[-1]
        return table.get(key, (1, ""))

    return run


def test_parse_disknames_each_os():
    assert bsd_disks.parse_disknames("sd0:4f8c0e5e8a0b1c2d,cd0:,sd1:") == ["sd0", "sd1"]
    assert bsd_disks.parse_disknames("wd0 cd0 dk0 dk1 ld0") == [
        "wd0",
        "dk0",
        "dk1",
        "ld0",
    ]
    assert bsd_disks.parse_disknames("nda0 ada0 cd0 md0") == ["nda0", "ada0"]


def test_parse_dmesg_sizes():
    sizes = bsd_disks.parse_dmesg_sizes(OPENBSD_DMESG + NETBSD_DMESG)
    assert sizes["sd0"] == 976773168 * 512
    assert sizes["wd0"] == 976773168 * 512
    assert sizes["ld0"] == 500118192 * 512


def test_parse_disklabel_drops_the_whole_disk_and_unused():
    total, parts = bsd_disks.parse_disklabel(OPENBSD_LABEL)
    assert total == 976767473 * 512
    assert [p["letter"] for p in parts] == ["a", "b", "d"]
    assert parts[1] == {"letter": "b", "bytes": 16777216 * 512, "type": "swap"}


def test_parse_conftxt_nested_partitions_keep_their_disk():
    disks, parts = bsd_disks.parse_conftxt(FREEBSD_CONFTXT)
    assert disks["nda0"] == 512110190592
    assert {p["name"]: p["parent"] for p in parts}["ada0s1a"] == "ada0"
    assert {p["name"]: p["type"] for p in parts}["nda0p2"] == "freebsd-swap"


def test_freebsd_lists_nda_nvme_disks():
    runner = _runner(
        {
            "-n kern.geom.conftxt": (0, FREEBSD_CONFTXT),
            "-n kern.disks": (0, "nda0 ada0 cd0"),
        }
    )
    disks, parts = bsd_disks.disks_and_partitions("FreeBSD", runner, lambda _p: "")
    assert disks == {"nda0": 512110190592, "ada0": 1000204886016}
    assert len(parts) == 5


def test_openbsd_disks_from_disknames_and_dmesg_parts_from_disklabel():
    runner = _runner(
        {
            "-n hw.disknames": (0, "sd0:aaaa,cd0:,sd1:4f8c0e5e8a0b1c2d"),
            "sd1": (0, OPENBSD_LABEL),
        }
    )
    with patch("src.sysmanage_agent.collection.bsd_disks.elevate", side_effect=list):
        disks, parts = bsd_disks.disks_and_partitions(
            "OpenBSD", runner, lambda _p: OPENBSD_DMESG
        )
    assert disks == {"sd0": 976773168 * 512, "sd1": 976767473 * 512}
    assert [p["name"] for p in parts] == ["sd1a", "sd1b", "sd1d"]


def test_netbsd_wedges_are_partitions_not_disks():
    runner = _runner({"-n hw.disknames": (0, "wd0 cd0 dk0 dk1 ld0")})
    with patch("src.sysmanage_agent.collection.bsd_disks.elevate", side_effect=list):
        disks, parts = bsd_disks.disks_and_partitions(
            "NetBSD", runner, lambda _p: NETBSD_DMESG
        )
    assert disks == {"wd0": 976773168 * 512, "ld0": 500118192 * 512}
    assert [(p["name"], p["parent"], p["type"]) for p in parts] == [
        ("dk0", "wd0", "msdos"),
        ("dk1", "wd0", "ffs"),
    ]


def test_netbsd_disklabel_size_fills_a_disk_dmesg_did_not_size():
    runner = _runner({"-n hw.disknames": (0, "sd0"), "sd0": (0, OPENBSD_LABEL)})
    with patch("src.sysmanage_agent.collection.bsd_disks.elevate", side_effect=list):
        disks, _parts = bsd_disks.disks_and_partitions("NetBSD", runner, lambda _p: "")
    assert disks == {"sd0": 976767473 * 512}


def test_other_systems_have_nothing():
    assert bsd_disks.disks_and_partitions("Linux", _runner({}), str) == ({}, [])


def test_run_survives_a_missing_tool():
    with patch(
        "src.sysmanage_agent.collection.bsd_disks.subprocess.run",
        side_effect=FileNotFoundError,
    ):
        assert bsd_disks.run(["sysctl"]) == (-1, "")


# ----------------------------------------------------------------------
# the collector
# ----------------------------------------------------------------------


def _df_mount_run(df_out, mount_out):
    def run(cmd, **_kwargs):
        out = {"df": df_out, "mount": mount_out}.get(cmd[0], "")
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    return run


def test_openbsd_storage_has_no_zero_size_partition_flood():
    df_out = (
        "Filesystem  1K-blocks      Used     Avail Capacity  Mounted on\n"
        "/dev/sd1a     1005526    755210    200040    79%    /\n"
        "/dev/sd1d     4127894        10   3921490     0%    /tmp\n"
    )
    mount_out = "/dev/sd1a on / type ffs (local)\n/dev/sd1d on /tmp type ffs (local)\n"
    disks = {"sd0": 500 * 1024**3, "sd1": 499 * 1024**3}
    parts = [
        {"name": "sd1a", "bytes": 1024**3, "type": "4.2BSD", "parent": "sd1"},
        {"name": "sd1b", "bytes": 8 * 1024**3, "type": "swap", "parent": "sd1"},
        {"name": "sd1d", "bytes": 4 * 1024**3, "type": "4.2BSD", "parent": "sd1"},
    ]
    with patch("subprocess.run", side_effect=_df_mount_run(df_out, mount_out)), patch(
        "src.sysmanage_agent.collection.bsd_disks.disks_and_partitions",
        return_value=(disks, parts),
    ):
        devices = HardwareCollectorBSD().get_storage_info()
    by_name = {d["name"]: d for d in devices}
    root = by_name["/dev/sd1a"]
    assert root["capacity_bytes"] == 1005526 * 1024
    assert root["available_bytes"] == 200040 * 1024
    assert root["file_system"] == "ffs"
    assert by_name["/dev/sd0"]["capacity_bytes"] == 500 * 1024**3
    assert by_name["/dev/sd0"]["is_physical"] is True
    swap = by_name["/dev/sd1b"]
    assert swap["is_physical"] is False and swap["file_system"] == "swap"
    assert swap["parent"] == "/dev/sd1"
    # /tmp is skipped as a system mount and its partition is not listed as
    # unmounted; no zero-size disk.
    assert sorted(by_name) == ["/dev/sd0", "/dev/sd1", "/dev/sd1a", "/dev/sd1b"]
    assert all(d["capacity_bytes"] for d in devices)


def test_freebsd_mount_format_gives_the_filesystem():
    df_out = (
        "Filesystem 1K-blocks Used Avail Capacity Mounted on\n"
        "/dev/ada0s1a 976762552 10 898621538 0% /\n"
    )
    mount_out = "/dev/ada0s1a on / (ufs, local, soft-updates)\n"
    with patch("subprocess.run", side_effect=_df_mount_run(df_out, mount_out)), patch(
        "src.sysmanage_agent.collection.bsd_disks.disks_and_partitions",
        return_value=({}, []),
    ):
        devices = HardwareCollectorBSD().get_storage_info()
    assert devices[0]["file_system"] == "ufs"


def test_negative_avail_is_zero():
    collector = HardwareCollectorBSD()
    assert collector._df_bytes("-2048") == 0
    assert collector._df_bytes("10G") == 10 * 1024**3


def test_dmesg_sizes_read_line_by_line():
    text = (
        "sd0: 476940MB, 512 bytes/sector, 976773168 sectors\n"
        "wd0: 238 GB, 496113 cyl, 63 sec, 4096 bytes/sect x 1000 sectors\n"
        "sd1 at scsibus0: 1 bytes/sector, 2 sectors\n"  # not "<disk>: "
        "sd2: x9 bytes/sector, 0x bytes/sector, 7 sectors\n"  # first that fits
        "sd3: 512 bytes/sector, sectors\n"  # no count
    )
    assert bsd_disks.parse_dmesg_sizes(text) == {
        "sd0": 512 * 976773168,
        "wd0": 4096 * 1000,
    }
    assert bsd_disks.parse_dmesg_sector_sizes(text) == {"sd0": 512, "wd0": 4096}


def test_dmesg_sizes_take_the_first_size_that_parses():
    text = "sd2: 1 bytes/sector, x sectors, 2048 bytes/sector, 4 sectors\n"
    assert bsd_disks.parse_dmesg_sizes(text) == {"sd2": 2048 * 4}


def test_dmesg_sizes_stay_linear_on_a_long_run_of_digits():
    text = "sd0: " + "1" * 200_000 + "\n"
    assert not bsd_disks.parse_dmesg_sizes(text)
