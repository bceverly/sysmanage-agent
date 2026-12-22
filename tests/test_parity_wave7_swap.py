# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 wave 7 (G-21): swap on btrfs (a NOCOW file in its own
subvolume) and on a ZFS root (a swap volume), and that every command is one
the package's sudoers allows."""

import pytest

from src.sysmanage_agent.operations import swap_cow as cow
from src.sysmanage_agent.operations import swap_file as sw
from tests.sudoers_rules import allows
from tests import agent_run_policy

GB = 1024
LINUX_FAMILIES = ("debian", "rhel", "suse", "arch")
FEDORA_MOUNTS = (
    "/dev/vda3 / btrfs rw,subvol=/root 0 0\n"
    "/dev/vda3 /home btrfs rw,subvol=/home 0 0\n"
    "/dev/vda2 /boot ext4 rw 0 0\n"
)
FREEBSD_MOUNT = (
    "zroot/ROOT/default on / (zfs, local, noatime, nfsv4acls)\n"
    "devfs on /dev (devfs)\n"
)


def test_mount_tables_keep_the_source():
    linux = cow.parse_mount_table("Linux", FEDORA_MOUNTS)
    assert linux["/"] == ("/dev/vda3", "btrfs")
    freebsd = cow.parse_mount_table("FreeBSD", FREEBSD_MOUNT)
    assert freebsd["/"] == ("zroot/ROOT/default", "zfs")
    assert cow.root_pool(freebsd) == "zroot"
    assert cow.root_pool(linux) is None
    assert cow.root_pool({"/": ("bad pool!/ROOT", "zfs")}) is None


def test_the_btrfs_plan_makes_a_subvolume_and_a_swap_file():
    assert cow.btrfs_plan("/", 2 * GB, exists=lambda p: False) == [
        ["btrfs", "subvolume", "create", "/sysmanage-swap"],
        ["btrfs", "filesystem", "mkswapfile", "--size", "2g",
         "/sysmanage-swap/sysmanage.swap"],
        ["swapon", "/sysmanage-swap/sysmanage.swap"],
    ]  # fmt: skip
    assert cow.btrfs_plan("/home", GB, exists=lambda p: True) == [
        ["swapon", "/home/sysmanage-swap/sysmanage.swap"]
    ]


def test_the_zvol_commands_follow_each_systems_guide():
    freebsd = cow.zvol_create("FreeBSD", "zroot", 4 * GB)
    assert freebsd[:4] == ["zfs", "create", "-V", "4G"]
    assert "org.freebsd:swap=on" in freebsd and freebsd[-1] == "zroot/sysmanage-swap"
    linux = cow.zvol_create("Linux", "rpool", 2 * GB)
    assert linux[4] == "-b" and "com.sun:auto-snapshot=false" in linux


@pytest.mark.parametrize("family", LINUX_FAMILIES)
@pytest.mark.parametrize("mount", sw.CANDIDATES)
@pytest.mark.parametrize("size", [1, 4, 8])
def test_every_btrfs_command_is_in_sudoers(family, mount, size):
    for argv in cow.btrfs_plan(mount, size * GB, exists=lambda p: False):
        binary = "/usr/sbin/swapon" if argv[0] == "swapon" else "/usr/bin/btrfs"
        if argv[1] == "subvolume":
            # Through the root helper's run since 28.3 (2026-12-22), never sudoers.
            assert not allows(family, [binary, *argv[1:]]), (family, argv)
            assert agent_run_policy.refusal([binary, *argv[1:]], "Linux") is None
            continue
        assert allows(family, [binary, *argv[1:]]), (family, argv)
    subvolume, path = cow.btrfs_paths(mount)
    assert allows(family, ["/sbin/swapoff", path])
    # Deleted by the root helper (swap_remove), never through sudo (28.24).
    assert not allows(family, ["/usr/bin/btrfs", "subvolume", "delete", subvolume])


@pytest.mark.parametrize("family", LINUX_FAMILIES)
@pytest.mark.parametrize("pool", cow.LINUX_POOLS)
def test_every_linux_zvol_command_is_in_sudoers(family, pool):
    device = cow.zvol_device(pool)
    create = cow.zvol_create("Linux", pool, 2 * GB)
    # Through the root helper's run since 28.3 (2026-12-20), never sudoers.
    assert not allows(family, ["/usr/sbin/zfs", *create[1:]])
    assert agent_run_policy.refusal(["/usr/sbin/zfs", *create[1:]], "Linux") is None
    for argv in (["/usr/sbin/mkswap", "-f", device], ["/sbin/swapon", device],
                 ["/usr/sbin/swapoff", device]):  # fmt: skip
        assert allows(family, argv), (family, argv)
    # Destroyed by the root helper (swap_remove), never through sudo (28.24).
    assert not allows(family, ["/usr/sbin/zfs", "destroy", cow.zvol_name(pool)])
    assert not allows(family, ["/usr/sbin/mkswap", "-f", "/dev/sda"])


@pytest.mark.parametrize("size", [1, 8])
def test_every_freebsd_zvol_command_is_in_sudoers(size):
    create = cow.zvol_create("FreeBSD", "zroot", size * GB)
    assert not allows("freebsd", ["/sbin/zfs", *create[1:]])  # the helper's (28.3)
    assert agent_run_policy.refusal(["/sbin/zfs", *create[1:]], "FreeBSD") is None
    device = cow.zvol_device("zroot")
    assert allows("freebsd", ["/sbin/swapon", device])
    assert allows("freebsd", ["/sbin/swapoff", device])
    assert not allows("freebsd", ["/sbin/zfs", "destroy", "zroot/sysmanage-swap"])
    assert not allows("freebsd", ["/sbin/zfs", "destroy", "zroot/ROOT/default"])
    assert not allows("freebsd", ["/sbin/swapon", "/dev/ada0p2"])


class _Host:
    """A fake host for ensure / remove: mounts, files, zfs datasets."""

    def __init__(self, monkeypatch, system, mounts, files=(), zvols=()):
        self.ran, self.fstab, self.files, self.zvols = [], [], set(files), set(zvols)
        table = cow.parse_mount_table(system, mounts)
        monkeypatch.setattr(sw.platform, "system", lambda: system)
        monkeypatch.setattr(sw, "in_container", lambda: False)
        monkeypatch.setattr(
            sw, "_mounts", lambda s: {m: t for m, (_x, t) in table.items()}
        )
        monkeypatch.setattr(sw, "_space", lambda mount: (100 * GB, 80 * GB))
        monkeypatch.setattr(cow, "_mount_table", lambda s: table)
        monkeypatch.setattr(cow.os.path, "exists", self.exists)
        monkeypatch.setattr(sw, "_run", self.run)
        monkeypatch.setattr(sw, "_read", lambda path: "\n".join(self.fstab))
        monkeypatch.setattr(sw, "_install_fstab", self.fstab.append)
        monkeypatch.setattr(cow, "mkswapfile_available", lambda query=None: True)
        monkeypatch.setattr(
            cow, "zvol_exists", lambda pool, query=None: pool in self.zvols
        )
        monkeypatch.setattr(
            cow, "pool_space", lambda pool, query=None: (100 * GB, 50 * GB)
        )
        monkeypatch.setattr(cow, "DEVICE_WAIT_SECONDS", 0)

    def exists(self, path):
        return path in self.files

    def run(self, argv, timeout=1800):
        self.ran.append(argv)
        return 0, ""


def test_fedora_btrfs_gets_a_swap_file_in_its_own_subvolume(monkeypatch):
    host = _Host(monkeypatch, "Linux", FEDORA_MOUNTS)
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["success"] and result["kind"] == "btrfs" and result["created"]
    assert [a[:3] for a in host.ran][0] == ["btrfs", "subvolume", "create"]
    assert "mkswapfile" in host.ran[1] and host.ran[-1][0] == "swapon"
    assert "sysmanage-swap/sysmanage.swap\tnone\tswap" in host.fstab[-1]


def test_an_existing_btrfs_swap_is_only_turned_on(monkeypatch):
    path = "/sysmanage-swap/sysmanage.swap"
    host = _Host(monkeypatch, "Linux", FEDORA_MOUNTS,
                 files={"/sysmanage-swap", path})  # fmt: skip
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["success"] and not result["created"]
    assert host.ran == [["swapon", path]]


def test_old_btrfs_progs_are_refused_with_the_reason(monkeypatch):
    _Host(monkeypatch, "Linux", FEDORA_MOUNTS)
    monkeypatch.setattr(cow, "mkswapfile_available", lambda query=None: False)
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["reason"] == "unsupported_filesystem" and "6.1" in result["error"]


def test_freebsd_zfs_root_gets_a_swap_volume_without_fstab(monkeypatch):
    host = _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT)
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["success"] and result["kind"] == "zfs"
    assert host.ran[0][:2] == ["zfs", "create"]
    assert host.ran[-1] == ["swapon", "/dev/zvol/zroot/sysmanage-swap"]
    assert not host.fstab


def test_linux_zfs_root_gets_mkswap_and_fstab(monkeypatch):
    host = _Host(monkeypatch, "Linux", "rpool/ROOT/ubuntu / zfs rw 0 0\n")
    result = sw.ensure_swap({"size_mb": 1024})
    assert result["success"]
    assert ["mkswap", "-f", "/dev/zvol/rpool/sysmanage-swap"] in host.ran
    assert "/dev/zvol/rpool/sysmanage-swap" in host.fstab[-1]


def test_a_linux_pool_with_another_name_is_refused(monkeypatch):
    _Host(monkeypatch, "Linux", "tank/root / zfs rw 0 0\n")
    result = sw.ensure_swap({"size_mb": 1024})
    assert result["reason"] == "unsupported_filesystem" and "tank" in result["error"]


def test_a_full_pool_is_refused(monkeypatch):
    _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT)
    monkeypatch.setattr(cow, "pool_space", lambda pool, query=None: (20 * GB, 2 * GB))
    assert sw.ensure_swap({"size_mb": 2048})["reason"] == "no_room"


def test_an_existing_swap_volume_is_turned_on_again(monkeypatch):
    host = _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT, zvols={"zroot"})
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["success"] and not result["created"]
    assert host.ran == [["swapon", "/dev/zvol/zroot/sysmanage-swap"]]


def test_a_failed_step_is_reported(monkeypatch):
    host = _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT)
    monkeypatch.setattr(sw, "_run", lambda argv, timeout=1800: (1, "denied"))
    result = sw.ensure_swap({"size_mb": 2048})
    assert result["reason"] == "command_failed" and "denied" in result["error"]
    assert not host.ran


def test_other_filesystems_are_still_refused(monkeypatch):
    _Host(monkeypatch, "Linux", "/dev/sda1 / f2fs rw 0 0\n")
    assert sw.ensure_swap({"size_mb": 1024})["reason"] == "unsupported_filesystem"


def test_remove_takes_away_the_btrfs_swap(monkeypatch):
    path = "/home/sysmanage-swap/sysmanage.swap"
    host = _Host(monkeypatch, "Linux", FEDORA_MOUNTS, files={path})
    host.fstab.append(f"{path}\tnone\tswap\tsw\t0\t0")
    result = sw.remove_swap()
    assert result == {"success": True, "removed": True, "path": path}
    assert host.ran == [["swapoff", path],
                        ["btrfs", "subvolume", "delete", "/home/sysmanage-swap"]]  # fmt: skip
    assert path not in host.fstab[-1]


def test_remove_takes_away_the_swap_volume(monkeypatch):
    host = _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT, zvols={"zroot"})
    result = sw.remove_swap()
    assert result["removed"] and host.ran[-1] == [
        "zfs",
        "destroy",
        "zroot/sysmanage-swap",
    ]


def test_remove_with_nothing_of_ours(monkeypatch):
    _Host(monkeypatch, "Linux", FEDORA_MOUNTS)
    assert sw.remove_swap() == {"success": True, "removed": False}


def test_remove_reports_a_failed_destroy(monkeypatch):
    _Host(monkeypatch, "FreeBSD", FREEBSD_MOUNT, zvols={"zroot"})
    monkeypatch.setattr(sw, "_run", lambda argv, timeout=1800: (1, "busy"))
    assert sw.remove_swap()["reason"] == "command_failed"


def test_the_queries_parse_zfs_and_btrfs_answers():
    assert cow.pool_space("zroot", query=lambda argv: (0, "1048576\t2097152\n")) == (
        3,
        2,
    )
    assert cow.pool_space("zroot", query=lambda argv: (1, "")) == (0, 0)
    assert cow.pool_space("zroot", query=lambda argv: (0, "x y")) == (0, 0)
    assert cow.zvol_exists("zroot", query=lambda argv: (0, "zroot/sysmanage-swap"))
    assert cow.mkswapfile_available(query=lambda argv: (1, "unknown token")) is False
    assert cow._query(["/nonexistent/zfs-xyz"]) == (127, "")
    assert cow.can_take("Darwin") is False and cow.present("Darwin") is False
    assert cow.ensure("Darwin", GB) is None
