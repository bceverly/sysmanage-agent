# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Encrypted restore and browse on macOS and Windows: where each run's key
is staged (ROADMAP 28.16 D1/D2).  Before, both were refused "This operating
system has no RAM file system for backup keys" although advertised."""

# pylint: disable=missing-function-docstring,protected-access

import ntpath

import pytest

from src.sysmanage_agent.backup import key_files

RID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
# nosemgrep: detected-pgp-private-key-block -- a truncated armor header as test input, no key material
SECRET = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nxyz\n"
DARWIN_MOUNT = (
    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n"
    f"/dev/disk5 on /private{key_files.BSD_KEY_DIR} (hfs, local, nodev, nosuid,"
    " nobrowse, mounted by root)\n"
)


def test_the_darwin_ram_disk_mount_is_recognized():
    assert key_files.ramfs_mounted(DARWIN_MOUNT)
    assert not key_files.ramfs_mounted(
        "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)\n"
    )
    assert not key_files.ramfs_mounted(
        f"/dev/disk5 on /private{key_files.BSD_KEY_DIR}-x (hfs, local)\n"
    )


def test_parse_hdiutil_device():
    assert key_files.parse_hdiutil_device("/dev/disk5          \t\n") == "/dev/disk5"
    assert key_files.parse_hdiutil_device("hdiutil: attach failed") is None


@pytest.mark.asyncio
async def test_on_macos_keys_go_onto_a_ram_disk(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Darwin")
    calls, fed = [], []
    mounted = [False]

    async def run(argv, input_data=None):
        calls.append(list(argv))
        if input_data is not None:
            fed.append(input_data)
        if argv == ["mount"]:
            return 0, DARWIN_MOUNT if mounted[0] else "", ""
        if argv[0] == "hdiutil":
            return 0, "/dev/disk5          \n", ""
        if argv[0] == "mount":
            mounted[0] = True
        return 0, "", ""

    paths = await key_files.install([SECRET], RID, run, lambda a: a)
    assert paths == [f"{key_files.BSD_KEY_DIR}/{RID}-0.key"]
    assert ["hdiutil", "attach", "-nomount", key_files.DARWIN_RAMDISK] in calls
    assert calls[2][0] == "newfs_hfs" and calls[2][-1] == "/dev/disk5"
    assert ["mount", "-t", "hfs", "-o", "nobrowse,nodev,nosuid", "/dev/disk5",
            key_files.BSD_KEY_DIR] in calls  # fmt: skip
    assert ["tee", paths[0]] in calls and ["chmod", "600", paths[0]] in calls
    assert fed == [SECRET]
    calls.clear()
    await key_files.install([SECRET], RID, run, lambda a: a)
    assert not [c for c in calls if c[0] == "hdiutil"]  # mounted already


@pytest.mark.asyncio
async def test_a_failed_macos_ram_disk_is_detached_and_refused(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Darwin")
    calls = []

    async def run(argv, input_data=None):  # pylint: disable=unused-argument
        calls.append(list(argv))
        if argv == ["mount"]:
            return 0, "", ""
        if argv[0] == "hdiutil" and argv[1] == "attach":
            return 0, "/dev/disk5\n", ""
        if argv[0] == "newfs_hfs":
            return 1, "", "newfs_hfs: cannot open"
        return 0, "", ""

    with pytest.raises(key_files.KeyFetchError):
        await key_files.install([SECRET], RID, run, lambda a: a)
    assert ["hdiutil", "detach", "/dev/disk5"] in calls


@pytest.mark.asyncio
async def test_macos_attach_failure_is_refused(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Darwin")

    async def run(argv, input_data=None):  # pylint: disable=unused-argument
        if argv == ["mount"]:
            return 0, "", ""
        return 1, "", "hdiutil: attach failed - not permitted"

    with pytest.raises(key_files.KeyFetchError, match="not permitted"):
        await key_files.install([SECRET], RID, run, lambda a: a)


@pytest.mark.asyncio
async def test_on_windows_keys_are_written_protected_and_removed(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Windows")
    monkeypatch.setattr(
        key_files.windows_backup, "state_dir", lambda: r"C:\ProgramData\sysmanage-agent"
    )
    written, removed = {}, []
    monkeypatch.setattr(
        key_files.windows_backup,
        "write_file",
        lambda content, dest: written.__setitem__(dest, content),
    )
    monkeypatch.setattr(key_files.windows_backup, "remove_file", removed.append)

    async def run(*_args, **_kwargs):
        raise AssertionError("no subprocess on Windows")

    paths = await key_files.install([SECRET, SECRET], RID, run, lambda a: a)
    folder = ntpath.join(r"C:\ProgramData\sysmanage-agent", "backup-keys")
    assert paths == [ntpath.join(folder, f"{RID}-0.key"),
                     ntpath.join(folder, f"{RID}-1.key")]  # fmt: skip
    assert written == {paths[0]: SECRET, paths[1]: SECRET}
    await key_files.remove(paths, run, lambda a: a)
    assert removed == paths


@pytest.mark.asyncio
async def test_a_failed_windows_write_removes_what_was_written(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Windows")
    monkeypatch.setattr(key_files.windows_backup, "state_dir", lambda: r"C:\PD\sm")
    removed = []

    def write(_content, dest):
        if dest.endswith("-1.key"):
            raise PermissionError("icacls exited 5")

    monkeypatch.setattr(key_files.windows_backup, "write_file", write)
    monkeypatch.setattr(key_files.windows_backup, "remove_file", removed.append)
    with pytest.raises(key_files.KeyFetchError, match="icacls"):
        await key_files.install([SECRET, SECRET], RID, None, None)
    assert removed == [ntpath.join(r"C:\PD\sm", "backup-keys", f"{RID}-0.key")]


def test_windows_stale_keys_are_found_in_its_own_folder(monkeypatch):
    monkeypatch.setattr(key_files, "SYSTEM", "Windows")
    monkeypatch.setattr(key_files.windows_backup, "state_dir", lambda: r"C:\PD\sm")
    assert key_files.stale([f"{RID}-0.key", "other.txt"], []) == [
        ntpath.join(r"C:\PD\sm", "backup-keys", f"{RID}-0.key")
    ]
