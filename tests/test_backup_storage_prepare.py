# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

""" "Prepare storage for this host" (24.1 / 24.5): what the storage host runs
to give one host its own filesystem and export -- planned from fake readings,
nothing touches the host."""

# pylint: disable=redefined-outer-name

import os
import re
import sys
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import storage_prepare as p

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")
PID = "3f2a0000-0000-4000-8000-0000000000c1"
MOUNT = "/srv/backups"
REPO = "/srv/backups/t14-1"
POLICY = {"policy_id": PID, "repository": REPO, "mount_point": MOUNT,
          "client_address": "192.168.4.196", "service_account": "restate"}  # fmt: skip
SUDOERS = os.path.join(
    os.path.dirname(__file__), "..", "installer", "freebsd", "sysmanage-agent.sudoers"
)
# Linux: 0770 and the append-only flag, never the sticky bit (a Linux NFS
# client with fs.protected_regular=2 refuses files it made in a sticky,
# group-writable directory); chattr -a first, as a flagged directory
# refuses chown/chmod on a second prepare.
PROTECT = [
    ["chattr", "-a", REPO],
    ["chown", "root:restate", REPO],
    ["chmod", "0770", REPO],
    ["chattr", "+a", REPO],
]
# FreeBSD: no sticky bit either; the same rule as an NFSv4 ACL, as restate
# 2.1.0.2 protects.
PROTECT_FREEBSD = [
    ["chown", "root:restate", REPO],
    ["chmod", "0770", REPO],
    ["setfacl", "-a", "0", "group@:D::deny", REPO],
    ["setfacl", "-a", "0", "owner@:d:f:allow", REPO],
    ["setfacl", "-a", "0", "owner@:d:d:allow", REPO],
]


@pytest.fixture(autouse=True)
def account(monkeypatch):
    monkeypatch.setattr(p.pwd, "getpwnam", lambda n: SimpleNamespace(pw_uid=1002))
    monkeypatch.setattr(p.grp, "getgrnam", lambda n: SimpleNamespace(gr_gid=1003))


def _missing(path):
    raise FileNotFoundError(path)


def _plan(system, fstype, datasets=None, listdir=_missing, subvolume=False, **over):
    return p.plan(dict(POLICY, **over), system=system, fstype=fstype,
                  datasets=datasets or {}, is_subvolume=lambda _p: subvolume,
                  listdir=listdir)  # fmt: skip


def test_zfs_listing_maps_mountpoints_to_datasets():
    text = "tank\t/tank\ntank/backups\t/srv/backups\ntank/swap\tnone\n"
    assert p.zfs_datasets(text) == {"/tank": "tank", MOUNT: "tank/backups"}


def test_freebsd_zfs_creates_a_child_dataset_shared_to_the_host_only():
    steps = _plan("FreeBSD", "zfs", {MOUNT: "tank/backups"})
    assert steps["commands"] == [
        ["zfs", "create", "-o", "sharenfs=-mapall=restate:restate 192.168.4.196",
         "tank/backups/t14-1"],
    ]  # fmt: skip
    assert steps["protect"] == PROTECT_FREEBSD
    assert steps["export_file"] is None and steps["reload"] is False


def test_freebsd_sudoers_regex_accepts_exactly_the_planned_command():
    with open(SUDOERS, encoding="utf-8") as handle:
        rules = handle.read()
    patterns = re.findall(r"/sbin/zfs (\^\S.*\$)$", rules, re.M)
    patterns = [
        rx
        for rx in patterns
        if rx.startswith(("^create", "^set"))
        and "cloud-photos" not in rx
        and not rx.startswith("^create -p ")
    ]  # 24.12's own rule: test_cloud_backup; the cloud restore's parents below
    assert len(patterns) == 3
    for steps in (_plan("FreeBSD", "zfs", {MOUNT: "tank/backups"}),
                  _plan("FreeBSD", "zfs", {REPO: "tank/backups/t14-1"})):  # fmt: skip
        line = " ".join(steps["commands"][0][1:])
        assert any(re.fullmatch(rx, line) for rx in patterns), line
    # A repository reached through restate-proxy: created with no export
    # (lab, 2026-12-05: refused by sudo for a packaged agent).
    proxied = p.plan(
        dict(POLICY, repository="/srv/backups/proxylab/lab3-53fd8725-enc",
             mount_point="/srv/backups/proxylab",
             proxy={"enabled": True, "export": False}),
        system="FreeBSD", fstype="zfs",
        datasets={"/srv/backups/proxylab": "tank/proxylab"},
        is_subvolume=lambda _p: False, listdir=_missing,
    )  # fmt: skip
    line = " ".join(proxied["commands"][0][1:])
    assert line == "create tank/proxylab/lab3-53fd8725-enc"
    assert any(re.fullmatch(rx, line) for rx in patterns), line
    for bad in (
        "set mountpoint=/ tank/x",
        "create tank/usr/local",
        "create -o mountpoint=/ tank/x-53fd8725",
    ):
        assert not any(re.fullmatch(rx, bad) for rx in patterns), bad


def test_an_existing_dataset_is_only_re_exported():
    steps = _plan(
        "FreeBSD", "zfs", {REPO: "tank/backups/t14-1"}, client_address="10.0.0.9"
    )
    assert steps["commands"][0] == [
        "zfs", "set", "sharenfs=-mapall=restate:restate 10.0.0.9", "tank/backups/t14-1"
    ]  # fmt: skip


def test_linux_zfs_exports_through_its_own_exports_d_file():
    steps = _plan("Linux", "zfs", {MOUNT: "tank/backups"})
    assert steps["commands"] == [["zfs", "create", "tank/backups/t14-1"]]
    assert steps["protect"] == PROTECT
    path, text = steps["export_file"]
    assert path == f"/etc/exports.d/sysmanage-{PID}.exports"
    assert text == (f"{REPO} 192.168.4.196(rw,sync,no_subtree_check,all_squash,"
                    "anonuid=1002,anongid=1003)\n")  # fmt: skip
    assert steps["reload"] is True


def test_linux_zfs_names_its_dataset_for_the_mount_check():
    steps = _plan("Linux", "zfs", {MOUNT: "tank/backups"})
    assert (steps["zfs_dataset"], steps["repository"]) == ("tank/backups/t14-1", REPO)
    assert "zfs_dataset" not in _plan("Linux", "btrfs")


def test_zfs_runs_in_the_hosts_mount_namespace_under_systemd_on_linux():
    argv = ["/usr/sbin/zfs", "create", "tank/backups/t14-1"]
    assert p.in_host_namespace(argv, "Linux", True) == [
        "nsenter", "--mount=/proc/1/ns/mnt", "--", *argv]  # fmt: skip
    assert p.in_host_namespace(argv, "Linux", False) == argv
    assert p.in_host_namespace(argv, "FreeBSD", True) == argv


def test_zfs_mounted_reads_the_mount_table():
    line = ("228 2517 0:55 / {} rw,noatime shared:1 - zfs tank/backups/t14-1 rw\n"
            "229 2517 0:56 / /srv/other rw - nfs4 nas:/x rw\n")  # fmt: skip
    assert p.zfs_mounted(REPO, line.format(REPO))
    assert not p.zfs_mounted(REPO, line.format("/srv/backups/elsewhere"))
    assert not p.zfs_mounted("/srv/other", line.format(REPO))
    assert not p.zfs_mounted(REPO, None)


def test_linux_sudoers_allow_the_host_namespace_zfs_commands():
    for system in ("ubuntu", "centos", "opensuse"):
        with open(
            f"installer/{system}/sysmanage-agent.sudoers", encoding="utf-8"
        ) as handle:
            rules = handle.read()
        for verb in ("create", "mount"):
            assert ("NOPASSWD: /usr/bin/nsenter --mount=/proc/1/ns/mnt -- "
                    f"/usr/sbin/zfs {verb} *") in rules, (system, verb)  # fmt: skip


def test_btrfs_creates_a_subvolume_and_plain_creates_a_directory():
    assert _plan("Linux", "btrfs")["commands"][0] == [
        "btrfs",
        "subvolume",
        "create",
        REPO,
    ]
    plain = _plan("Linux", "ext4")
    assert plain["kind"] == p.PLAIN and plain["commands"][0][0] == "mkdir"
    again = _plan("Linux", "btrfs", listdir=lambda _p: ["packs"], subvolume=True)
    assert again["commands"] == [] and again["protect"] == PROTECT  # export + perms


def test_an_existing_subvolume_the_agent_cannot_list_is_prepared_again():
    """An off-site copy started again into its own 0770 subvolume (lab,
    2026-11-21): the agent's account cannot list it, but a subvolume there
    is one a prepare made -- it is re-protected, never refused."""

    def unreadable(_path):
        raise PermissionError("Permission denied")

    again = _plan("Linux", "btrfs", listdir=unreadable, subvolume=True)
    assert again["commands"] == [] and again["protect"] == PROTECT


@pytest.mark.parametrize(
    "kwargs,code",
    [
        ({"system": "FreeBSD", "fstype": "ufs"}, "zfs_required"),
        ({"system": "OpenBSD", "fstype": "ffs"}, "unsupported"),
        ({"system": "FreeBSD", "fstype": "zfs"}, "mount_point_not_dataset"),
        ({"system": "FreeBSD", "fstype": "zfs", "datasets": {MOUNT: "tank/b"},
          "listdir": lambda _p: ["packs"]}, "not_empty"),
        ({"system": "Linux", "fstype": "btrfs", "listdir": lambda _p: ["x"]}, "not_empty"),
        ({"system": "Linux", "fstype": "btrfs", "listdir": lambda _p: []}, "not_subvolume"),
        ({"system": "Linux", "fstype": "ext4", "client_address": None}, "no_address"),
    ],
)  # fmt: skip
def test_what_cannot_be_prepared_is_refused_with_a_reason(kwargs, code):
    with pytest.raises(p.PrepareRefused) as refused:
        _plan(**kwargs)
    assert refused.value.code == code and str(refused.value)


def test_an_unreadable_repository_is_never_assumed_empty():
    def denied(path):
        raise PermissionError(path)

    with pytest.raises(p.PrepareRefused) as refused:
        _plan("FreeBSD", "zfs", {MOUNT: "tank/b"}, listdir=denied)
    assert refused.value.code == "unreadable"


def test_a_plain_repository_it_cannot_read_is_re_prepared_not_refused():
    """The server-loss drill (2026-11-06): the rebuilt server came back at a
    new address, and the storage agent -- which made the repository
    root:restate 0770 -- refused to move its export because it could not list
    it.  A plain repository only has to exist; the export is rewritten."""

    def denied(path):
        raise PermissionError(path)

    again = _plan("Linux", "ext4", listdir=denied)
    assert again["kind"] == p.PLAIN and again["commands"] == []
    assert again["export_file"][1].startswith(REPO + " ")


def test_a_missing_account_is_refused(monkeypatch):
    def gone(_name):
        raise KeyError(_name)

    monkeypatch.setattr(p.pwd, "getpwnam", gone)
    with pytest.raises(p.PrepareRefused) as refused:
        _plan("Linux", "ext4")
    assert refused.value.code == "no_account"


@pytest.mark.parametrize("flavor", ["ubuntu", "centos", "opensuse"])
def test_linux_sudoers_let_prepare_set_the_append_only_flag(flavor):
    path = os.path.join(os.path.dirname(__file__), "..", "installer", flavor,
                        "sysmanage-agent.sudoers")  # fmt: skip
    with open(path, encoding="utf-8") as handle:
        rules = handle.read()
    for flag in ("+a", "-a"):
        assert f"/usr/bin/chattr {flag} *" in rules
    assert not any(argv[1:2] == ["1770"] for argv in PROTECT)


def test_freebsd_lets_a_cloud_restore_create_only_parents():
    # Pool-dies drill (2026-12-01): exactly ``zfs create -p <dataset>``.
    with open(SUDOERS, encoding="utf-8") as handle:
        rules = handle.read()
    (rule,) = re.findall(r"/sbin/zfs (\^create -p \S+\$)$", rules, re.M)
    assert re.fullmatch(rule, "create -p tank/backups")
    for line in ("create -p tank/a; rm -rf /", "create -o mountpoint=/ tank/x",
                 "destroy -r tank", "create -p -o mountpoint=/etc tank/x"):  # fmt: skip
        assert not re.fullmatch(rule, line), line


# --- a repository under a pool root the agent may not enter (restate-proxy) ---

PEEK = p.peek_argv(REPO)


def test_the_peek_lists_at_most_one_entry_of_the_repository():
    assert PEEK == ["find", REPO, "-mindepth", "1", "-maxdepth", "1", "-print", "-quit"]


def test_a_peeked_listing_answers_for_the_repository_alone(tmp_path):
    assert p.peeked_listdir(REPO, (0, "", ""))(REPO) == []
    assert p.peeked_listdir(REPO, (0, f"{REPO}/x\n", ""))(REPO + "/") == [f"{REPO}/x"]
    with pytest.raises(FileNotFoundError):
        p.peeked_listdir(REPO, (1, "", f"find: {REPO}: No such file or directory"))(
            REPO
        )
    with pytest.raises(PermissionError):
        p.peeked_listdir(REPO, (1, "", "sudo: a password is required"))(REPO)
    (tmp_path / "f").write_text("")
    assert p.peeked_listdir(REPO, (0, "", ""))(str(tmp_path)) == ["f"]


def test_a_new_repository_under_a_closed_pool_root_is_created():
    # lab, 2026-12-05: /srv/backups/proxylab is restate's 0700, so the agent's
    # own listing was denied for a repository that did not exist yet.
    missing = p.peeked_listdir(
        REPO, (1, "", f"find: {REPO}: No such file or directory")
    )
    steps = _plan("FreeBSD", "zfs", {MOUNT: "tank/backups"}, listdir=missing)
    assert steps["commands"][0][:2] == ["zfs", "create"]
    full = p.peeked_listdir(REPO, (0, f"{REPO}/data\n", ""))
    with pytest.raises(p.PrepareRefused) as refused:
        _plan("FreeBSD", "zfs", {MOUNT: "tank/backups"}, listdir=full)
    assert refused.value.code == "not_empty"


@pytest.mark.asyncio
async def test_prepare_asks_through_the_privileged_find_only_when_denied(monkeypatch):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.backup.storage_actions_mixin import (
        BackupStorageActionsMixin,
    )

    ran = []

    async def run(argv):
        ran.append(argv)
        return 1, "", f"find: {REPO}: No such file or directory"

    agent = SimpleNamespace(_run=run, _privileged=lambda argv: ["sudo", "-n"] + argv)
    lister = BackupStorageActionsMixin._repository_lister

    def denied(path):
        raise PermissionError(path)

    monkeypatch.setattr(os, "listdir", denied)
    listdir = await lister(agent, REPO)
    assert ran == [["sudo", "-n"] + PEEK]
    with pytest.raises(FileNotFoundError):
        listdir(REPO)

    ran.clear()
    monkeypatch.setattr(os, "listdir", _missing)
    assert await lister(agent, REPO) is os.listdir and not ran
