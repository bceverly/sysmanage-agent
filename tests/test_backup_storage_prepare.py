# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

""" "Prepare storage for this host" (24.1 / 24.5): what the storage host runs
to give one host its own filesystem and repository -- planned from fake
readings, nothing touches the host.  Nothing is exported over NFS (28.10)."""

# pylint: disable=redefined-outer-name

import os
import re
import sys
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import storage_prepare as p
from tests import agent_run_policy

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")
PID = "3f2a0000-0000-4000-8000-0000000000c1"
MOUNT = "/srv/backups"
REPO = "/srv/backups/t14-1"
POLICY = {"policy_id": PID, "role": "storage", "repository": REPO,
          "mount_point": MOUNT, "service_account": "restate",
          "proxy": {"enabled": True}}  # fmt: skip
SUDOERS = os.path.join(
    os.path.dirname(__file__), "..", "installer", "freebsd", "sysmanage-agent.sudoers"
)
# Linux: 0770 and the append-only flag, never the sticky bit; chattr -a
# first, as a flagged directory refuses chown/chmod on a second prepare.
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


def test_freebsd_zfs_creates_a_child_dataset_exported_to_no_one():
    steps = _plan("FreeBSD", "zfs", {MOUNT: "tank/backups"})
    assert steps["commands"] == [["zfs", "create", "tank/backups/t14-1"]]
    assert steps["protect"] == PROTECT_FREEBSD
    assert steps["init"] == {"repository": REPO, "owner": "restate:restate",
                             "encrypt_to": None}  # fmt: skip
    assert "export_file" not in steps and "reload" not in steps


def test_freebsd_runs_exactly_the_planned_command_through_the_helper():
    """No ``zfs create`` regular expressions in FreeBSD's sudoers since 28.3
    (2026-12-20): the root helper's run holds create to the agent's forms
    (and its inherited mount point off the system's trees)."""
    with open(SUDOERS, encoding="utf-8") as handle:
        rules = handle.read()
    assert not re.findall(r"/sbin/zfs \^create", rules)
    # lab, 2026-12-05: refused by sudo for a packaged agent.
    proxied = p.plan(
        dict(POLICY, repository="/srv/backups/proxylab/lab3-53fd8725-enc",
             mount_point="/srv/backups/proxylab"),
        system="FreeBSD", fstype="zfs",
        datasets={"/srv/backups/proxylab": "tank/proxylab"},
        is_subvolume=lambda _p: False, listdir=_missing,
    )  # fmt: skip
    argv = proxied["commands"][0]
    assert " ".join(argv[1:]) == "create tank/proxylab/lab3-53fd8725-enc"
    assert agent_run_policy.refusal(argv, "FreeBSD") is None, argv
    for bad in (
        "set mountpoint=/ tank/x",
        "create tank/usr/local",
        "create -o mountpoint=/ tank/x-53fd8725",
        "create -o sharenfs=-mapall=restate:restate 10.0.0.9 tank/x-53fd8725",
    ):
        assert agent_run_policy.refusal(["zfs", *bad.split()], "FreeBSD"), bad


def test_an_existing_dataset_is_only_re_protected():
    steps = _plan("FreeBSD", "zfs", {REPO: "tank/backups/t14-1"})
    assert steps["commands"] == [] and steps["protect"] == PROTECT_FREEBSD


def test_linux_zfs_creates_its_dataset_and_no_exports_file():
    steps = _plan("Linux", "zfs", {MOUNT: "tank/backups"})
    assert steps["commands"] == [["zfs", "create", "tank/backups/t14-1"]]
    assert steps["protect"] == PROTECT
    assert "export_file" not in steps and "zfs_dataset" not in steps


@pytest.mark.parametrize(
    "proxy", [None, {"enabled": False}, {"enabled": True, "export": True}]
)
def test_a_storage_policy_saved_while_on_nfs_is_refused(proxy):
    with pytest.raises(p.PrepareRefused) as refused:
        _plan("Linux", "zfs", {MOUNT: "tank/backups"}, proxy=proxy)
    assert refused.value.code == "nfs_removed"
    assert "restate-proxy" in str(refused.value)


def test_the_storage_hosts_own_backup_needs_no_proxy_and_no_init():
    steps = _plan("Linux", "zfs", {MOUNT: "tank/backups"}, role="self", proxy=None)
    assert steps["commands"] == [["zfs", "create", "tank/backups/t14-1"]]
    assert steps["init"] is None


def test_zfs_runs_in_the_hosts_mount_namespace_under_systemd_on_linux():
    argv = ["/usr/sbin/zfs", "create", "tank/backups/t14-1"]
    assert p.in_host_namespace(argv, "Linux", True) == [
        "nsenter", "--mount=/proc/1/ns/mnt", "--", *argv]  # fmt: skip
    assert p.in_host_namespace(argv, "Linux", False) == argv
    assert p.in_host_namespace(argv, "FreeBSD", True) == argv


def test_linux_runs_the_host_namespace_zfs_create_through_the_helper_only():
    """No nsenter rule at all since 28.3 (2026-12-20): ``nsenter ... zfs create
    *`` took ``-o mountpoint=/etc``; the root helper's run takes the agent's
    own forms, in the host's namespace too (its HOST_NS_FORMS)."""
    for system in ("ubuntu", "centos", "opensuse", "arch"):
        with open(
            f"installer/{system}/sysmanage-agent.sudoers", encoding="utf-8"
        ) as handle:
            rules = "\n".join(
                l for l in handle.read().splitlines() if not l.startswith("#")
            )
        assert "nsenter" not in rules and "/zfs" not in rules, system
        for gone in ("exportfs", "systemd-mount", "systemd-umount"):
            assert gone not in rules, (system, gone)
    host = ["nsenter", "--mount=/proc/1/ns/mnt", "--", "/usr/sbin/zfs"]
    assert agent_run_policy.refusal([*host, "create", "tank/backups/t14-0a1b2c3d"],
                                    "Linux") is None  # fmt: skip
    for bad in (["create", "-o", "mountpoint=/etc", "tank/x"], ["mount", "tank/x"],
                ["destroy", "-r", "tank"]):  # fmt: skip
        assert agent_run_policy.refusal([*host, *bad], "Linux"), bad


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
    assert again["commands"] == [] and again["protect"] == PROTECT  # perms only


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
    root:restate 0770 -- refused it because it could not list it.  A plain
    repository only has to exist; it is re-protected."""

    def denied(path):
        raise PermissionError(path)

    again = _plan("Linux", "ext4", listdir=denied)
    assert again["kind"] == p.PLAIN and again["commands"] == []
    assert again["protect"] == PROTECT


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
    # No chattr rule (28.3, 2026-12-20): ``chattr -a -i -R /`` cleared every
    # immutable flag on the host.  prepare sets the flag through the root
    # helper's storage_protect, which takes only the storage path.
    assert "/chattr" not in "\n".join(
        line for line in rules.splitlines() if not line.startswith("#")
    )
    assert not any(argv[1:2] == ["1770"] for argv in PROTECT)


def test_freebsd_lets_a_cloud_restore_create_only_parents():
    # Pool-dies drill (2026-12-01): exactly ``zfs create -p <dataset>``, now
    # through the root helper's run (28.3, 2026-12-20).
    assert (
        agent_run_policy.refusal(["zfs", "create", "-p", "tank/backups"], "FreeBSD")
        is None
    )
    for line in ("create -p tank/a; rm -rf /", "create -o mountpoint=/ tank/x",
                 "destroy -r tank", "create -p -o mountpoint=/etc tank/x"):  # fmt: skip
        assert agent_run_policy.refusal(["zfs", *line.split()], "FreeBSD"), line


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
