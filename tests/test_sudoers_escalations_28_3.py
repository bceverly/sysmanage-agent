# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The second 28.3 review of every sudoers and doas rule (2026-12-20).

tests/test_sudoers_escalations.py proves the first round's escalations are
refused.  The review of every remaining rule found more, each a way from
the agent's account to root or beyond a rule's purpose; each is refused here
on every OS family, two ways:

* straight through sudo (doas on OpenBSD): the packaged file has no rule
  that lets it run (tests/sudoers_policy.py decides as sudo does);
* through the root helper's ``run`` verb, which sudoers grants: the helper's
  shapes and checks (installer/common/agent-helper-run) refuse it.

tests/test_sudoers_agent_argv.py proves the other half: every argv the agent
builds still runs.
"""

# pylint: disable=redefined-outer-name

import os

import pytest

from tests.agent_helper_support import load_helper
from tests.sudoers_policy import (
    SUDOERS_BY_FAMILY,
    doas_allows,
    matching_rules,
)

ALL_SUDOERS = sorted(SUDOERS_BY_FAMILY)
_BINS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
         "/usr/local/sbin/", "/usr/pkg/bin/", "/usr/pkg/sbin/")  # fmt: skip
SNAP = "sysmanage-offsite-20261220T101500Z"
RUN = "0b8c3d4e-1f2a-4b5c-8d9e-0f1a2b3c4d5e"


def _everywhere(name, *args):
    return [[prefix + name, *args] for prefix in _BINS]


# Each: (what it does, argv).  Root-equivalent unless the note says otherwise.
FOUND = [
    # A directory anyone may write where root reads later (cron, ssh).
    ("mkdir -m 777", ("mkdir", "-m", "777", "/etc/cron.d/x")),
    ("mkdir -m 0777 -p", ("mkdir", "-p", "-m", "0777", "/root/.ssh")),
    # A filesystem of the caller's over a system directory.
    ("mount --bind", ("mount", "--bind", "/tmp/x", "/etc")),
    ("mount tmpfs over /etc", ("mount", "-t", "tmpfs", "tmpfs", "/etc")),
    ("loop mount over /etc", ("mount", "-o", "loop", "/tmp/evil.img", "/etc")),
    ("nullfs over /etc", ("mount", "-t", "nullfs", "/tmp/x", "/etc")),
    ("umount -a (denial of service)", ("umount", "-a")),
    ("umount /boot (denial of service)", ("umount", "/boot")),
    # A package of the caller's making: its scripts run as root.
    ("dpkg -i", ("dpkg", "-i", "/tmp/evil.deb")),
    ("dpkg --force-all -i", ("dpkg", "--force-all", "-i", "/tmp/evil.deb")),
    # Raw writes to a disk.
    ("growisofs onto a disk", ("growisofs", "-Z", "/dev/sda=/tmp/evil.img")),
    ("xorriso extract over /etc", ("xorriso", "-osirrox", "on", "-indev", "/tmp/x.iso",
                                   "-extract", "/", "/etc")),
    # Reading any file.
    ("xz -c /etc/shadow", ("xz", "-c", "/etc/shadow")),
    ("gunzip -c /etc/shadow", ("gunzip", "-c", "/etc/shadow")),
    ("bunzip2 -c /etc/shadow", ("bunzip2", "-c", "/etc/shadow")),
    # SELinux off.
    ("setenforce 0", ("setenforce", "0")),
    ("semanage permissive", ("semanage", "permissive", "-a", "unconfined_t")),
    ("setsebool", ("setsebool", "-P", "allow_execmem", "1")),
    # iptables runs ``--modprobe`` as root.
    ("iptables --modprobe", ("iptables", "--modprobe=/tmp/evil", "-L")),
    ("nft -f (any ruleset)", ("nft", "-f", "/tmp/evil.nft")),
    # Any firewall ruleset (beyond purpose).
    ("firewall-cmd --direct", ("firewall-cmd", "--direct", "--passthrough", "ipv4",
                               "-F")),
    ("firewall-cmd opens every port", ("firewall-cmd", "--add-port=1-65535/tcp")),
    ("firewall-cmd panic", ("firewall-cmd", "--panic-on")),
    ("pfctl -f", ("pfctl", "-f", "/tmp/evil.conf")),
    ("pfctl -F all", ("pfctl", "-F", "all")),
    ("pfctl -d", ("pfctl", "-d")),
    ("ipfw flush", ("ipfw", "-f", "flush")),
    ("npfctl reload", ("npfctl", "reload", "/tmp/evil.conf")),
    ("npfctl stop", ("npfctl", "stop")),
    # Accounts and processes (denial of service, beyond purpose).
    ("userdel root", ("userdel", "root")),
    ("userdel -r root", ("userdel", "-r", "root")),
    ("groupdel root", ("groupdel", "root")),
    ("pw userdel root", ("pw", "userdel", "root")),
    ("kill every process", ("kill", "-s", "KILL", "-1")),
    ("kill init", ("kill", "-s", "KILL", "1")),
    ("TERM init", ("kill", "-s", "TERM", "1")),
    # chronyd writes files its directives name, as root.
    ("chronyd driftfile", ("chronyd", "-q", "driftfile /etc/cron.d/x")),
    ("chronyd -f", ("chronyd", "-f", "/tmp/evil.conf", "-q")),
    # Every immutable and append-only flag on the host.
    ("chattr -i -R /", ("chattr", "-a", "-i", "-R", "/")),
    ("chattr +i", ("chattr", "+a", "-i", "/etc/passwd")),
    # zfs: the whole root pool, any dataset, receive options.
    ("zfs send -R", ("zfs", "send", "-R", f"rpool@{SNAP}")),
    ("zfs send any snapshot", ("zfs", "send", "rpool/ROOT/ubuntu@install")),
    ("zfs send -p", ("zfs", "send", "-p", f"tank/a@{SNAP}")),
    ("zfs send -c -c", ("zfs", "send", "-c", "-c", f"tank/a@{SNAP}")),
    ("zfs send another dataset's base", ("zfs", "send", "-i", f"rpool/ROOT@{SNAP}",
                                         f"tank/a@{SNAP}")),
    ("zfs receive -o mountpoint", ("zfs", "receive", "-u", "-x", "mountpoint", "-x",
                                   "canmount", "-x", "sharenfs", "-x", "sharesmb", "-o",
                                   "mountpoint=/etc", "tank/x")),
    ("zfs receive -F", ("zfs", "receive", "-u", "-x", "mountpoint", "-x", "canmount",
                        "-x", "sharenfs", "-x", "sharesmb", "-F", "tank")),
    ("zfs receive an option as a dataset", ("zfs", "receive", "-u", "-x", "mountpoint",
                                            "-x", "canmount", "-x", "sharenfs", "-x",
                                            "sharesmb", "-dF")),
    # zfs snapshot / create and restate init (Bryan's decision 2026-12-20):
    # sudoers took any arguments.  Denial of service unless noted.
    ("zfs create -o mountpoint=/etc (root)", ("zfs", "create", "-o", "mountpoint=/etc",
                                               "tank/x")),
    ("zfs create a volume", ("zfs", "create", "-V", "900G", "rpool/big")),
    ("zfs create -p over /etc", ("zfs", "create", "-p", "rpool/ROOT/ubuntu/etc")),
    ("zfs create in the host's namespace -o mountpoint",
     ("nsenter", "--mount=/proc/1/ns/mnt", "--", "zfs", "create", "-o", "mountpoint=/etc",
      "tank/x")),
    ("zfs create -p in the host's namespace over /usr",
     ("nsenter", "--mount=/proc/1/ns/mnt", "--", "zfs", "create", "-p",
      "rpool/ROOT/ubuntu/usr/sbin")),
    ("zfs snapshot -r of the root pool", ("zfs", "snapshot", "-r", f"rpool@sysmanage-{RUN}")),
    ("zfs snapshot of /", ("zfs", "snapshot", f"rpool/ROOT/ubuntu@{SNAP}")),
    ("zfs snapshot any name", ("zfs", "snapshot", "tank/backups@keep-forever")),
    ("zfs snapshot -o", ("zfs", "snapshot", "-o", "com.sun:auto-snapshot=true",
                         f"tank/backups@sysmanage-{RUN}")),
    ("zfs snapshot two names", ("zfs", "snapshot", f"tank/a@{SNAP}",
                                "tank/b@sysmanage-offsite-20261221T000000Z")),
    ("restate init in a systemd drop-in directory (root)",
     ("restate", "init", "/etc/systemd/system/sysmanage-agent.service.d")),
    ("restate init in /usr", ("restate", "init", "/usr/lib/x")),
    ("restate init with a result file (root)", ("restate", "init", "--result", "/etc/x",
                                                "/srv/r")),
    # OpenRC runs a script by path.
    ("rc-service by path", ("rc-service", "/tmp/evil", "start")),
    ("rc-update by path", ("rc-update", "add", "/tmp/evil")),
    # Writing anywhere as root.
    ("createrepo_c -o /etc", ("createrepo_c", "-o", "/etc", "/tmp/x")),
    ("reposync -p /etc", ("reposync", "-p", "/etc")),
    ("halt (unused)", ("halt",)),
]  # fmt: skip
IDS = [what for what, _argv in FOUND]
# xorriso: no base file grants it since 28.3 (Bryan's decision 2026-12-20);
# only the virtualization grant does, on a host the server made a
# virtualization host (test_virtualization_grant.py).
# zfs itself refuses an incremental whose base is another filesystem's
# snapshot; FreeBSD's sudo regex cannot tie the two names, the helper does.
HELPER_ONLY = {"zfs send another dataset's base"}


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_no_sudoers_rule_runs_what_the_review_found(family):
    leaks = []
    for what, argv in FOUND:
        if what in HELPER_ONLY:
            continue
        for full in _everywhere(*argv):
            rules = matching_rules(family, full)
            if rules:
                leaks.append(f"{what}: {full} through {[r.line for r in rules]}")
    assert not leaks, "\n".join(leaks)


@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_openbsd_doas_runs_none_of_them(what, argv):
    for full in _everywhere(*argv):
        assert not doas_allows(full), (what, full)


# The ``run`` verb sudoers grants: the same argvs handed to the helper.
SYSTEMS = ("linux", "freebsd14", "netbsd10", "openbsd8")


@pytest.fixture(scope="module")
def run_part(tmp_path_factory):
    helper = load_helper(tmp_path_factory.mktemp("helper") / "helper")
    helper.TRUSTED_UID = os.getuid()
    part = helper.load_part("run")
    # These are the Linux forms; the helper would otherwise take the shapes of
    # the OS running the tests (NetBSD's and OpenBSD's hold no mkdir, kill, ...).
    part["SYSTEM"] = "linux"
    part["HELPER"]["find_tool"] = lambda names, path=None: "/usr/bin/" + names[0]
    part["Refused"] = helper.Refused
    part["_zfs_points"] = lambda: dict(POINTS)
    return part


# ``zfs list -H -o name,mountpoint`` of an Ubuntu ZFS root with a data pool.
POINTS = {
    "rpool": "/", "rpool/ROOT": "none", "rpool/ROOT/ubuntu": "/",
    "rpool/ROOT/ubuntu/var": "/var", "rpool/USERDATA": "/", "rpool/USERDATA/root": "/root",
    "tank": "/tank", "tank/backups": "/srv/backups", "tank/backups/web-0a1b2c3d": "/srv/backups/web-0a1b2c3d",
    "tank/legacy": "legacy",
}  # fmt: skip


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("system", SYSTEMS)
@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_the_helpers_run_refuses_them(run_part, system, what, argv):
    run_part["SYSTEM"] = system
    try:
        with pytest.raises(run_part["Refused"]):
            run_part["run_argv"](list(argv))
    finally:
        run_part["SYSTEM"] = "linux"
    assert what


# ``run``'s own checks beyond the shapes.


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("path", ["/etc/sudoers.d/x", "/etc/sysmanage-agent/x",
                                  "/var/lib/sysmanage-agent-helper/x", "/proc/x",
                                  # 28.3 lab (2026-12-20): these went through.
                                  "/etc/systemd/system/sysmanage-agent.service.d",
                                  "/usr/sbin/x", "/etc/nologin", "/.autorelabel",
                                  "/forcefsck", "/run/x", "/var/lib/dpkg/info/x.d"])  # fmt: skip
def test_mkdir_never_reaches_the_agents_trust_files(run_part, path):
    with pytest.raises(run_part["Refused"]) as caught:
        run_part["run_argv"](["mkdir", "-p", path])
    assert caught.value.code == "denied_path"


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_mkdir_never_through_a_symlink_into_them(run_part, tmp_path):
    link = tmp_path / "link"
    link.symlink_to("/etc/sudoers.d")
    with pytest.raises(run_part["Refused"]) as caught:
        run_part["run_argv"](["mkdir", "-p", f"{link}/x"])
    assert caught.value.code == "denied_path"


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("argv", [
    ["mkdir", "-m", "0755", "--", "/srv/backups/seal-1"],
    ["mkdir", "-m", "700", "/srv/backups/repo"],
    ["mkdir", "-p", "/var/lib/libvirt/images/windows"],
    ["kill", "-s", "TERM", "4242"],
    ["chronyd", "-q", "server pool.ntp.org iburst"],
    ["zfs", "send", "-c", "-i", f"tank/a@{SNAP}", f"tank/a@{SNAP}"],
    ["zfs", "send", f"tank/a@{SNAP}"],
    ["zfs", "receive", "-u", "-x", "mountpoint", "-x", "canmount", "-x", "sharenfs",
     "-x", "sharesmb", "tank/restore/a"],
])  # fmt: skip
def test_the_agents_own_forms_still_run(run_part, argv):
    _path, words, _program = run_part["run_argv"](argv)
    assert words[1:] == argv[1:]


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("word", ["server pool.ntp.org iburst\nlogdir /etc",
                                  "server  pool iburst", "driftfile /etc/x iburst"])  # fmt: skip
def test_chronyds_directive_is_one_server_line(run_part, word):
    with pytest.raises(run_part["Refused"]):
        run_part["run_argv"](["chronyd", "-q", word])


def _image(tmp_path, mode=0o644):
    image = tmp_path / "media.iso"
    image.write_bytes(b"\0" * 2048)
    image.chmod(mode)
    target = tmp_path / "mnt"
    target.mkdir(mode=0o700)
    return image, target


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_mount_pins_the_image_and_the_empty_directory_of_the_caller(
    run_part, tmp_path, monkeypatch
):
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    image, target = _image(tmp_path)
    argv = ["mount", "-o", "loop,ro,nosuid,nodev", "-t", "udf", str(image), str(target)]
    _path, words, _program = run_part["run_argv"](argv)
    assert words[1:5] == ["--no-canonicalize", "-o", "loop,ro,nosuid,nodev", "-t"]
    src, dst = (int(w.rsplit("/", 1)[1]) for w in words[-2:])
    try:
        assert os.path.samestat(os.fstat(src), os.stat(image))
        assert os.path.samestat(os.fstat(dst), os.stat(target))
    finally:
        os.close(src)
        os.close(dst)


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_mount_refuses_a_directory_of_someone_else_or_with_files(
    run_part, tmp_path, monkeypatch
):
    image, target = _image(tmp_path)
    argv = ["mount", "-o", "loop,ro,nosuid,nodev", "-t", "udf", str(image), str(target)]
    monkeypatch.setenv("SUDO_UID", str(os.getuid() + 1))
    with pytest.raises(run_part["Refused"]):
        run_part["run_argv"](argv)
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    (target / "x").write_text("x")
    with pytest.raises(run_part["Refused"]):
        run_part["run_argv"](argv)


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_mount_refuses_a_symlinked_target_and_an_unreadable_image(
    run_part, tmp_path, monkeypatch
):
    monkeypatch.setenv("SUDO_UID", str(os.getuid() + 1))
    image, target = _image(tmp_path, mode=0o600)
    link = tmp_path / "etc"
    link.symlink_to(target)
    with pytest.raises(run_part["Refused"]):  # root's 0600 image
        run_part["run_argv"](["mount", "-o", "loop,ro,nosuid,nodev", "-t", "udf",
                              str(image), str(target)])  # fmt: skip
    monkeypatch.setenv("SUDO_UID", str(os.getuid()))
    with pytest.raises(OSError):  # O_NOFOLLOW: never mounted through the link
        run_part["run_argv"](["mount", "-o", "loop,ro,nosuid,nodev", "-t", "udf",
                              str(image), str(link)])  # fmt: skip


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_umount_takes_only_a_disc_image_mounted_read_only(run_part, tmp_path):
    info = tmp_path / "mountinfo"
    info.write_text(
        "36 25 7:3 / /tmp/w/mnt ro,nosuid,nodev,relatime shared:1 - udf /dev/loop3 ro\n"
        "37 25 8:1 / /boot rw,relatime shared:2 - ext4 /dev/sda1 rw\n"
        "38 25 7:4 / /tmp/w/rw rw,relatime shared:3 - iso9660 /dev/loop4 rw\n"
    )
    entry = run_part["mount_entry"]
    assert entry("/tmp/w/mnt", str(info))[0] == "udf"
    real = run_part["mount_entry"]
    run_part["mount_entry"] = lambda path: real(path, str(info))
    try:
        run_part["run_argv"](["umount", "/tmp/w/mnt"])
        run_part["run_argv"](["umount", "-l", "/tmp/w/mnt"])
        for path in ("/boot", "/tmp/w/rw", "/tmp/w/none"):
            with pytest.raises(run_part["Refused"]):
                run_part["run_argv"](["umount", path])
    finally:
        run_part["mount_entry"] = real


# zfs snapshot / create and restate init (28.3, Bryan's decision 2026-12-20).


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("system", ["linux", "freebsd14"])
@pytest.mark.parametrize("argv", [
    ["zfs", "snapshot", "-r", f"tank/backups@sysmanage-{RUN}"],
    ["/sbin/zfs", "snapshot", f"tank/a@{SNAP}", f"tank/backups/web-0a1b2c3d@{SNAP}"],
    ["zfs", "create", "tank/backups/host-0a1b2c3d"],
    ["zfs", "create", "tank/backups/host-0a1b2c3d-enc"],
    ["zfs", "create", "tank/backups/cloud-photos"],
    ["zfs", "create", "tank/backups/cloud-photos/icloud-0a1b2c3d"],
    ["zfs", "create", "-p", "tank/restore/backups/restate"],
    ["zfs", "create", "-p", "tank/legacy/a/b"],
    ["/usr/local/sbin/restate", "init", "/srv/backups/web-0a1b2c3d"],
    ["restate", "init", "--encrypt-to", f"/etc/restate/keys/{RUN}.asc",
     "/srv/backups/web-0a1b2c3d-enc"],
])  # fmt: skip
def test_the_agents_zfs_and_restate_forms_still_run(run_part, system, argv):
    run_part["SYSTEM"] = system
    try:
        _path, words, _program = run_part["run_argv"](argv)
    finally:
        run_part["SYSTEM"] = "linux"
    assert words[1:] == argv[1:]


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("argv,system", [
    (["zfs", "create", "-V", "4G", "-b", "4096", "-o", "compression=zle", "-o",
      "logbias=throughput", "-o", "sync=always", "-o", "primarycache=metadata", "-o",
      "secondarycache=none", "-o", "com.sun:auto-snapshot=false", "rpool/sysmanage-swap"],
     "linux"),
    (["zfs", "create", "-V", "2G", "-o", "org.freebsd:swap=on", "-o", "checksum=off", "-o",
      "compression=off", "-o", "dedup=off", "-o", "sync=disabled", "-o", "primarycache=none",
      "zroot/sysmanage-swap"], "freebsd14"),
    (["nsenter", "--mount=/proc/1/ns/mnt", "--", "/usr/sbin/zfs", "create",
      "tank/backups/host-0a1b2c3d"], "linux"),
])  # fmt: skip
def test_the_swap_volume_and_the_host_namespace_create_still_run(
    run_part, argv, system
):
    run_part["SYSTEM"] = system
    try:
        _path, words, _program = run_part["run_argv"](argv)
    finally:
        run_part["SYSTEM"] = "linux"
    assert words[-1] == argv[-1]


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_zfs_create_never_hides_a_directory_with_something_in_it(run_part, tmp_path):
    """A new dataset mounts over whatever is at its inherited mount point:
    never where a directory with files already is (an empty one is
    Prepare's repository directory, made before)."""
    points = run_part["_zfs_points"]
    run_part["_zfs_points"] = lambda: {"tank": "/tank", "tank/store": str(tmp_path)}
    try:
        (tmp_path / "empty-0a1b2c3d").mkdir()
        run_part["run_argv"](["zfs", "create", "tank/store/empty-0a1b2c3d"])
        (tmp_path / "full-0a1b2c3d").mkdir()
        (tmp_path / "full-0a1b2c3d" / "data").write_text("x")
        with pytest.raises(run_part["Refused"]) as caught:
            run_part["run_argv"](["zfs", "create", "tank/store/full-0a1b2c3d"])
        assert caught.value.code == "denied_path"
    finally:
        run_part["_zfs_points"] = points


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("dataset,point", [
    ("rpool/home", "/home"), ("rpool/USERDATA/home", "/home"), ("rpool/var/log", "/var"),
    ("rpool/tmp", "/tmp"), ("rpool/boot", "/boot"),
])  # fmt: skip
def test_zfs_create_under_a_pool_on_root_never_mounts_on_a_system_tree(
    run_part, dataset, point
):
    """A pool mounted on ``/`` gave ``//home`` (POSIX normpath keeps two
    leading slashes), which slipped past the system mount points: an empty
    /home could be covered (found on lab28-vg, 2026-12-20)."""
    with pytest.raises(run_part["Refused"]) as caught:
        run_part["run_argv"](["zfs", "create", "-p", dataset])
    assert caught.value.code == "denied_path"
    assert f"would mount on {point}" in str(caught.value)


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize(
    "dataset", ["rpool", "rpool/ROOT/ubuntu", "rpool/USERDATA/root"]
)
def test_zfs_snapshot_never_of_a_system_filesystem(run_part, dataset):
    with pytest.raises(run_part["Refused"]) as caught:
        run_part["run_argv"](["zfs", "snapshot", "-r", f"{dataset}@sysmanage-{RUN}"])
    assert caught.value.code == "denied_path"
    with pytest.raises(run_part["Refused"]):
        run_part["run_argv"](["zfs", "snapshot", f"{dataset}@{SNAP}"])


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_zfs_snapshot_r_never_of_an_ancestor_of_one(run_part):
    """``-r`` of a dataset with a system filesystem below it reaches it too."""
    points = run_part["_zfs_points"]
    run_part["_zfs_points"] = lambda: {
        "pool": "/pool",
        "pool/os": "/",
        "pool/data": "/data",
    }
    try:
        with pytest.raises(run_part["Refused"]):
            run_part["run_argv"](["zfs", "snapshot", "-r", f"pool@sysmanage-{RUN}"])
        run_part["run_argv"](
            ["zfs", "snapshot", f"pool@{SNAP}"]
        )  # not -r: pool's own data
        run_part["run_argv"](["zfs", "snapshot", "-r", f"pool/data@sysmanage-{RUN}"])
    finally:
        run_part["_zfs_points"] = points


# Found on the FreeBSD CI runner (2026-12-21): no "root" group and no
# /proc/self/mountinfo there, and both must still be refused.


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
@pytest.mark.parametrize("name", ["root", "wheel", "nobody", "daemon"])
def test_a_reserved_account_is_refused_even_where_it_does_not_exist(
    run_part, monkeypatch, name
):
    grp = pytest.importorskip("grp")
    pwd = pytest.importorskip("pwd")

    def missing(_name):
        raise KeyError(_name)

    monkeypatch.setattr(grp, "getgrnam", missing)
    monkeypatch.setattr(pwd, "getpwnam", missing)
    for argv in (["groupdel", name], ["userdel", name]):
        with pytest.raises(run_part["Refused"]):
            run_part["run_argv"](argv)


@pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
def test_umount_without_a_linux_mount_table_is_refused(run_part, tmp_path):
    with pytest.raises(run_part["Refused"]):
        run_part["mount_entry"]("/boot", mountinfo=str(tmp_path / "no-such-mountinfo"))
