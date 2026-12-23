# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The 28.3 audit of 2026-12-22: btrfs, fwupdmgr, sha256sum and test.

Every Linux sudoers file granted ``btrfs subvolume snapshot -r *`` (a
read-only snapshot of / keeps today's setuid binaries after an update fixes
them, for the agent's account to run later), ``btrfs subvolume create *``,
``fwupdmgr update *`` (``--allow-older`` flashes old firmware back), and
every file a bare ``sha256sum`` and ``test`` (any arguments).  Each escalation
is refused here straight through sudo (doas on OpenBSD) and through the root
helper's ``run``; the agent's own forms still run (tests/test_sudoers_agent_argv
covers the argvs read from its code).
"""

# pylint: disable=redefined-outer-name

import os
import sys

import pytest

from src.sysmanage_agent.core import agent_privileges
from src.sysmanage_agent.core.sudo_allowlist import (
    HELPER_RUN_GRANTS,
    HELPER_RUN_SUBCOMMANDS,
)
from tests.agent_helper_support import load_helper
from tests.sudoers_policy import (
    SUDOERS_BY_FAMILY,
    doas_allows,
    matching_rules,
    sudo_allows,
)

ALL_SUDOERS = sorted(SUDOERS_BY_FAMILY)
_BINS = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/", "/usr/local/bin/",
         "/usr/pkg/bin/")  # fmt: skip
RUN = "0b8c3d4e-1f2a-4b5c-8d9e-0f1a2b3c4d5e"
SEAL = f"/srv/seals/sysmanage-{RUN}"
DEVICE = "b6b5b8b3c0a2d1e4f5a6b7c8d9e0f1a2b3c4d5e6"
POSIX = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
LINUX = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="pins through /proc/self/fd"
)


def _everywhere(name, *args):
    return [[prefix + name, *args] for prefix in _BINS]


FOUND = [
    # A read-only copy of the root filesystem: its setuid binaries kept.
    ("snapshot of / anywhere", ("btrfs", "subvolume", "snapshot", "-r", "/", "/tmp/old")),
    ("snapshot of /usr into a seal's name", ("btrfs", "subvolume", "snapshot", "-r", "/usr",
                                            f"{SEAL}/target")),
    ("snapshot of / into a seal's name", ("btrfs", "subvolume", "snapshot", "-r", "/",
                                         f"{SEAL}/target")),
    ("writable snapshot", ("btrfs", "subvolume", "snapshot", "/srv/backups", f"{SEAL}/target")),
    ("snapshot under another name", ("btrfs", "subvolume", "snapshot", "-r", "/srv/backups",
                                     "/srv/seals/keep-forever")),
    ("snapshot with a qgroup", ("btrfs", "subvolume", "snapshot", "-r", "-i", "0/5",
                                "/srv/backups", f"{SEAL}/target")),
    # A new subvolume in a system directory, or of any name.
    ("subvolume in cron.d", ("btrfs", "subvolume", "create", "/etc/cron.d/x-0a1b2c3d")),
    ("subvolume as a drop-in directory", ("btrfs", "subvolume", "create",
                                          "/etc/systemd/system/x.service.d")),
    ("subvolume of any name", ("btrfs", "subvolume", "create", "/srv/anything")),
    ("subvolume -p", ("btrfs", "subvolume", "create", "-p", "/srv/a/b-0a1b2c3d")),
    ("swap subvolume elsewhere", ("btrfs", "subvolume", "create", "/etc/sysmanage-swap")),
    ("subvolume delete", ("btrfs", "subvolume", "delete", "/srv/backups")),
    ("set a subvolume writable", ("btrfs", "property", "set", f"{SEAL}/target", "ro",
                                  "false")),
    # A failing disk's error counters zeroed (hardware health judges by them).
    ("device stats -z", ("btrfs", "device", "stats", "-z", "/")),
    ("device stats --reset", ("btrfs", "device", "stats", "--reset", "/srv/backups")),
    ("device scan", ("btrfs", "device", "scan", "/dev/sdz")),
    # Old or other firmware.
    ("fwupdmgr --allow-older", ("fwupdmgr", "update", DEVICE, "--allow-older",
                                "--assume-yes")),
    ("fwupdmgr --allow-reinstall", ("fwupdmgr", "update", "--allow-reinstall",
                                    "--assume-yes")),
    ("fwupdmgr every device", ("fwupdmgr", "update", "--assume-yes")),
    ("fwupdmgr an option as the device", ("fwupdmgr", "update", "--force", "--assume-yes")),
    ("fwupdmgr install a file", ("fwupdmgr", "install", "/tmp/evil.cab")),
    ("fwupdmgr downgrade", ("fwupdmgr", "downgrade", DEVICE)),
    # sha256sum and test: the forms used only (read-only digests and
    # existence, beyond purpose rather than root).
    ("sha256sum -c a file", ("sha256sum", "-c", "/etc/shadow")),
    ("sha256sum without --", ("sha256sum", "/etc/shadow")),
    ("sha256sum --tag", ("sha256sum", "--tag", "/etc/shadow")),
    ("test -r", ("test", "-r", "/root/.ssh/id_ed25519")),
    ("test an expression", ("test", "/etc/shadow", "-nt", "/tmp/x")),
]  # fmt: skip
IDS = [what for what, _argv in FOUND]


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_no_sudoers_rule_runs_them(family):
    leaks = []
    for what, argv in FOUND:
        for full in _everywhere(*argv):
            rules = matching_rules(family, full)
            if rules:
                leaks.append(f"{what}: {full} through {[r.line for r in rules]}")
    assert not leaks, "\n".join(leaks)


@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_openbsd_doas_runs_none_of_them(what, argv):
    for full in _everywhere(*argv):
        assert not doas_allows(full), (what, full)


@pytest.fixture(scope="module")
def run_part(tmp_path_factory):
    helper = load_helper(tmp_path_factory.mktemp("helper") / "helper")
    helper.TRUSTED_UID = os.getuid()
    part = helper.load_part("run")
    part["SYSTEM"] = "linux"  # not the OS running the tests
    part["HELPER"]["find_tool"] = lambda names, path=None: "/usr/bin/" + names[0]
    part["Refused"] = helper.Refused
    return part


@POSIX
@pytest.mark.parametrize("system", ("linux", "freebsd14", "netbsd10", "openbsd8"))
@pytest.mark.parametrize("what,argv", FOUND, ids=IDS)
def test_the_helpers_run_refuses_them(run_part, system, what, argv):
    run_part["SYSTEM"] = system
    try:
        with pytest.raises((run_part["Refused"], OSError)):
            run_part["run_argv"](list(argv))
    finally:
        run_part["SYSTEM"] = "linux"
    assert what


# The forms the agent uses.


@pytest.mark.parametrize("family", ALL_SUDOERS)
def test_sha256sum_and_test_keep_the_forms_used(family):
    """The engines' shells (``sudo -n sha256sum -c -``, ``sudo -n test -f``),
    the plans' ``sudo test -d`` and the restore drill's ``sha256sum --``.
    NetBSD has no sha256sum: base sha256 (tests/test_bsd_native_sha256)."""
    if family != "netbsd":
        sha = next(p for p in ("/usr/bin/sha256sum", "/usr/local/bin/sha256sum")
                   if matching_rules(family, [p, "-c", "-"]))  # fmt: skip
        assert sudo_allows(family, [sha, "--", "/etc/ssh/sshd_config"])
    assert sudo_allows(family, ["/bin/test", "-d", "/srv/mirror/snapshots/x"])
    assert sudo_allows(family, ["/bin/test", "-f", "/var/lib/libvirt/images/x.qcow2"])


def test_freebsd_grants_base_sha256sum():
    """FreeBSD 14+ ship /sbin/sha256sum; coreutils installs gsha256sum, so
    the /usr/local/bin rule alone matched nothing (15.0 lab VM, 2026-12-22)."""
    assert sudo_allows("freebsd", ["/sbin/sha256sum", "-c", "-"])
    assert sudo_allows("freebsd", ["/sbin/sha256sum", "--", "/etc/master.passwd"])
    assert not matching_rules("freebsd", ["/sbin/sha256sum", "/etc/master.passwd"])


@pytest.mark.parametrize("family", ("debian", "rhel", "suse", "arch"))
def test_btrfs_filesystem_show_stays_a_sudoers_rule(family):
    assert sudo_allows(family, ["/usr/bin/btrfs", "filesystem", "show", "/"])
    assert not matching_rules(family, ["/usr/bin/btrfs", "device", "stats", "/"])


def test_the_agent_sends_subvolume_and_fwupdmgr_to_the_helper():
    grants = HELPER_RUN_GRANTS["Linux"]
    subcommands = HELPER_RUN_SUBCOMMANDS["Linux"]
    routed = agent_privileges._helper_run_words  # pylint: disable=protected-access
    seal = ["/usr/bin/btrfs", "subvolume", "snapshot", "-r", "/srv/b", f"{SEAL}/target"]
    assert routed(seal, grants, subcommands) == seal
    assert routed(["btrfs", "filesystem", "show", "/"], grants, subcommands) is None
    stats = ["/usr/sbin/btrfs", "device", "stats", "/"]
    assert routed(stats, grants, subcommands) == stats
    update = ["fwupdmgr", "update", DEVICE, "--assume-yes"]
    assert routed(update, grants, subcommands) == update


@POSIX
@pytest.mark.parametrize("argv", [
    ["fwupdmgr", "update", DEVICE, "--assume-yes"],
    ["btrfs", "subvolume", "create", "/sysmanage-swap"],
    ["/usr/sbin/btrfs", "subvolume", "create", "/var/sysmanage-swap"],
    ["btrfs", "device", "stats", "/"],
    ["btrfs", "device", "stats", "/srv/backups"],
    ["btrfs", "subvolume", "create", "/usr/sysmanage-swap"],
])  # fmt: skip
def test_firmware_and_swap_forms_run(run_part, argv):
    _path, words, _program = run_part["run_argv"](argv)
    assert words[1:] == argv[1:]


@pytest.fixture
def no_system(run_part, monkeypatch):
    """The test's tmp directory is on /tmp, itself a system tree: none here."""
    monkeypatch.setitem(run_part, "BTRFS_SYSTEM", ("/nonexistent-sysmanage",))
    return run_part


def _store(tmp_path):
    store = tmp_path / "store"
    (store / "web-0a1b2c3d").mkdir(parents=True)
    seal = tmp_path / "seals" / f"sysmanage-{RUN}"
    seal.mkdir(parents=True)
    return store, seal


def _close(words):
    for word in words:
        if word.startswith("/proc/self/fd/"):
            os.close(int(word.split("/")[4]))


@POSIX
@LINUX
def test_the_seal_runs_pinned(no_system, tmp_path):
    store, seal = _store(tmp_path)
    for source, name in ((store, "target"), (store / "web-0a1b2c3d", "web-0a1b2c3d")):
        argv = ["btrfs", "subvolume", "snapshot", "-r", str(source), f"{seal}/{name}"]
        _path, words, _program = no_system["run_argv"](argv)
        try:
            assert words[1:4] == ["subvolume", "snapshot", "-r"]
            src = int(words[4].rsplit("/", 1)[1])
            dst, leaf = words[5].split("/")[4], words[5].rsplit("/", 1)[1]
            assert leaf == name
            assert os.path.samestat(os.fstat(src), os.stat(source))
            assert os.path.samestat(os.fstat(int(dst)), os.stat(seal))
        finally:
            _close(words)


@POSIX
@LINUX
def test_prepares_subvolume_runs_pinned(no_system, tmp_path):
    store, _seal = _store(tmp_path)
    argv = ["btrfs", "subvolume", "create", f"{store}/db-0a1b2c3d-enc"]
    _path, words, _program = no_system["run_argv"](argv)
    try:
        assert words[-1].startswith("/proc/self/fd/")
        assert words[-1].endswith("/db-0a1b2c3d-enc")
    finally:
        _close(words)


@POSIX
@LINUX
def test_a_system_filesystem_by_any_path_is_refused(run_part, monkeypatch, tmp_path):
    """Each subvolume has its own device number: a path to the same one as
    a system tree is that tree, whatever it is called."""
    system = tmp_path / "root"
    (system / "usr").mkdir(parents=True)
    _source, seal = _store(tmp_path)
    monkeypatch.setitem(run_part, "BTRFS_SYSTEM", (str(system),))
    with pytest.raises(run_part["Refused"]) as caught:
        run_part["run_argv"](["btrfs", "subvolume", "snapshot", "-r", str(system / "usr"),
                              f"{seal}/target"])  # fmt: skip
    assert caught.value.code == "denied_path"


@POSIX
@LINUX
def test_the_real_root_and_usr_are_refused(run_part):
    for source in ("/", "/usr", "/etc"):
        with pytest.raises(run_part["Refused"]):
            run_part["run_argv"](["btrfs", "subvolume", "snapshot", "-r", source,
                                  f"{SEAL}/target"])  # fmt: skip


@POSIX
@LINUX
def test_snappers_old_roots_are_refused(no_system, monkeypatch, tmp_path):
    old = tmp_path / ".snapshots" / "5" / "snapshot"
    old.mkdir(parents=True)
    _store_dir, seal = _store(tmp_path)
    monkeypatch.setitem(no_system, "SNAPPER", str(tmp_path / ".snapshots"))
    with pytest.raises(no_system["Refused"]):
        no_system["run_argv"](["btrfs", "subvolume", "snapshot", "-r", str(old),
                               f"{seal}/target"])  # fmt: skip


@POSIX
@LINUX
def test_never_through_a_symlink(no_system, tmp_path):
    store, seal = _store(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(store)
    with pytest.raises(OSError):
        no_system["run_argv"](["btrfs", "subvolume", "snapshot", "-r", str(link),
                               f"{seal}/target"])  # fmt: skip
    seal_link = tmp_path / "seals" / f"sysmanage-{RUN.replace('0b8c', '1b8c')}"
    (tmp_path / "elsewhere").mkdir()
    seal_link.symlink_to(
        tmp_path / "elsewhere"
    )  # swapped in after the check: not followed
    with pytest.raises(OSError):
        no_system["run_argv"](["btrfs", "subvolume", "snapshot", "-r", str(store),
                               f"{seal_link}/target"])  # fmt: skip


@POSIX
@LINUX
def test_a_new_subvolume_through_a_symlinked_parent_into_etc_is_refused(
    no_system, tmp_path
):
    """The parent is opened following links, then its real path checked."""
    deeper = tmp_path / "deeper"
    deeper.mkdir()
    (deeper / "via").symlink_to("/etc")
    with pytest.raises((no_system["Refused"], OSError)):
        no_system["run_argv"](["btrfs", "subvolume", "create",
                               f"{deeper}/via/cron.d/x-0a1b2c3d"])  # fmt: skip
