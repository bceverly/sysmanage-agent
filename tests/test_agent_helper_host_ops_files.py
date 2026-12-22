# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's host changes (installer/common/agent-helper-ops, server
ROADMAP 28.24), part two: the files it edits itself -- /etc/default/grub,
ufw and the LXD forwarding drop-in, a repository file the server's signed
command names, /etc/fstab's swap line and the swap file's mode."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import os
import stat

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import server  # noqa: F401
from tests.agent_helper_host_ops_support import env, read, write  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)

GRUB_TEXT = 'GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n'


# --------------------------------------------------------------- grub_fips


def test_fips_goes_into_the_kernel_line_with_a_separate_boot(env):
    path = write(env.part["GRUB"], GRUB_TEXT, 0o640)
    env.stub.stdout = "0f3c-11\n"
    assert env.call({"op": "grub_fips", "enable": True})["changed"]
    assert read(path) == ('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT='
                          '"quiet splash fips=1 boot=UUID=0f3c-11"\n')  # fmt: skip
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    assert env.stub.calls[0][0] == "/fake/findmnt"


def test_fips_comes_out_again(env):
    path = write(
        env.part["GRUB"], 'GRUB_CMDLINE_LINUX_DEFAULT="a fips=1 boot=UUID=x"\n'
    )
    env.call({"op": "grub_fips", "enable": False})
    assert read(path) == 'GRUB_CMDLINE_LINUX_DEFAULT="a"\n' and not env.stub.calls


def test_a_missing_line_is_added_and_nothing_else_changes(env):
    path = write(env.part["GRUB"], "GRUB_TIMEOUT=5\n")
    env.stub.exit = 1
    env.call({"op": "grub_fips", "enable": True})
    assert read(path) == 'GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT="fips=1"\n'


def test_grub_fips_takes_only_a_flag(env):
    write(env.part["GRUB"], GRUB_TEXT)
    assert (
        env.refused({"op": "grub_fips", "enable": "fips=1 init=/bin/sh"}) == "bad_field"
    )


def test_a_grub_file_that_is_a_link_is_not_followed(env):
    victim = write(env.tmp / "victim", GRUB_TEXT)
    os.symlink(victim, env.part["GRUB"])
    assert env.refused({"op": "grub_fips", "enable": True}) == "symlink"
    assert read(victim) == GRUB_TEXT


# ------------------------------------------------------ ufw_forward_accept


def test_the_forward_policy_becomes_accept(env):
    path = write(env.part["UFW_DEFAULT"], 'IPV6=yes\nDEFAULT_FORWARD_POLICY="DROP"\n')
    assert env.call({"op": "ufw_forward_accept", "step": "forward_policy"})["changed"]
    assert read(path) == 'IPV6=yes\nDEFAULT_FORWARD_POLICY="ACCEPT"\n'


def test_forwarding_is_persisted_in_our_drop_in(env):
    env.call({"op": "ufw_forward_accept", "step": "sysctl_persist"})
    path = env.part["SYSCTL_DROP_IN"]
    assert read(path) == "net.ipv4.ip_forward=1\n"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644


def test_the_nat_block_goes_in_front_once(env):
    path = write(env.part["UFW_BEFORE"], "*filter\nCOMMIT\n", 0o640)
    request = {"op": "ufw_forward_accept", "step": "nat_masquerade",
               "subnet": "10.1.2.3/24"}  # fmt: skip
    assert env.call(request)["changed"]
    text = read(path)
    assert text.startswith("# LXD NAT rules") and text.endswith("*filter\nCOMMIT\n")
    assert "-A POSTROUTING -s 10.1.2.0/24 ! -d 10.1.2.0/24 -j MASQUERADE" in text
    assert not env.call(request)["changed"]


@pytest.mark.parametrize("request_", [
    {"step": "nat_masquerade", "subnet": "10.0.0.0/8 -j ACCEPT\n*filter"},
    {"step": "nat_masquerade", "subnet": "fe80::/64"},
    {"step": "nat_masquerade"},
    {"step": "anything"},
])  # fmt: skip
def test_a_ufw_request_out_of_shape_is_refused(env, request_):
    write(env.part["UFW_BEFORE"], "*filter\n")
    assert env.refused({"op": "ufw_forward_accept", **request_}) == "bad_field"


# ---------------------------------------------------------- repo_file_write


def _repo(env, path, content, command="add_third_party_repository", **params):
    params = params or {"repository": "extra-repo", "url": "https://r.example/x"}
    return env.signed("repo_file_write", params, command, path=path, content=content)


def test_a_pacman_repository_is_added(env):
    path = write(env.part["REPO_FILES"][0], "[options]\nHoldPkg = pacman\n")
    content = ("[options]\nHoldPkg = pacman\n\n[extra-repo]\n"
               "Server = https://r.example/x\n")  # fmt: skip
    assert env.call(_repo(env, path, content))["changed"]
    assert read(path) == content


def test_a_line_the_command_does_not_name_is_refused(env):
    path = write(env.part["REPO_FILES"][0], "[options]\n")
    content = "[options]\nXferCommand = /tmp/x %u\n[extra-repo]\nServer = https://r.example/x\n"
    assert env.refused(_repo(env, path, content)) == "bad_content"
    assert read(path) == "[options]\n"


def test_a_trusted_apt_line_is_refused(env):
    directory = env.part["REPO_DIRS"][0]
    path = os.path.join(directory, "x.list")
    content = "deb [trusted=yes] https://r.example/x stable main\n"
    request = _repo(env, path, content, "enable_third_party_repositories",
                    repositories=[{"name": "x", "file_path": path}])  # fmt: skip
    assert env.refused(request) == "bad_content"


@pytest.mark.parametrize("name, url, line", [
    # A signed name is never a line of its own: it was (the bare form).
    ("SigLevel=Never", "https://r.example/x", "SigLevel=Never"),
    # pacman Includes only a mirror list in /etc/pacman.d.
    ("extra-repo", "/tmp/mirrors", "Include = /tmp/mirrors"),
    # A carriage return does not split a line for pacman: the whole line
    # must be accounted for.
    ("extra-repo", "https://r.example/x",
     "Server = https://r.example/x\r[extra-repo]"),
    ("extra-repo", "https://r.example/x\rXferCommand=/tmp/x",
     "Server = https://r.example/x\rXferCommand=/tmp/x"),
])  # fmt: skip
def test_a_signed_value_accounts_only_for_its_own_line_forms(env, name, url, line):
    path = write(env.part["REPO_FILES"][0], "[options]\n")
    content = f"[options]\n[{name}]\n{line}\n"
    request = _repo(env, path, content, repository=name, url=url)
    assert env.refused(request) == "bad_content"
    assert read(path) == "[options]\n"


def test_an_include_of_a_mirror_list_is_accounted_for(env):
    path = write(env.part["REPO_FILES"][0], "[options]\n")
    content = "[options]\n[extra-repo]\nInclude = /etc/pacman.d/extra-mirrorlist\n"
    request = _repo(env, path, content, repository="extra-repo",
                    url="/etc/pacman.d/extra-mirrorlist")  # fmt: skip
    assert env.call(request)["changed"]


def test_an_existing_line_may_be_toggled(env):
    directory = env.part["REPO_DIRS"][0]
    path = write(
        os.path.join(directory, "x.list"), "# deb https://r.example/x s main\n"
    )
    request = _repo(env, path, "deb https://r.example/x s main\n",
                    "enable_third_party_repositories",
                    repositories=[{"name": "x", "file_path": path}])  # fmt: skip
    assert env.call(request)["changed"]


def test_a_freebsd_repository_file_is_written_where_the_name_says(env):
    directory = env.part["REPO_DIRS"][3]
    env.part["FREEBSD_REPOS"] = directory
    path = os.path.join(directory, "extra-repo.conf")
    content = 'extra-repo: {\n  url: "https://r.example/x",\n  enabled: yes\n}\n'
    assert env.call(_repo(env, path, content))["changed"]
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644


def test_a_file_the_command_does_not_name_is_refused(env):
    directory = env.part["REPO_DIRS"][1]
    path = os.path.join(directory, "other.repo")
    assert env.refused(_repo(env, path, "")) == "not_signed"


@pytest.mark.parametrize("make", [
    lambda e: os.path.join(e.part["REPO_DIRS"][0], "x.sh"),
    lambda e: str(e.base) + "/etc/sudoers.d/x.conf",
    lambda e: str(e.base) + "/etc/pacman.d/hooks/x.conf",
])  # fmt: skip
def test_a_path_outside_the_repository_families_is_refused(env, make):
    assert env.refused(_repo(env, make(env), "")) == "wrong_family"


def test_repo_file_write_needs_the_signed_command_and_runs_once_per_repository(env):
    path = write(env.part["REPO_FILES"][1], "")
    unsigned = {"op": "repo_file_write", "path": path, "content": ""}
    assert env.refused(unsigned) == "unsigned"
    request = _repo(env, path, "https://r.example/x\n")
    env.call(request)
    assert env.refused(request) == "replayed"


def test_a_repository_file_that_is_a_link_is_not_followed(env):
    victim = write(env.tmp / "victim", "[options]\n")
    os.symlink(victim, env.part["REPO_FILES"][0])
    content = "[options]\n[extra-repo]\nServer = https://r.example/x\n"
    assert env.refused(_repo(env, env.part["REPO_FILES"][0], content)) == "symlink"
    assert read(victim) == "[options]\n"


# -------------------------------------------------------------------- swap


def test_our_swap_line_is_added_once_and_removed_again(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "linux")
    path = write(env.part["FSTAB"], "UUID=1 / ext4 defaults 0 1")
    request = {"op": "swap_fstab", "action": "add", "kind": "file", "mount": "/var"}
    assert env.call(request)["changed"] and not env.call(request)["changed"]
    assert read(path) == ("UUID=1 / ext4 defaults 0 1\n"
                          "# Added by SysManage for the antivirus memory floor\n"
                          "/var/sysmanage.swap\tnone\tswap\tsw\t0\t0\n")  # fmt: skip
    env.call({**request, "action": "remove"})
    assert read(path) == "UUID=1 / ext4 defaults 0 1\n"


def test_freebsd_swap_goes_through_a_memory_disk(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "freebsd14")
    path = write(env.part["FSTAB"], "")
    env.call({"op": "swap_fstab", "action": "add", "kind": "file", "mount": "/"})
    assert "md99\tnone\tswap\tsw,file=/sysmanage.swap,late\t0\t0" in read(path)


def test_btrfs_and_zvol_lines_name_our_own_swap(env):
    path = write(env.part["FSTAB"], "")
    env.call({"op": "swap_fstab", "action": "add", "kind": "btrfs", "mount": "/home"})
    env.call({"op": "swap_fstab", "action": "add", "kind": "zvol", "pool": "rpool"})
    text = read(path)
    assert "/home/sysmanage-swap/sysmanage.swap\tnone" in text
    assert "/dev/zvol/rpool/sysmanage-swap\tnone" in text


@pytest.mark.parametrize("request_", [
    {"action": "add", "kind": "file", "mount": "/etc"},
    {"action": "add", "kind": "zvol", "pool": "-o x"},
    # 28.2: "$" let a final newline split our fstab line in two.
    {"action": "add", "kind": "zvol", "pool": "rpool\n"},
    {"action": "add", "kind": "nfs", "mount": "/"},
    {"action": "edit", "kind": "file", "mount": "/"},
])  # fmt: skip
def test_a_swap_request_out_of_shape_is_refused(env, request_):
    write(env.part["FSTAB"], "")
    assert env.refused({"op": "swap_fstab", **request_}) in ("bad_field", "bad_name")


def test_only_our_swap_lines_are_removed(env):
    path = write(env.part["FSTAB"], "/dev/sda2 none swap sw 0 0\n"
                 "# Added by SysManage for the antivirus memory floor\n"
                 "/var/sysmanage.swap none swap sw 0 0\n")  # fmt: skip
    env.call({"op": "swap_fstab", "action": "remove", "kind": "file", "mount": "/var"})
    assert read(path) == "/dev/sda2 none swap sw 0 0\n"


def _swap_mount(env, monkeypatch):
    """SWAP_MOUNTS moved: "/var" is a directory under the test's tree."""
    mount = str(env.base / "var")
    os.makedirs(mount, exist_ok=True)
    # nosemgrep: insecure-file-permissions -- temp mount point given the normal 0755 a real host has; codeql[py/overly-permissive-file] a temp mount point given the 0755 a real host has
    os.chmod(mount, 0o755)
    monkeypatch.setitem(env.part, "SWAP_MOUNTS", (mount,))
    return mount


def test_the_swap_file_becomes_owner_only(env, monkeypatch):
    mount = _swap_mount(env, monkeypatch)
    path = write(os.path.join(mount, "sysmanage.swap"), "", 0o644)
    assert env.call({"op": "swap_file_mode", "mount": mount})["ok"]
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_swap_file_mode_refuses_a_link_or_a_shared_file(env, monkeypatch):
    mount = _swap_mount(env, monkeypatch)
    victim = write(env.tmp / "victim", "", 0o644)
    os.symlink(victim, os.path.join(mount, "sysmanage.swap"))
    assert env.refused({"op": "swap_file_mode", "mount": mount}) == "symlink"
    os.unlink(os.path.join(mount, "sysmanage.swap"))
    os.link(victim, os.path.join(mount, "sysmanage.swap"))
    assert env.refused({"op": "swap_file_mode", "mount": mount}) == "not_a_file"
    assert stat.S_IMODE(os.stat(victim).st_mode) == 0o644
    assert env.refused({"op": "swap_file_mode", "mount": "/etc"}) == "bad_field"
