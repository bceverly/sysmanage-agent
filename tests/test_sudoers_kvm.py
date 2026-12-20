# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A packaged Linux agent can run the KVM plans (child hosts, clones, KVM
enable): the virtualization engine runs their shell logic as the agent and
puts ``sudo -n`` on each root command, so every Linux sudoers must grant
those commands by name -- and never ``sh``, which would be arbitrary root.
curl, mv and install are not granted any more (server ROADMAP 28.24): the
plans run them as steps of their own, which the root helper runs exactly as
signed (test_sudoers_narrowed.py).  The engine's own test pins the same tool
list (test_virtualization_engine_sudo.py)."""

import os
import re
import tempfile
from pathlib import Path

import pytest

from tests.agent_helper_support import load_helper

INSTALLER = Path(__file__).resolve().parent.parent / "installer"
LINUX = ("ubuntu", "centos", "opensuse", "alpine")
# No xz, gunzip, bunzip2 or mkdir (28.3, 2026-12-20): the first three read
# any file as root (``xz -c /etc/shadow``) and the KVM plans unpack images as
# the agent; mkdir with any arguments made a world-writable directory
# anywhere, so a plan's mkdir is a top-level step the helper runs as signed.
BASE_TOOLS = ("test", "sha256sum")
GONE = ("xz", "gunzip", "bunzip2", "mkdir")
# The virtualization grant's (28.3, Bryan's decision 2026-12-20): in no base
# file, only in the drop-in the root helper puts in place on a host the
# server made a virtualization host (test_virtualization_grant.py).
VIRT_TOOLS = ("virt-install", "virsh", "qemu-img", "genisoimage", "mkisofs",
              "xorrisofs", "xorriso", "usermod")  # fmt: skip


def _grants(distro):
    text = (INSTALLER / distro / "sysmanage-agent.sudoers").read_text(encoding="utf-8")
    text = text.replace("\\\n", " ")
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _virtualization_grant():
    helper = load_helper(Path(tempfile.mkdtemp(prefix="kvm-grant-")) / "h")
    helper.TRUSTED_UID = os.getuid()
    plan = helper.load_part("plan")
    return " ".join(
        line for line in plan["VIRTUALIZATION_SUDOERS"].splitlines()
        if not line.startswith("#")
    )  # fmt: skip


@pytest.mark.parametrize("distro", LINUX)
def test_every_kvm_tool_is_granted_by_name(distro):
    granted = " ".join(_grants(distro))
    for tool in BASE_TOOLS:
        assert re.search(rf"/{re.escape(tool)}(?=[\s,]|$)", granted), (distro, tool)
    for tool in GONE + VIRT_TOOLS:
        assert not re.search(rf"/{re.escape(tool)}(?=[\s,]|$)", granted), (distro, tool)
    grant = _virtualization_grant()
    for tool in VIRT_TOOLS:
        assert re.search(rf"/{re.escape(tool)}(?=[\s,]|$)", grant), tool


@pytest.mark.parametrize("distro", LINUX)
def test_rm_is_not_granted(distro):
    """No bare rm (server ROADMAP 28.24): a plan's argv ``sudo rm`` step goes
    through the root helper's plan_remove; an ``sudo -n rm`` inside a
    plan's shell script cannot, and must become an argv step."""
    granted = " ".join(_grants(distro))
    assert not re.search(r"/rm(?=[\s,]|$)", granted), distro


@pytest.mark.parametrize("distro", LINUX)
def test_kvm_modules_and_groups_are_exact_forms(distro):
    granted = " ".join(_grants(distro))
    for form in ("modprobe kvm_intel nested\\=1", "modprobe kvm_amd nested\\=1",
                 "modprobe -r kvm_intel", "modprobe -r kvm_amd", "modprobe -r kvm,"):  # fmt: skip
        assert form in granted, (distro, form)
    assert not re.search(r"/modprobe \*|/modprobe,|/usermod", granted)
    grant = _virtualization_grant()
    for form in ("usermod -aG libvirt sysmanage-agent", "usermod -aG kvm sysmanage-agent",
                 "usermod -aG lxd sysmanage-agent"):  # fmt: skip
        assert form in grant, form
    assert not re.search(r"/usermod \*|/usermod,|/usermod$", grant)


@pytest.mark.parametrize("distro", LINUX)
def test_no_shell_is_ever_granted(distro):
    for line in _grants(distro):
        if "NOPASSWD" in line or "Cmnd_Alias" in line:
            assert not re.search(r"/(?:ba|da|z|k)?sh(?=[\s,]|$)", line), line


@pytest.mark.parametrize("distro", LINUX + ("arch",))
def test_drill_firewall_is_the_helper_only_never_nft(distro):
    """A restore drill's allow-list (27.2) is written by the root-owned
    helper, which checks its arguments: no nft grant is added for it (the
    Alpine file's older ``nft *`` belongs to the firewall feature)."""
    granted = " ".join(_grants(distro))
    assert "/usr/sbin/sysmanage-drill-firewall apply *" in granted
    assert "/usr/sbin/sysmanage-drill-firewall add *" in granted
    assert "/usr/sbin/sysmanage-drill-firewall remove *" in granted
    if distro != "alpine":
        # The one nft grant is the firewall report's exact read (28.16).
        granted = granted.replace("/usr/sbin/nft list ruleset", "")
        assert not re.search(r"/nft(?=[\s,]|$)", granted)
