# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.5: the child-host list carries each VM's MAC addresses, the
server's proof before it links a VM to an approved host."""

import json
import subprocess  # nosec B404
import shutil

import pytest

from src.sysmanage_agent.communication import child_host_desktop as chd
from src.sysmanage_agent.communication import child_host_macs as macs
from src.sysmanage_agent.communication import child_host_reporter as chr_


def test_kvm_and_bhyve_rows_get_their_macs():
    stdout = (
        "===LXD===\n[]\n"
        "===KVM===\n Id   Name   State\n----\n 1    web1   running\n -    db1    shut off\n"
        "===KVM_MACS===\nweb1 52:54:00:aa:bb:01\nweb1 52:54:00:aa:bb:02\n"
        "db1 52:54:00:aa:bb:03\nbogus not-a-mac\n"
        "===BHYVE===\nNAME DATASTORE LOADER CPU MEMORY VNC AUTO STATE\n"
        "fbsd1 default uefi 1 1G - No Running (12)\n"
        "===BHYVE_MACS===\nfbsd1 58:9C:FC:00:11:22\n"
        "===VMM===\n===WSL===\n"
    )
    rows = {r["child_name"]: r for r in chr_._parse_listing_stdout(stdout)}
    assert rows["web1"]["mac_addresses"] == ["52:54:00:aa:bb:01", "52:54:00:aa:bb:02"]
    assert rows["db1"]["mac_addresses"] == ["52:54:00:aa:bb:03"]
    assert rows["fbsd1"]["mac_addresses"] == ["58:9c:fc:00:11:22"]


def test_lxd_rows_take_volatile_and_live_hwaddr():
    item = {
        "name": "c1",
        "status": "Running",
        "config": {"volatile.eth0.hwaddr": "00:16:3e:aa:bb:cc", "image.os": "x"},
        "state": {
            "network": {
                "eth0": {"hwaddr": "00:16:3e:aa:bb:cc"},
                "eth1": {"hwaddr": "00:16:3e:dd:ee:ff"},
                "lo": {"hwaddr": ""},
            }
        },
    }
    rows = chr_._parse_lxd(json.dumps([item]))
    assert rows[0]["mac_addresses"] == ["00:16:3e:aa:bb:cc", "00:16:3e:dd:ee:ff"]


def test_vmm_and_wsl_rows_carry_no_mac():
    stdout = (
        "===VMM===\n   ID   PID VCPUS  MAXMEM  CURMEM     TTY        OWNER    STATE   NAME\n"
        "    1 12345     1    1.0G    1.0G   ttyp0         root  running   obsd1\n"
        "===WSL===\n  NAME      STATE           VERSION\n* Ubuntu    Running         2\n"
    )
    for row in chr_._parse_listing_stdout(stdout):
        assert "mac_addresses" not in row


def test_virtualbox_long_listing_gives_macs():
    long_listing = (
        "Name:                        dev box\n"
        "Groups:                      /\n"
        "NIC 1:                       MAC: 080027AABBCC, Attachment: NAT\n"
        "Name: 'share', Host path: '/Users/x' (machine mapping), writable\n"
        "NIC 2:                       disabled\n"
        "Name:                        old\n"
        "NIC 1:                       MAC: 080027112233, Attachment: Bridged\n"
    )
    rows = chd.parse_vbox('"dev box" {1}\n"old" {2}\n', '"dev box" {1}\n', long_listing)
    by_name = {r["child_name"]: r for r in rows}
    assert by_name["dev box"]["mac_addresses"] == ["080027aabbcc"]
    assert by_name["old"]["mac_addresses"] == ["080027112233"]
    # The old two-argument form still works (no MACs).
    assert "mac_addresses" not in chd.parse_vbox('"a" {1}\n', "")[0]


def test_parse_name_macs_bounds_and_filters():
    text = "\n".join(f"vm 52:54:00:00:00:{i:02x}" for i in range(40))
    assert len(macs.parse_name_macs(text)["vm"]) == macs.MAX_MACS
    assert not macs.parse_name_macs("vm nope\nvm 1 2\n")


def test_the_listing_shell_has_both_mac_sections():
    shell = chr_._listing_shell()
    assert "===KVM_MACS===" in shell and "===BHYVE_MACS===" in shell
    assert "virsh list --all --name" in shell and "virsh domiflist" in shell


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_the_mac_shell_sections_run_cleanly_without_hypervisors():
    """With no virsh and no /vm the sections print only their headers."""
    script = macs.KVM_MACS_SHELL.format(
        virsh_names="virsh list --all --name", virsh_iflist="virsh domiflist"
    ) + macs.BHYVE_MACS_SHELL.replace("/vm/*/*.conf", "/nonexistent-sm/*/*.conf")
    done = subprocess.run(  # nosec B603 B607
        [
            "sh",
            "-c",
            "PATH=/nonexistent-sm\n" + script.replace("basename", "/usr/bin/basename"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0
    assert done.stdout.split() == ["===KVM_MACS===", "===BHYVE_MACS==="]


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_the_bhyve_section_reads_vm_bhyve_configs(tmp_path):
    vm_dir = tmp_path / "vm"
    (vm_dir / "fbsd1").mkdir(parents=True)
    (vm_dir / "fbsd1" / "fbsd1.conf").write_text(
        'loader="uefi"\nnetwork0_type="virtio-net"\nnetwork0_mac="58:9c:fc:0a:0b:0c"\n'
        "network1_mac=58:9c:fc:0a:0b:0d\n"
    )
    (vm_dir / "fbsd1" / "other.conf").write_text('network0_mac="58:9c:fc:ff:ff:ff"\n')
    script = macs.BHYVE_MACS_SHELL.replace("/vm/", f"{vm_dir}/")
    done = subprocess.run(  # nosec B603 B607
        ["sh", "-c", script], capture_output=True, text=True, check=False
    )
    found = macs.parse_name_macs(done.stdout.split("===BHYVE_MACS===", 1)[1])
    assert found == {"fbsd1": ["58:9c:fc:0a:0b:0c", "58:9c:fc:0a:0b:0d"]}
