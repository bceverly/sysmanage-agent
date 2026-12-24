# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A clone's VM as restate's data (server ROADMAP 27.2, C5).

restate 6.0.0.1 says ``vm_spec``: the storage host runs ``machine --target
vm`` (with the VM's name, a NEW MAC from the copies file and the operator's
network, memory and CPUs as job keys) in place of the build sheet, and reads
the VM from its ``vm`` object, ``virt_install`` list held to the one shape a
clone takes.  An older restate keeps the build sheet's line.
"""

# pylint: disable=protected-access,redefined-outer-name

import json
import logging

import pytest

from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import clone_vm_spec as spec
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  # pylint: disable=unused-import
    PID,
    RID,
    _sent,
    agent,
    ops,
)
from tests.test_backup_clone import (  # noqa: F401  # pylint: disable=unused-import
    CLONING,
    SHEET,
    _configure,
    _request,
    _result,
    cloning,
)

SPEC_FEATURES = dict(
    CLONING,
    version="6.0.0.1",
    vm_spec=True,
    job_keys=CLONING["job_keys"] + ["name", "memory", "cpus", "network", "mac"],
    job_command_keys={"machine": ["command", "snapshot", "target", "output", "name",
                                  "mac", "clones", "network", "memory", "cpus",
                                  "result", "progress", "report_group", "decrypt_with"]},
)  # fmt: skip
ARGV = [
    "virt-install", "--name", "web01-copy", "--machine", "q35", "--memory", "2048",
    "--vcpus", "1", "--cpu", "host-passthrough",
    "--disk", "size=12,bus=virtio,format=qcow2", "--disk", "size=3,bus=virtio,format=qcow2",
    "--network", "network=default,model=virtio,mac=52:54:00:12:ab:cd",
    "--boot", "uefi", "--graphics", "none", "--console", "pty,target_type=serial",
    "--osinfo", "detect=on,require=off",
]  # fmt: skip


def _machine(**over):
    """A machine description as restate 6.0.0.1 writes it, with its vm."""
    vm = {
        "name": "web01-copy", "arch": "x86_64", "machine": "q35", "emulated": False,
        "memory_mib": 2048, "cpus": 1, "original": {"memory_mib": 16384, "cpus": 8},
        "capped": False, "firmware": "uefi", "secure_boot": False,
        "os_variant": "ubuntu26.04", "graphics": "none", "installer": None,
        "virt_install": list(ARGV),
        "disks": [{"size_gib": 12, "bus": "virtio", "format": "qcow2"},
                  {"size_gib": 3, "bus": "virtio", "format": "qcow2"}],
        "networks": [{"network": "default", "model": "virtio",
                      "mac": "52:54:00:12:ab:cd"}],
    }  # fmt: skip
    vm.update(over)
    return json.dumps({"system": {"id": "ubuntu"}, "vm": vm}, indent=2)


def test_only_a_restate_that_says_vm_spec_gives_the_vm_as_data():
    assert spec.supported(SPEC_FEATURES)
    assert not spec.supported(CLONING)  # 3.5 - 5.x: the build sheet
    assert not spec.supported(dict(SPEC_FEATURES, vm_spec="yes"))
    no_mac = dict(SPEC_FEATURES, job_command_keys={"machine": ["snapshot", "target"]})
    assert not spec.supported(no_mac)
    # Without per-command keys, the job keys must have them.
    flat = {k: val for k, val in SPEC_FEATURES.items() if k != "job_command_keys"}
    assert spec.supported(flat)
    assert not spec.supported(dict(flat, job_keys=CLONING["job_keys"]))


def test_the_operators_choices_are_checked():
    good = {"network": "bridge:br0", "memory_mib": 2048, "cpus": 2}
    assert spec.check_choices(good) == good
    assert spec.check_choices(None) == {}
    for bad in ({"network": "br0;id"}, {"memory_mib": 100}, {"cpus": True},
                {"cpus": 0}, {"disk": 1}, "x"):  # fmt: skip
        with pytest.raises(v.PolicyError):
            spec.check_choices(bad)
    with pytest.raises(v.PolicyError):
        clone.check_request(_request(vm={"network": "-x"}), RID)


def test_with_vm_spec_the_first_job_is_restates_machine_description():
    request = clone.check_request(
        _request(vm={"network": "bridge:br0", "memory_mib": 2048, "cpus": 1}), RID
    )
    first, auto = clone.jobs(RID, PID, request, repository="/srv/r/h-1",
                             state_dir="/var/lib/sa", group="g", keys=["/k/0"],
                             trusted_key="/etc/restate/keys/t.asc", vm_spec=True)  # fmt: skip
    assert first["command"] == "machine" and first["target"] == "vm"
    assert first["snapshot"] == "/srv/r/h-1::20261128T030000Z"
    for job in (first, auto):
        assert job["name"] == "web01-copy" and job["mac"] == "new"
        assert job["network"] == ["bridge=br0"]
        assert job["memory"] == "2048" and job["cpus"] == "1"
        assert job["clones"] == clone.paths(RID)["clones"]
        contract.render_job(job)
    # restate's machine job takes no trusted_key; the seed's job does.
    assert "trusted_key" not in first and auto["trusted_key"] == [
        "/etc/restate/keys/t.asc"
    ]
    assert first["decrypt_with"] == ["/k/0"]
    # Without the operator's choices restate's own share stands.
    plain, _auto = clone.jobs(RID, PID, clone.check_request(_request(), RID),
                              repository="/r", state_dir="/s", group="g", keys=[],
                              trusted_key=None, vm_spec=True)  # fmt: skip
    assert {"network", "memory", "cpus"}.isdisjoint(plain)
    # An older restate: the build sheet, as before.
    sheet, auto = clone.jobs(RID, PID, request, repository="/r", state_dir="/s",
                             group="g", keys=[], trusted_key="/t", vm_spec=False)  # fmt: skip
    assert sheet["command"] == "buildsheet" and "mac" not in auto


def test_the_vm_comes_from_restates_data_when_it_is_a_description():
    shape, why = clone.vm_shape_or_why(_machine())
    assert why is None
    assert shape["spec"] == spec.FROM_SPEC
    assert {
        k: shape[k] for k in ("memory_mib", "vcpus", "disks_gib", "machine", "uefi")
    } == {
        "memory_mib": 2048,
        "vcpus": 1,
        "disks_gib": [12, 3],
        "machine": "q35",
        "uefi": True,
    }
    assert shape["virt_install"] == ARGV
    assert shape["networks"] == [{"network": "default", "model": "virtio",
                                  "mac": "52:54:00:12:ab:cd"}]  # fmt: skip
    assert shape["original"] == {"memory_mib": 16384, "cpus": 8}
    assert shape["os_variant"] == "ubuntu26.04" and shape["capped"] is False
    # The build sheet's line still works for an older restate.
    assert clone.vm_shape(SHEET)["spec"] == spec.FROM_SHEET


@pytest.mark.parametrize("over", [
    {"virt_install": ARGV + ["--cdrom", "/x.iso"]},
    {"virt_install": ARGV + ["--location", "/x.iso"]},
    {"virt_install": ARGV + ["--noreboot"]},
    {"virt_install": ARGV + ["--wait", "10"]},
    {"virt_install": ARGV + ["--extra-args", "init=/bin/sh"]},
    {"virt_install": ["sh", "-c", "id"]},
    {"virt_install": [a.replace("size=12,", "size=12,path=/etc/shadow,") for a in ARGV]},
    {"virt_install": [a.replace("network=default", "network=default;x") for a in ARGV]},
    {"virt_install": ARGV + ["--name", "twice"]},
    {"virt_install": "virt-install --name x"},
    {"memory_mib": "2048"},
    {"cpus": 0},
    {"disks": []},
    {"disks": [{"size_gib": True}]},
    {"networks": [{"network": "a", "bridge": "b"}]},
    {"networks": [{"network": "default", "mac": "zz"}]},
    {"machine": "isapc"},
    {"firmware": "coreboot"},
])  # fmt: skip
def test_a_vm_outside_the_shape_a_clone_takes_is_refused(over):
    shape, why = clone.vm_shape_or_why(_machine(**over))
    assert shape is None and why


def test_a_description_without_a_vm_is_refused():
    assert clone.vm_shape_or_why('{"system": {}}') == (
        None,
        "the machine description has no vm",
    )
    assert clone.vm_shape_or_why("{not json")[0] is None
    assert clone.vm_shape_or_why("")[0] is None


def _stop_watchers(ops):
    """Stop the run's own job watcher: these tests call ``_finish`` themselves.

    Left running, the watcher can finish the same job too on a slow runner,
    and the clone result is sent twice (CI, 3.16.1.39, 2026-12-24)."""
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_a_vm_spec_clone_runs_machine_then_the_seed_and_reports_the_data(
    cloning, monkeypatch, tmp_path, caplog
):
    ops = cloning
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: SPEC_FEATURES)
    )
    await _configure(ops)
    caplog.set_level(logging.INFO)
    answer = await ops.backup_run(_request(vm={"memory_mib": 2048, "cpus": 1}))
    _stop_watchers(ops)
    assert answer.get("status") == "started", answer
    assert "machine description (vm_spec)" in caplog.text
    first = ops.written[contract.job_path(PID, clone.SHEET_ACTION)][0]
    assert "command = machine" in first and "mac = new" in first
    assert "memory = 2048" in first and "name = web01-copy" in first
    (tmp_path / "backup").mkdir(exist_ok=True)
    with open(clone.output_path(ops.state_dir, PID, clone.SHEET_ACTION), "w",
              encoding="utf-8") as handle:  # fmt: skip
        handle.write(_machine())
    _result(ops, clone.SHEET_ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    assert ops._load("inflight.json")[RID]["action"] == clone.ACTION
    with open(clone.output_path(ops.state_dir, PID, clone.ACTION), "w",
              encoding="utf-8") as handle:  # fmt: skip
        handle.write("#cloud-config\nautoinstall:\n  version: 1\n")
    _result(ops, clone.ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    (report,) = _sent(ops.agent, "backup_result")
    vm = report["result"]["clone"]["vm"]
    assert report["status"] == "ok" and vm["spec"] == "vm_spec"
    assert vm["virt_install"] == ARGV and vm["disks_gib"] == [12, 3]
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_a_refused_description_fails_the_clone_with_restates_reason(
    cloning, monkeypatch, tmp_path
):
    ops = cloning
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: SPEC_FEATURES)
    )
    await _configure(ops)
    await ops.backup_run(_request())
    _stop_watchers(ops)
    (tmp_path / "backup").mkdir(exist_ok=True)
    with open(clone.output_path(ops.state_dir, PID, clone.SHEET_ACTION), "w",
              encoding="utf-8") as handle:  # fmt: skip
        handle.write(_machine(virt_install=ARGV + ["--cdrom", "/x.iso"]))
    _result(ops, clone.SHEET_ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "clone" and report["status"] == "failed"
    assert "--cdrom" in report["result"]["message"]
    assert ops.fake.ran("rm", "-f", "--", clone.paths(RID)["grant"])
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_an_older_restate_logs_that_the_build_sheet_sizes_the_vm(cloning, caplog):
    ops = cloning
    await _configure(ops)
    caplog.set_level(logging.INFO)
    await ops.backup_run(_request())
    assert "has no vm_spec" in caplog.text
    first = ops.written[contract.job_path(PID, clone.SHEET_ACTION)][0]
    assert "command = buildsheet" in first
    for task in list(ops._tasks):
        task.cancel()
