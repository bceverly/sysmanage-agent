# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Clone a snapshot to a VM, the storage host's half (server ROADMAP 27.2).

The storage host writes a grant for one restore of one snapshot, runs the
build sheet (the VM's size) and then the autoinstall seed, and reports both
once as the ``clone`` run.  The copy gets an identity of its own (one copy,
by its new MAC, restored with --as) and enrolls as a NEW host.
"""

# pylint: disable=protected-access,redefined-outer-name

import subprocess
import json
from datetime import datetime, timezone

import pytest

from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  # pylint: disable=unused-import
    PID,
    RID,
    STORAGE_TARGET,
    _sent,
    agent,
    ops,
)

CLONING = {
    "version": "3.5.0.2",
    "job_keys": ["command", "repository", "result", "progress", "report_group",
                 "snapshot", "keep_last", "trusted_key", "decrypt_with", "output",
                 "target", "clones", "first_boot", "image_from", "image_token_file",
                 "record", "whole_packs"],
    "job_commands": ["capture", "prune", "buildsheet", "autoinstall", "machine"],
    "grant_keys": ["repository", "operations", "token_sha256", "expires", "label",
                   "max_sessions", "snapshot", "once"],
    "image_from": True,
}  # fmt: skip
URL = f"https://nas.lab:8443/v1/clone-{RID}"
SHEET = """Create the virtual machine
    virt-install --name web01 \\
        --machine q35 \\
        --memory 4096 --vcpus 2 --cpu host-passthrough \\
        --disk size=12,bus=virtio,format=qcow2 \\
        --disk size=3,bus=virtio,format=qcow2 \\
        --network network=default,model=virtio \\
        --boot uefi \\
        --graphics none --console pty,target_type=serial \\
        --cdrom INSTALLER.iso

The original had 16 GiB of memory and 8 CPUs; raise --memory and --vcpus
"""


def _request(**over):
    params = {
        "run_id": RID, "policy_id": PID, "action": "clone",
        "snapshot": "20261128T030000Z", "name": "web01-copy",
        "mac": "52:54:00:12:ab:cd", "proxy": {"url": URL, "pin_sha256": "a" * 64},
        "server": {"url": "https://sysmanage.lab", "verify_ssl": True},
        "enroll": {"enrollment_token": "smenr_" + "x" * 30,
                   "auto_approve_token": "0f0e0000-0000-4000-8000-000000000001"},
    }  # fmt: skip
    params.update(over)
    return params


def test_only_a_restate_with_every_piece_can_clone():
    assert contract.clone_ready(CLONING) and clone.unsupported(CLONING) is None
    assert "clone_vm" in contract.storage_abilities(CLONING)
    for missing in ("image_from", "grant_keys", "job_commands"):
        older = {k: val for k, val in CLONING.items() if k != missing}
        assert not contract.clone_ready(older) and clone.unsupported(older)
        assert "clone_vm" not in contract.storage_abilities(older)


def test_the_request_is_checked_before_anything_is_written():
    checked = clone.check_request(_request(), RID)
    assert checked["name"] == "web01-copy" and checked["hours"] == clone.DEFAULT_HOURS
    for bad in (
        {"name": "Web 01"}, {"name": "-x"}, {"mac": "aa:bb:cc:dd:ee:ff"},
        {"snapshot": "../etc"}, {"hours": 25}, {"hours": True},
        # The installer reads as this run's client and no other.
        {"proxy": {"url": "https://nas.lab:8443/v1/someone-else"}},
        {"proxy": {"url": URL, "capture": True}},
        {"server": {"url": "file:///etc/shadow"}},
        {"enroll": {"enrollment_token": "short"}},
        {"enroll": {"enrollment_token": "smenr_" + "x" * 30}},  # no auto-approve
    ):  # fmt: skip
        with pytest.raises(v.PolicyError):
            clone.check_request(_request(**bad), RID)


@pytest.mark.parametrize("bad", [
    {"name": "web01-copy\n"},
    {"mac": "52:54:00:12:ab:cd\n"},
    {"server": {"url": "https://sysmanage.lab\n"}},
    {"enroll": {"enrollment_token": "smenr_" + "x" * 30 + "\n",
                "auto_approve_token": "0f0e0000-0000-4000-8000-000000000001"}},
])  # fmt: skip
def test_a_trailing_newline_never_reaches_the_csv_or_the_first_boot(bad):
    # 28.2: "$" matched before a final newline, so these reached clones.csv
    # (a second row) and the first-boot script's heredoc.
    with pytest.raises(v.PolicyError):
        clone.check_request(_request(**bad), RID)


def test_the_first_boot_escapes_what_it_quotes():
    # pylint: disable-next=protected-access
    assert clone._yaml_str('a"b\\c\nSYSMANAGE_CLONE_EOF') == (
        '"a\\"b\\\\c\\nSYSMANAGE_CLONE_EOF"'
    )


def test_the_grant_is_one_restore_of_one_snapshot_for_hours():
    text = clone.render_grant("/srv/r/h-1", "20261128T030000Z", "f" * 64, RID,
                              "2026-11-29T06:00:00Z", True)  # fmt: skip
    lines = dict(line.split(" = ", 1) for line in text.splitlines() if " = " in line)
    assert lines["operations"] == "read" and lines["once"] == "true"
    assert lines["snapshot"] == "20261128T030000Z" and lines["max_sessions"] == "2"
    assert lines["expires"] == "2026-11-29T06:00:00Z"
    assert proxy_access.grant_label(text) == clone.label(RID)
    assert "max_sessions" not in clone.render_grant(
        "/r", "s", "f" * 64, RID, "x", False
    )


def test_the_first_boot_enrolls_a_new_host_and_never_the_sources():
    script = clone.first_boot(clone.check_request(_request(), RID))
    assert script.startswith("#!/bin/sh\n")
    assert "rm -f /var/lib/sysmanage-agent/agent.db" in script
    assert 'enrollment_token: "smenr_' in script
    assert 'token: "0f0e0000-0000-4000-8000-000000000001"' in script
    assert 'url: "https://sysmanage.lab"' in script and "verify_ssl: true" in script
    assert script.index("rm -f") < script.index("systemctl restart sysmanage-agent")
    csv = clone.clones_csv(clone.check_request(_request(), RID))
    assert csv.splitlines() == ["name,mac,serial,address,gateway,dns",
                                "web01-copy,52:54:00:12:ab:cd,,,,"]  # fmt: skip


def test_the_first_boot_refreshes_apt_before_installing_the_agent(tmp_path):
    """autoupd-lab3 drill, 2026-12-03: the restored PPA source was never
    fetched, so a bare install found no sysmanage-agent and the copy never
    enrolled."""
    script = clone.first_boot(clone.check_request(_request(), RID))
    assert script.index("apt-get update") < script.index(
        "apt-get install -y sysmanage-agent"
    )
    assert "for try in 1 2 3" in script
    path = tmp_path / "fb.sh"
    path.write_text(script)
    assert subprocess.run(["sh", "-n", str(path)], check=False).returncode == 0


def test_the_jobs_read_the_snapshot_where_it_is_and_seed_from_the_proxy():
    request = clone.check_request(_request(), RID)
    sheet, auto = clone.jobs(RID, PID, request, repository="/srv/r/h-1",
                             state_dir="/var/lib/sa", group="g", keys=["/k/0"],
                             trusted_key="/etc/restate/keys/t.asc")  # fmt: skip
    ref = "/srv/r/h-1::20261128T030000Z"
    assert sheet["command"] == "buildsheet" and sheet["snapshot"] == ref
    assert sheet["target"] == "vm" and sheet["decrypt_with"] == ["/k/0"]
    assert auto["command"] == "autoinstall" and auto["snapshot"] == ref
    assert auto["image_from"] == URL and auto["image_decrypt_with"] == "/k/0"
    assert auto["clones"].startswith(clone.work_dir(RID))
    assert auto["first_boot"] == [clone.paths(RID)["first_boot"]]
    assert auto["image_pin_sha256"] == [proxy_access.pin_base64("a" * 64)]
    assert auto["trusted_key"] == ["/etc/restate/keys/t.asc"]
    assert auto["output"].endswith(".clone.seed.yaml")
    for job in (sheet, auto):
        contract.render_job(job)  # one line per value


def test_the_vm_comes_from_the_build_sheets_virt_install_line():
    assert clone.vm_shape(SHEET) == {"memory_mib": 4096, "vcpus": 2, "disks_gib": [12, 3],
                                     "machine": "q35", "uefi": True, "spec": "sheet"}  # fmt: skip
    assert clone.vm_shape("no machine here") is None


def test_expired_clone_grants_are_swept_and_no_one_elses():
    now = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
    files = {
        "clone-a.conf": clone.render_grant("/r", "s", "f" * 64, "a", "2026-11-29T11:00:00Z", True),
        "clone-b.conf": clone.render_grant("/r", "s", "f" * 64, "b", "2026-11-29T13:00:00Z", True),
        "clone-c.conf": "label = sysmanage-agent target x\nexpires = 2020-01-01T00:00:00Z\n",
        "web01.conf": "label = sysmanage-agent target x\n",
    }  # fmt: skip
    stale = clone.expired_grants(lambda d: list(files),
                                 lambda p: files[p.rsplit("/", 1)[1]], now)  # fmt: skip
    assert stale == [proxy_access.grant_path("clone-a")]


@pytest.fixture
def cloning(ops, monkeypatch):
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: CLONING))
    ops.agent.config = type("C", (), {
        "get_server_config": lambda self: {"url": "https://sm.lab", "verify_ssl": True},
        "get": lambda self, key, default=None: default,
    })()  # fmt: skip
    written = {}

    async def install(content, dest, mode="644"):
        written[dest] = (content, mode)

    monkeypatch.setattr(ops, "_install_root_file", install)
    ops.written = written
    return ops


async def _configure(ops):
    # A storage target on restate-proxy, the only kind there is (28.10).
    proxy = {"target_id": "9a000000-0000-4000-8000-0000000000d1",
             "enabled": True, "grants": [], "clients": []}  # fmt: skip
    answer = await ops.backup_configure({
        "policy_id": PID, "role": "storage",
        "target": dict(STORAGE_TARGET, proxy=proxy),
        "jobs": {"prune": {"keep_last": 3}}})  # fmt: skip
    assert answer.get("success"), answer


def _result(ops, action):
    with open(job_builder.result_path(ops.state_dir, PID, action), "w",
              encoding="utf-8") as handle:  # fmt: skip
        json.dump({"schema": 1, "exit": 0, "status": "ok"}, handle)


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_watchers")
async def test_a_clone_runs_the_sheet_then_the_seed_and_reports_once(cloning, tmp_path):
    ops = cloning
    await _configure(ops)
    answer = await ops.backup_run(_request())
    assert answer.get("status") == "started", answer
    files = clone.paths(RID)
    assert ops.written[files["token"]][1] == "600"
    assert ops.written[files["first_boot"]][1] == "600"
    # codeql[py/incomplete-url-substring-sanitization] a test assertion on text the code produced, not a URL check
    assert "https://sm.lab" in ops.written[files["first_boot"]][0]  # its own server
    grant = ops.written[files["grant"]][0]
    token = ops.written[files["token"]][0]
    assert f"token_sha256 = {proxy_access.token_sha256(token)}" in grant
    assert token not in grant
    assert ops._load("inflight.json")[RID]["action"] == clone.SHEET_ACTION
    # The sheet ends: the seed's job starts, and nothing is reported yet.
    sheet_out = clone.output_path(ops.state_dir, PID, clone.SHEET_ACTION)
    (tmp_path / "backup").mkdir(exist_ok=True)
    with open(sheet_out, "w", encoding="utf-8") as handle:
        handle.write(SHEET)
    _result(ops, clone.SHEET_ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    assert ops._load("inflight.json")[RID]["action"] == clone.ACTION
    assert not _sent(ops.agent, "backup_result")
    with open(clone.output_path(ops.state_dir, PID, clone.ACTION), "w",
              encoding="utf-8") as handle:  # fmt: skip
        handle.write("#cloud-config\nautoinstall:\n  version: 1\n")
    _result(ops, clone.ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "clone" and report["status"] == "ok"
    assert report["result"]["clone"]["vm"]["disks_gib"] == [12, 3]
    assert report["result"]["clone"]["seed"].startswith("#cloud-config")
    assert report["result"]["clone"]["server_url"] == "https://sm.lab"  # the seed's
    # This run's files go; the grant stays for the installer.
    assert ops.fake.ran("rm", "-rf", "--", clone.work_dir(RID))
    assert not ops.fake.ran("rm", "-f", "--", files["grant"])
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_watchers")
async def test_a_failed_sheet_reports_the_clone_failed_and_drops_the_grant(cloning):
    ops = cloning
    await _configure(ops)
    await ops.backup_run(_request())
    ops.fake.exit_status = "1"
    await ops._finish(RID, ops._load("inflight.json")[RID], 1)
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "clone" and report["status"] != "ok"
    assert ops.fake.ran("rm", "-f", "--", clone.paths(RID)["grant"])
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_a_clone_needs_a_storage_policy_and_a_new_enough_restate(
    cloning, monkeypatch
):
    ops = cloning
    assert (await ops.backup_run(_request()))["reason"] == "not_configured"
    await _configure(ops)
    bad = await ops.backup_run(_request(mac="nope"))
    assert bad["success"] is False and bad["reason"] == "invalid_request"
    monkeypatch.setattr(BackupOperations, "_features",
                        staticmethod(lambda: dict(CLONING, image_from=False)))  # fmt: skip
    assert (await ops.backup_run(_request()))["reason"] == "tool_outdated"
