# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Recovery at scale, the agent's halves (server ROADMAP 27.2).

* one host's snapshot restored onto another enrolled host: the storage
  host's grant for that one restore, and the restoring host's whole-host
  restore ``as`` its own name, read through the proxy;
* a rebuild on other hardware (``target: metal``): a seed with no build
  sheet, and with the host's own identity a one-time re-enroll code;
* a restore drill's probes, run on the sandbox copy.
"""

# pylint: disable=protected-access,redefined-outer-name

import asyncio
import hashlib
import json

import pytest

from src.sysmanage_agent.backup import agent_trust
from src.sysmanage_agent.backup import clone
from src.sysmanage_agent.backup import drill_probe
from src.sysmanage_agent.backup import job_builder
from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import transfer
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  # pylint: disable=unused-import
    PID,
    RID,
    STORAGE_TARGET,
    _sent,
    agent,
    ops,
)
from tests.test_backup_clone import (  # noqa: F401  # pylint: disable=unused-import
    CLONING,
    _request,
    _result,
    cloning,
)

TID = "9a000000-0000-4000-8000-0000000000d1"


async def _configure(ops):
    """A storage policy on a restate-proxy target (the only kind, 28.10)."""
    proxy = {"target_id": TID, "enabled": True, "grants": [], "clients": []}
    answer = await ops.backup_configure({
        "policy_id": PID, "role": "storage",
        "target": {**STORAGE_TARGET, "proxy": proxy},
        "jobs": {"prune": {"keep_last": 3}},
    })  # fmt: skip
    assert answer.get("success"), answer


GRANT_RUN = "5d2e0000-0000-4000-8000-0000000000bb"
XFER_URL = f"https://nas.lab:8443/v1/xfer-{GRANT_RUN}"
TOKEN = "rsp_" + "t" * 43
RESTORING = dict(
    CLONING,
    job_keys=CLONING["job_keys"] + ["as", "packages", "restore_root", "check_first",
                                    "repository_token_file", "repository_pin_sha256"],
    commands=["capture", "restore"],
    remote=True,
)  # fmt: skip


def _transfer(**over):
    params = {
        "run_id": RID, "policy_id": PID, "action": "transfer",
        "snapshot": "20261128T030000Z", "grant_run_id": GRANT_RUN,
        "proxy": {"url": XFER_URL, "pin_sha256": "a" * 64}, "token": TOKEN,
        "as": "web02", "packages": True,
    }  # fmt: skip
    params.update(over)
    return params


def test_the_restoring_request_is_checked():
    request = transfer.check_request(_transfer(), RID)
    assert request["as"] == "web02" and request["packages"] is True
    for bad in ({"proxy": {"url": "https://nas.lab:8443/v1/someone-else"}},
                {"token": "short"}, {"as": "Web 02"}, {"packages": "yes"},
                # nosemgrep: detected-pgp-private-key-block -- an armor header alone as test input (no key material), proving it is refused
                {"trusted_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----"},
                {"snapshot": "../x"}):  # fmt: skip
        with pytest.raises(v.PolicyError):
            transfer.check_request(_transfer(**bad), RID)


def test_the_restore_is_the_whole_snapshot_as_this_host():
    request = transfer.check_request(_transfer(trusted_key=None), RID)
    job = transfer.job(request, policy_id=PID, state_dir="/var/lib/sysmanage-agent",
                       group="sysmanage-agent", keys=["/k/1.asc"])  # fmt: skip
    assert job["command"] == "restore" and job["restore_root"] == "/"
    assert job["as"] == "web02" and job["repository"] == XFER_URL
    assert job["repository_token_file"] == transfer.paths(RID)["token"]
    assert job["exclude"][0] == "/var/lib/sysmanage-agent"
    assert "/etc/netplan" in job["exclude"]  # never the source's address
    assert job["decrypt_with"] == ["/k/1.asc"] and job["packages"] is True
    assert "include" not in job  # the whole host
    assert TOKEN not in contract.render_job(job)


def _job(features=None, system="Linux", **over):
    request = transfer.check_request(_transfer(trusted_key=None, **over), RID)
    return transfer.job(request, policy_id=PID, state_dir="/var/lib/sysmanage-agent",
                        group="sysmanage-agent", keys=[], features=features,
                        system=system)  # fmt: skip


KEEPS = {"job_keys": ["as", "keep_network"]}
# Every transfer leaves out the agent's state and its trust configuration.
STATE_AND_TRUST = ["/var/lib/sysmanage-agent", *agent_trust.UNIX_PATHS]


def test_keep_network_defaults_on_and_is_checked():
    assert transfer.check_request(_transfer(), RID)["keep_network"] is True
    assert transfer.check_request(_transfer(keep_network=False), RID)[
        "keep_network"] is False  # fmt: skip
    with pytest.raises(v.PolicyError):
        transfer.check_request(_transfer(keep_network="no"), RID)


def test_a_restate_with_keep_network_keeps_this_hosts_network_itself():
    job = _job(KEEPS)
    assert job["keep_network"] is True
    # cloud-init's settings are not in restate's list: left out by name.
    assert job["exclude"] == [*STATE_AND_TRUST, "/etc/cloud/cloud.cfg.d"]
    assert "keep_network = true" in contract.render_job(job)


def test_an_older_restate_or_a_bsd_leaves_the_network_out_by_name():
    for job in (_job({"job_keys": ["as"]}), _job(KEEPS, system="FreeBSD")):
        assert "keep_network" not in job
        assert job["exclude"] == [*STATE_AND_TRUST, *transfer.NETWORK_CONFIG]


def test_unchecked_the_snapshots_network_settings_come_back():
    for features in (KEEPS, {"job_keys": ["as"]}):
        job = _job(features, keep_network=False)
        assert "keep_network" not in job
        assert job["exclude"] == STATE_AND_TRUST


def test_keep_network_is_this_systems_only():
    assert contract.keeps_network(KEEPS, "Linux")
    assert contract.keeps_network(KEEPS, "Darwin")
    assert not contract.keeps_network(KEEPS, "OpenBSD")
    assert not contract.keeps_network({"job_keys": ["as"]}, "Linux")
    assert not contract.keeps_network(None, "Linux")


def test_the_storage_grant_is_one_restore_of_one_snapshot():
    request = transfer.check_grant(
        {"snapshot": "20261128T030000Z", "token_sha256": "b" * 64, "hours": 2}, RID
    )
    assert request["client"] == f"xfer-{RID}"
    grant = transfer.render_grant("/srv/r/h-1", request, RID, True)
    for line in (
        "operations = read",
        "snapshot = 20261128T030000Z",
        "once = true",
        "token_sha256 = " + "b" * 64,
        f"label = sysmanage-agent transfer {RID}",
    ):
        assert line in grant  # fmt: skip
    with pytest.raises(v.PolicyError):
        transfer.check_grant({"snapshot": "20261128T030000Z", "token_sha256": "x"}, RID)
    assert transfer.grant_unsupported(CLONING) is None
    assert transfer.grant_unsupported(dict(CLONING, grant_keys=["repository"]))


def test_a_restate_without_as_cannot_restore_another_hosts_snapshot():
    assert transfer.unsupported({"job_keys": ["command"]})


@pytest.mark.asyncio
async def test_the_storage_host_writes_the_grant_and_reports_at_once(cloning):
    ops = cloning
    await _configure(ops)
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID,
                                   "action": "transfer_grant",
                                   "snapshot": "20261128T030000Z",
                                   "token_sha256": "c" * 64})  # fmt: skip
    assert answer["status"] == "started", answer
    grant = ops.written[proxy_access.grant_path(f"xfer-{RID}")][0]
    assert "token_sha256 = " + "c" * 64 in grant
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "transfer_grant" and report["status"] == "ok"


@pytest.mark.asyncio
async def test_a_grant_needs_this_storage_policy(cloning):
    answer = await cloning.backup_run({"run_id": RID, "policy_id": PID,
                                       "action": "transfer_grant"})  # fmt: skip
    assert answer["reason"] == "not_configured"


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_watchers")
async def test_the_restoring_host_runs_the_restore_and_cleans_up(cloning, monkeypatch):
    ops = cloning
    monkeypatch.setattr(contract, "reads_remote", lambda features: True)
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: RESTORING))
    answer = await ops.backup_run(_transfer())
    assert answer.get("status") == "started", answer
    files = transfer.paths(RID)
    assert ops.written[files["token"]] == (TOKEN, "600")
    job = ops.written[contract.job_path(PID, "transfer")][0]
    assert "as = web02" in job and "restore_root = /" in job
    record = ops._load("inflight.json")[RID]
    assert record["action"] == "transfer" and record.get("remote") is True
    for task in list(ops._tasks):
        task.cancel()  # its own watch would report it too
    _result(ops, "transfer")
    await ops._finish(RID, record, 0)
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "transfer" and report["status"] == "ok"
    assert ops.fake.ran("rm", "-rf", "--", transfer.work_dir(RID))
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_an_old_restate_refuses_the_restore(cloning):
    assert (await cloning.backup_run(_transfer()))["reason"] == "tool_outdated"


# --- a rebuild on other hardware ---------------------------------------------


def _metal(**over):
    params = _request(target="metal", mac="00:1b:21:aa:bb:cc", name="web01")
    params.update(over)
    return params


def test_a_rebuild_takes_a_machines_mac_and_keeps_the_identity_only_on_metal():
    keep = _metal(identity="keep", enroll={"reenroll_code": "R" * 43})
    request = clone.check_request(keep, RID)
    assert request["target"] == "metal" and request["identity"] == "keep"
    boot = clone.first_boot(
        dict(request, server={"url": "https://sm", "verify_ssl": True})
    )
    assert "reenroll_code" in boot and "auto_approve" not in boot
    _sheet, auto = clone.jobs(RID, PID, request, repository="/r", state_dir="/s",
                              group="g", keys=[], trusted_key=None)  # fmt: skip
    assert auto["target"] == "metal" and "clones" not in auto  # restored as itself
    for bad in (_metal(mac="01:00:5e:00:00:01"),  # multicast
                _request(identity="keep", enroll={"reenroll_code": "R" * 43}),
                _metal(identity="keep"),  # no code
                _metal(enroll={"reenroll_code": "R" * 43,
                               "auto_approve_token": "0f0e0000-0000-4000-8000-000000000001"}),
                _metal(target="cloud")):  # fmt: skip
        with pytest.raises(v.PolicyError):
            clone.check_request(bad, RID)
    fresh = clone.check_request(_metal(), RID)
    assert "clones" in clone.jobs(RID, PID, fresh, repository="/r", state_dir="/s",
                                  group="g", keys=[], trusted_key=None)[1]  # fmt: skip


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_watchers")
async def test_a_metal_clone_runs_the_seed_alone(cloning, tmp_path):
    ops = cloning
    await _configure(ops)
    answer = await ops.backup_run(_metal())
    assert answer.get("status") == "started", answer
    assert ops._load("inflight.json")[RID]["action"] == clone.ACTION
    for task in list(ops._tasks):
        task.cancel()  # its own watch would report it too
    (tmp_path / "backup").mkdir(exist_ok=True)
    with open(clone.output_path(ops.state_dir, PID, clone.ACTION), "w",
              encoding="utf-8") as handle:  # fmt: skip
        handle.write("#cloud-config\nautoinstall:\n  version: 1\n")
    _result(ops, clone.ACTION)
    await ops._finish(RID, ops._load("inflight.json")[RID], 0)
    (report,) = _sent(ops.agent, "backup_result")
    assert report["status"] == "ok"
    assert report["result"]["clone"]["target"] == "metal"
    assert report["result"]["clone"]["vm"] is None
    for task in list(ops._tasks):
        task.cancel()


# --- restore drill probes ------------------------------------------------------


def test_probes_are_checked():
    assert drill_probe.check({"probes": [{"kind": "port", "port": 22}]}) == [
        {"kind": "port", "port": 22}
    ]
    for bad in ({"kind": "port", "port": True}, {"kind": "service", "unit": "a;b"},
                {"kind": "file", "path": "relative"}, {"kind": "exec", "cmd": "id"}):  # fmt: skip
        with pytest.raises(v.PolicyError):
            drill_probe.check({"probes": [bad]})


@pytest.mark.asyncio
async def test_probes_look_and_report(tmp_path, monkeypatch):
    # A systemd copy, whatever OS runs the test.
    monkeypatch.setattr(
        drill_probe.service_manager, "status_argv", lambda unit: ("systemd", [])
    )
    target = tmp_path / "hostname"
    target.write_bytes(b"web01\n")  # bytes: Windows text mode writes \r\n
    ran = []

    async def run(argv):
        ran.append(argv)
        return (0, "active\n", "") if "is-active" in argv else (1, "", "denied")

    found = await drill_probe.run_probes([
        {"kind": "service", "unit": "ssh.service"}, {"kind": "port", "port": 1},
        {"kind": "file", "path": str(target)},
        {"kind": "file", "path": str(tmp_path / "missing")},
    ], run, lambda argv: ["sudo", "-n"] + argv)  # fmt: skip
    assert found[0]["ok"] is True and found[0]["state"] == "active"
    assert found[1]["ok"] is False
    assert found[2]["sha256"] == hashlib.sha256(b"web01\n").hexdigest()
    assert found[3]["sha256"] is None and found[3]["error"]


@pytest.mark.asyncio
async def test_a_service_probe_on_an_openrc_copy(monkeypatch):
    """Not systemd: the copy's own service manager answers (28.16 D14)."""
    monkeypatch.setattr(drill_probe.bsd_service_control, "bsd_system", lambda: None)
    monkeypatch.setattr(
        drill_probe.service_manager,
        "status_argv",
        lambda unit: ("openrc", ["rc-service", unit, "status"]),
    )
    ran = []

    async def run(argv):
        ran.append(argv)
        return 0, " * status: started\n", ""

    found = await drill_probe.run_probes(
        [{"kind": "service", "unit": "sshd"}], run, lambda argv: argv
    )
    assert ran == [["rc-service", "sshd", "status"]]
    assert found[0]["ok"] is True and found[0]["state"] == "active"


@pytest.mark.asyncio
async def test_a_service_probe_refuses_an_option_for_a_name(monkeypatch):
    monkeypatch.setattr(drill_probe.bsd_service_control, "bsd_system", lambda: None)
    monkeypatch.setattr(
        drill_probe.service_manager, "status_argv", lambda unit: ("sc", ["sc", unit])
    )

    async def run(_argv):
        raise AssertionError("not run")

    found = await drill_probe.run_probes(
        [{"kind": "service", "unit": "-h"}], run, lambda argv: argv
    )
    assert found[0]["ok"] is False


@pytest.mark.asyncio
async def test_a_port_probe_that_times_out_says_so(monkeypatch):
    async def hang(*_args):
        raise asyncio.TimeoutError()

    monkeypatch.setattr(drill_probe.asyncio, "open_connection", hang)
    # pylint: disable-next=protected-access
    found = await drill_probe._port({"kind": "port", "port": 22})
    assert found["ok"] is False and found["error"] == "timeout"


@pytest.mark.asyncio
async def test_a_drill_probe_needs_no_policy_and_no_restate(ops, monkeypatch):
    monkeypatch.setattr(BackupOperations, "_unusable", lambda self: {"success": False})
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID,
                                   "action": "drill_probe",
                                   "probes": [{"kind": "port", "port": 1}]})  # fmt: skip
    assert answer["status"] == "started"
    for task in list(ops._tasks):
        await task
    (report,) = _sent(ops.agent, "backup_result")
    assert report["action"] == "drill_probe"
    assert json.dumps(report["result"]["probes"][0]["port"]) == "1"
    assert job_builder.RESTORE_ACTION == "restore"


def test_a_transfer_never_puts_back_the_agents_trust_configuration():
    """28.2: a whole-snapshot restore leaves the agent's settings, pins,
    sudo rules and the helper's rules and programs as they are."""
    job = _job(KEEPS, keep_network=False)
    for path in (
        "/etc/sysmanage-agent.yaml",
        "/etc/sysmanage-agent",
        "/etc/sudoers.d/sysmanage-agent",
        "/usr/local/etc/sudoers.d/sysmanage-agent",
        "/etc/sysmanage-agent-helper.json",
        "/usr/local/etc/sysmanage-agent-helper.json",
        "/usr/pkg/etc/sysmanage-agent-helper.json",
        "/var/lib/sysmanage-agent-helper",
        "/usr/sbin/sysmanage-agent-helper",
        "/usr/local/sbin/sysmanage-agent-helper-plan",
    ):
        assert path in job["exclude"], path
