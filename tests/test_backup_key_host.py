# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The tenant's key host (server ROADMAP 28.5): what it holds is checked
without opening a secret key, the storage host grants its one read, and the
read decrypts with the tenant's key installed there."""

# pylint: disable=protected-access,redefined-outer-name

import base64
import hashlib
import os
import stat
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import key_host, key_host_mixin
from src.sysmanage_agent.backup import proxy_access
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import transfer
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
    _result,
    cloning,
)
from tests.test_backup_transfer import _configure

GRANT_RUN = "5d2e0000-0000-4000-8000-0000000000cc"
URL = f"https://nas.lab:8443/v1/kh-{GRANT_RUN}"
TOKEN = "rsp_" + "k" * 43
PQ_PUB = "restate-public-key 1\nkem ML-KEM-1024+X448\nid 00112233aabbccdd\nkey AAAA\n"
READING = dict(
    CLONING,
    job_keys=CLONING["job_keys"] + ["restore_root", "check_first", "dry_run", "path",
                                    "read_all", "repository_token_file",
                                    "repository_pin_sha256", "allow_unverified"],
    job_commands=CLONING["job_commands"] + ["restore", "list", "check"],
    remote=True,
)  # fmt: skip


def _openpgp_v4() -> tuple:
    """An armored v4 public key packet and its fingerprint."""
    body = bytes([4]) + b"\x00\x00\x00\x00" + bytes([22]) + b"\x01" * 40
    packet = bytes([0x99]) + len(body).to_bytes(2, "big") + body  # old format, tag 6
    armored = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"
               + base64.b64encode(packet).decode() + "\n=abcd\n"
               "-----END PGP PUBLIC KEY BLOCK-----\n")  # fmt: skip
    digest = (
        hashlib.sha1(  # nosec B324  # nosemgrep: insecure-hash-algorithm-sha1  # the OpenPGP v4 fingerprint definition, in a test
            b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False
        )
        .hexdigest()
        .upper()
    )
    return armored, digest


def _fs(files, dir_mode=0o755, dir_uid=0):
    """listdir / lstat / read over a fake key directory."""

    def lstat(path):
        if path == key_host.KEY_DIR:
            if files is None:
                raise FileNotFoundError(path)
            return SimpleNamespace(st_mode=stat.S_IFDIR | dir_mode, st_uid=dir_uid)
        name = os.path.basename(path)
        mode, uid, _text = files[name]
        return SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=uid)

    def read(path):
        name = os.path.basename(path)
        assert not key_host._stem(name, key_host.SECRET_SUFFIXES), "a secret was read"
        return files[name][2]

    return {"listdir": lambda _d: list(files or {}), "lstat": lstat, "read": read}


def test_nothing_installed_is_missing():
    assert key_host.inspect(**_fs(None))["state"] == key_host.MISSING


def test_a_post_quantum_key_is_named_by_its_id_and_its_secret_never_read():
    found = key_host.inspect(
        **_fs({"t.sec": (0o600, 0, None), "t.pub": (0o644, 0, PQ_PUB)})
    )
    assert found["state"] == key_host.INSTALLED
    assert found["key_ids"] == ["00112233AABBCCDD"] and found["kinds"] == [
        "post-quantum"
    ]
    assert found["secrets"] == [os.path.join(key_host.KEY_DIR, "t.sec")]


def test_an_openpgp_key_is_named_by_its_fingerprint():
    armored, digest = _openpgp_v4()
    assert key_host.openpgp_fingerprint(armored) == digest
    found = key_host.inspect(**_fs({"t.secret.asc": (0o600, 0, None),
                                    "t.public.asc": (0o644, 0, armored)}))  # fmt: skip
    assert found["key_ids"] == [digest] and found["kinds"] == ["openpgp"]


@pytest.mark.parametrize("files, dir_mode", [
    ({"t.sec": (0o640, 0, None), "t.pub": (0o644, 0, PQ_PUB)}, 0o755),  # group reads it
    ({"t.sec": (0o600, 1000, None), "t.pub": (0o644, 0, PQ_PUB)}, 0o755),  # not root's
    ({"t.sec": (0o600, 0, None), "t.pub": (0o666, 0, PQ_PUB)}, 0o755),  # replaceable
    ({"t.sec": (0o600, 0, None), "t.pub": (0o644, 0, PQ_PUB)}, 0o777),  # open directory
])  # fmt: skip
def test_a_key_anyone_else_could_read_or_replace_is_unsafe(files, dir_mode):
    found = key_host.inspect(**_fs(files, dir_mode))
    assert found["state"] == key_host.UNSAFE and found["problems"]


def test_a_secret_without_its_public_half_cannot_be_matched():
    found = key_host.inspect(**_fs({"t.sec": (0o600, 0, None)}))
    assert found["state"] == key_host.INSTALLED and found["key_ids"] == []
    assert "public half" in found["problems"][0]


def test_the_check_report_never_names_a_secret_file(monkeypatch):
    monkeypatch.setattr(contract, "reads_remote", bool)
    found = key_host.inspect(
        **_fs({"t.sec": (0o600, 0, None), "t.pub": (0o644, 0, PQ_PUB)})
    )
    report = key_host.check_result(READING, found)
    assert "secrets" not in report and set(report["abilities"]) == set(key_host.OPS)
    assert key_host.check_result({}, found)["abilities"] == []


def test_the_grant_is_read_only_once_and_names_the_snapshot_only_when_given():
    request = key_host.check_grant({"token_sha256": "c" * 64, "snapshot": "20261220T010000Z"},
                                   GRANT_RUN)  # fmt: skip
    text = key_host.render_grant("/srv/backup/web", request, GRANT_RUN, True)
    assert "operations = read" in text and "once = true" in text
    assert "snapshot = 20261220T010000Z" in text and "max_sessions = 2" in text
    whole = key_host.check_grant({"token_sha256": "c" * 64}, GRANT_RUN)
    whole_text = key_host.render_grant("/srv/backup/web", whole, GRANT_RUN, False)
    # A whole-repository check opens more than one session: no ``once``.
    assert "snapshot =" not in whole_text and "once =" not in whole_text
    with pytest.raises(v.PolicyError):
        key_host.check_grant({"token_sha256": "nope"}, GRANT_RUN)
    assert contract.grants_key_host(CLONING) and not contract.grants_key_host({})
    assert contract.KEY_HOST_GRANT in contract.storage_abilities(CLONING)


def _read_params(**over):
    params = {"run_id": RID, "policy_id": PID, "action": "key_host", "op": "restore",
              "snapshot": "20261220T010000Z", "grant_run_id": GRANT_RUN,
              "proxy": {"url": URL, "pin_sha256": "a" * 64}, "token": TOKEN,
              "include": ["/etc/nginx"], "dry_run": False, "in_place": False}  # fmt: skip
    params.update(over)
    return params


@pytest.mark.parametrize("over", [
    {"op": "rm"}, {"token": "x"}, {"proxy": {"url": "https://nas.lab:8443/v1/xfer-1"}},
    {"snapshot": "../x"}, {"packages": True}, {"needs_key": "yes"},
])  # fmt: skip
def test_the_read_request_is_checked(over):
    with pytest.raises(v.PolicyError):
        key_host.check_request(_read_params(**over), RID)


def test_each_op_builds_its_job_through_the_proxy():
    secrets_ = ["/etc/restate/tenant-key/t.sec"]
    for op, command in (("restore", "restore"), ("list", "list"),
                        ("verify", "check"), ("drill", "restore")):  # fmt: skip
        params = _read_params(op=op, path="/etc")
        request = key_host.check_request(params, RID)
        job = key_host.job(request, params, state_dir="/var/lib/sm", group="sm",
                           decrypt_with=secrets_)  # fmt: skip
        assert job["command"] == command and job["decrypt_with"] == secrets_
        assert job["repository_token_file"] == transfer.paths(RID)["token"]
        if op == "drill":
            assert job["dry_run"] is True and "include" not in job
        if op == "restore":
            assert job["restore_root"].endswith(RID)  # this host's staging


@pytest.fixture
def keyed(cloning, monkeypatch):
    found = key_host.inspect(
        **_fs({"t.sec": (0o600, 0, None), "t.pub": (0o644, 0, PQ_PUB)})
    )
    monkeypatch.setattr(key_host, "inspect", lambda: found)
    monkeypatch.setattr(contract, "reads_remote", lambda features: True)
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: READING))
    made = []
    real = os.makedirs

    def makedirs(path, mode=0o777, exist_ok=False):
        if "/restore/" in str(path):  # the staging dir: recorded only
            made.append(path)
            return
        real(path, mode=mode, exist_ok=exist_ok)

    monkeypatch.setattr(key_host_mixin.os, "makedirs", makedirs)
    cloning.made_dirs = made
    return cloning


@pytest.mark.asyncio
async def test_the_check_reports_at_once(keyed):
    answer = await keyed.backup_run({"run_id": RID, "policy_id": PID,
                                     "action": "key_host_check"})  # fmt: skip
    assert answer["status"] == "started"
    (report,) = _sent(keyed.agent, "backup_result")
    assert report["result"]["state"] == "installed"
    assert report["result"]["key_ids"] == ["00112233AABBCCDD"]


@pytest.mark.asyncio
async def test_the_storage_host_writes_the_key_host_grant(keyed):
    await _configure(keyed)
    answer = await keyed.backup_run({"run_id": RID, "policy_id": PID,
                                     "action": "key_host_grant", "token_sha256": "c" * 64})  # fmt: skip
    assert answer["status"] == "started", answer
    assert proxy_access.grant_path(f"kh-{RID}") in keyed.written
    grant_less = await keyed.backup_run({"run_id": RID, "policy_id": "9" * 8 + PID[8:],
                                         "action": "key_host_grant"})  # fmt: skip
    assert grant_less["reason"] == "not_configured"


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_watchers")
async def test_the_key_host_reads_with_the_tenant_key_and_cleans_up(keyed):
    ops = keyed
    answer = await ops.backup_run(_read_params())
    assert answer.get("status") == "started", answer
    assert ops.written[transfer.paths(RID)["token"]] == (TOKEN, "600")
    job = ops.written[contract.job_path(PID, "restore")][0]
    assert "/etc/restate/tenant-key/t.sec" in job
    assert ops.made_dirs and ops.made_dirs[-1].endswith(RID)  # the staging dir
    record = ops._load("inflight.json")[RID]
    assert not record.get("key_files")  # the tenant's key is never removed
    for task in list(ops._tasks):
        task.cancel()
    _result(ops, "restore")
    await ops._finish(RID, record, 0)
    assert ops.fake.ran("rm", "-rf", "--", transfer.work_dir(RID))
    assert RID not in ops._load("key_host_runs.json")
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_no_key_or_another_hosts_in_place_restore_is_refused(keyed, monkeypatch):
    refused = await keyed.backup_run(_read_params(in_place=True))
    assert refused["reason"] == "invalid_request"
    monkeypatch.setattr(key_host, "inspect", lambda: {"state": "missing", "problems": [],
                                                      "secrets": [], "key_ids": []})  # fmt: skip
    assert (await keyed.backup_run(_read_params()))["reason"] == "key_missing"
