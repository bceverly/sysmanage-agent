# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate-proxy (server ROADMAP 25.5): the host's own tokens, read jobs
through the proxy, and the storage host's grants and audit."""

# pylint: disable=protected-access,redefined-outer-name,unused-import

import base64
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import proxy_mixin
from src.sysmanage_agent.backup import repository_choice
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup.job_validation import PolicyError
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401
    FEATURES,
    PID,
    RID,
    STORAGE_TARGET,
    _host_policy,
    agent,
    ops,
)

TID = "9a000000-0000-4000-8000-0000000000d1"
HOST = "5e000000-0000-4000-8000-0000000000b2"
URL = f"https://nas.example.lan:8443/v1/{HOST}"
HASH = "a" * 64
# Reads and captures through the proxy: since 28.10 the only way a host
# reaches its repository, so a restate that only reads cannot back up.
REMOTE = {
    **FEATURES,
    "remote_repository": True,
    "remote_capture": True,
    "job_keys": sorted(set(FEATURES["job_keys"]) | {
        "repository_token_file", "repository_ca_file", "repository_pin_sha256"
    }),
}  # fmt: skip


def _cert(days: int) -> bytes:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "proxy")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now - timedelta(days=400))
        .not_valid_after(now + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def remote(ops, monkeypatch, tmp_path):
    """A restate that reads through the proxy, and the token, CA and grant
    directories somewhere the test can see."""
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: REMOTE))
    for name in ("TOKEN_DIR", "CA_DIR", "GRANTS_DIR"):
        path = tmp_path / name.lower()
        path.mkdir()
        monkeypatch.setattr(access, name, str(path))
    installed = {}
    real = ops._install_root_file

    async def install(content, dest, mode="644"):
        installed[dest] = (content, mode)
        await real(content, dest, mode)

    monkeypatch.setattr(ops, "_install_root_file", install)
    ops.installed = installed
    return ops


# --- what the server sends -----------------------------------------------


def test_a_proxy_url_is_checked_whatever_the_server_checked():
    assert access.check_host_proxy({"url": URL})["url"] == URL
    assert access.check_host_proxy({"url": f"https://[::1]:8443/v1/{HOST}"})
    for bad in (
        "http://nas/v1/x",
        "https://nas/v2/x",
        "https://nas:99999/v1/x",
        "https://nas/v1/x/../y",
        "https://-nas/v1/x",
        "https://nas/v1/.x",
    ):
        with pytest.raises(PolicyError):
            access.check_host_proxy({"url": bad})
    with pytest.raises(PolicyError):
        access.check_host_proxy({"url": URL, "previous_url": URL + ".old"})
    with pytest.raises(PolicyError):
        access.check_host_proxy({"url": URL, "pin_sha256": "nothex"})
    with pytest.raises(PolicyError):
        access.check_host_proxy({"url": URL, "command": "rm"})


def test_a_proxy_ca_is_a_certificate_never_a_key():
    pem = _cert(90).decode()
    assert access.check_ca(pem) == pem.strip() + "\n"
    with pytest.raises(PolicyError):
        access.check_ca(pem + "-----BEGIN PRIVATE KEY-----\n")
    with pytest.raises(PolicyError):
        access.check_ca("-----BEGIN CERTIFICATE-----\nnot base64\n")


def _storage_proxy(**over):
    value = {"target_id": TID, "enabled": True, "clients": [HOST, HOST + ".previous"],
             "grants": [{"client": HOST, "token_sha256": [HASH],
                         "operations": ["append", "read"]}]}  # fmt: skip
    value.update(over)
    return value


def test_a_storage_grant_names_one_of_the_targets_clients():
    assert access.check_storage_proxy(_storage_proxy())["grants"][0]["client"] == HOST
    with pytest.raises(PolicyError):
        access.check_storage_proxy(_storage_proxy(clients=["someone-else"]))
    with pytest.raises(PolicyError):
        access.check_storage_proxy(
            _storage_proxy(
                grants=[
                    {"client": HOST, "token_sha256": [HASH], "operations": ["delete"]}
                ]
            )
        )
    with pytest.raises(PolicyError):
        access.check_storage_proxy(_storage_proxy(grants=[{
            "client": HOST, "token_sha256": [HASH, HASH, HASH],
            "operations": ["read"]}]))  # fmt: skip
    # Back on NFS: the grants go, whatever was sent.
    assert access.check_storage_proxy(_storage_proxy(enabled=False))["grants"] == []


@pytest.mark.parametrize("over", [
    {"target_id": TID + "\n"},
    {"clients": [HOST + "\n"], "grants": [{"client": HOST + "\n",
                                           "token_sha256": [HASH],
                                           "operations": ["read"]}]},
    {"grants": [{"client": HOST, "token_sha256": [HASH + "\n"],
                 "operations": ["read"]}]},
    {"grants": [{"client": HOST, "token_sha256": [HASH], "operations": ["read"],
                 "repo_dir": "old\n"}]},
    {"grants": [{"client": HOST, "token_sha256": [HASH], "operations": ["read"],
                 "bandwidth": ["unlimited\n"]}]},
])  # fmt: skip
def test_a_trailing_newline_never_reaches_a_grant(over):
    # 28.2: "$" matched before a final newline, so each of these reached the
    # grant file (or its name) with a line break in it.
    with pytest.raises(PolicyError):
        access.check_storage_proxy(_storage_proxy(**over))


def test_a_grant_value_is_one_line():
    grant = {"operations": ["read"], "token_sha256": [HASH]}
    assert "repository = /srv/b/h\n" in access.render_grant("/srv/b/h", grant, TID)
    for repository in ("/srv/b/h\noperations = append", "/srv/b/h\rx", "/srv/\x00"):
        with pytest.raises(PolicyError):
            access.render_grant(repository, grant, TID)


def test_a_token_is_what_the_protocol_says_and_its_hash_what_sha256sum_says():
    token = access.new_token()
    assert token.startswith("rsp_") and len(token) == 47
    assert access.token_sha256(token) == hashlib.sha256(token.encode()).hexdigest()
    # GNU's sha256sum, or the BSDs' sha256 (NetBSD's in /usr/bin too).
    tool = (["sha256sum"] if shutil.which("sha256sum")
            else ["sha256", "-q"] if shutil.which("sha256") else None)  # fmt: skip
    if tool is None:
        pytest.skip("no sha256sum or sha256 on this machine")
    printed = subprocess.run(tool, input=token.encode(), capture_output=True,
                             check=True).stdout.decode().split()[0]  # fmt: skip
    assert access.token_sha256(token) == printed


# --- the backed-up host --------------------------------------------------


def _proxy_policy(**proxy):
    params = _host_policy()
    params["target"] = {**params["target"], "proxy": {"url": URL, **proxy}}
    return params


@pytest.mark.asyncio
async def test_the_host_makes_its_own_token_and_reports_only_its_hash(remote):
    answer = await remote.backup_configure(_proxy_policy())
    path = access.token_path(PID)
    token, mode = remote.installed[path]
    assert mode == "600" and token.startswith("rsp_")
    assert answer["proxy_tokens"] == {"current": access.token_sha256(token)}
    assert token not in json.dumps(answer)
    saved = remote._policy(PID)
    assert saved["proxy_tokens"]["current"] == access.token_sha256(token)
    assert token not in json.dumps(saved)


@pytest.mark.asyncio
async def test_a_token_is_made_once_and_kept(remote):
    first = await remote.backup_configure(_proxy_policy())
    with open(access.token_path(PID), "w", encoding="ascii") as out:
        out.write("rsp_kept")  # what the install put there
    remote.installed.clear()
    again = await remote.backup_configure(_proxy_policy())
    assert again["proxy_tokens"] == first["proxy_tokens"]
    assert access.token_path(PID) not in remote.installed


@pytest.mark.asyncio
async def test_the_previous_repository_gets_a_token_of_its_own(remote):
    answer = await remote.backup_configure(
        _proxy_policy(previous_url=URL + ".previous")
    )
    assert set(answer["proxy_tokens"]) == {"current", "previous"}
    assert answer["proxy_tokens"]["current"] != answer["proxy_tokens"]["previous"]


@pytest.mark.asyncio
async def test_no_token_where_restate_cannot_read_through_a_proxy(ops, monkeypatch):
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: FEATURES))
    answer = await ops.backup_configure(_proxy_policy())
    assert "proxy_tokens" not in answer
    # ...and with no other way to its repository (28.10), it is refused.
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert not ops.fake.ran("install", "600")


@pytest.mark.asyncio
async def test_a_restate_that_can_no_longer_read_through_a_proxy_drops_the_token(
    remote, monkeypatch
):
    await remote.backup_configure(_proxy_policy())
    with open(access.token_path(PID), "w", encoding="ascii") as out:
        out.write("rsp_x")
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: FEATURES))
    answer = await remote.backup_configure(_proxy_policy())
    assert answer["success"] is False
    assert remote.fake.ran("rm", "-f", "--", access.token_path(PID))


@pytest.mark.asyncio
async def test_a_host_target_without_a_proxy_is_refused_as_nfs(remote):
    params = _host_policy()
    params["target"] = {k: v for k, v in params["target"].items() if k != "proxy"}
    answer = await remote.backup_configure(params)
    assert answer["success"] is False and answer["reason"] == "invalid_policy"
    assert "restate-proxy" in answer["error"]


@pytest.mark.asyncio
async def test_a_restore_reads_through_the_proxy_with_no_mount(remote, monkeypatch):
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(contract, "render_job",
                        lambda job: rendered.append(job) or real(job))  # fmt: skip
    await remote.backup_configure(_proxy_policy(pin_sha256=HASH))
    answer = await remote.backup_restore(
        {"run_id": RID, "policy_id": PID, "include": ["/etc/**"]}
    )
    assert answer["success"] is True
    job = rendered[-1]
    assert job["repository"] == URL
    assert job["repository_token_file"] == access.token_path(PID)
    # restate takes the pin as openssl prints it: the base64 of the SHA-256.
    assert (
        job["repository_pin_sha256"] == base64.b64encode(bytes.fromhex(HASH)).decode()
    )
    assert not remote.fake.ran("mount")
    for task in list(remote._tasks):
        task.cancel()


def test_a_read_goes_through_the_proxy_only_when_this_host_can():
    """Only ``remote`` names the URL; a host's job that cannot go that way is
    refused when it starts (28.10), never pointed at a mount."""
    policy = {"repository": "/mnt/b/h", "proxy": {"url": URL},
              "proxy_tokens": {"current": HASH}}  # fmt: skip
    assert repository_choice.choose(policy, {}) == ("/mnt/b/h", False)
    assert repository_choice.choose(policy, {}, remote=True) == (URL, False)
    assert repository_choice.reads_remote(policy, {}, REMOTE)
    assert not repository_choice.reads_remote(policy, {}, FEATURES)
    assert not repository_choice.reads_remote(
        {**policy, "proxy_tokens": {}}, {}, REMOTE
    )


# --- the storage host ----------------------------------------------------


def _storage(**proxy):
    return {"policy_id": PID, "role": "storage",
            "target": {**STORAGE_TARGET, "proxy": _storage_proxy(**proxy)},
            "jobs": {"check": {"read_all": False}, "seal": {"mode": "none"}}}  # fmt: skip


@pytest.mark.asyncio
async def test_the_storage_host_writes_the_hosts_grant(remote):
    answer = await remote.backup_configure(_storage())
    text, mode = remote.installed[access.grant_path(HOST)]
    assert mode == "644"
    assert f"repository = {STORAGE_TARGET['mount_point']}/h-1\n" in text
    assert "operations = append, read\n" in text
    assert f"token_sha256 = {HASH}\n" in text
    assert f"label = sysmanage-agent target {TID}\n" in text
    assert answer["proxy_grants"] == {"written": [HOST], "removed": []}


@pytest.mark.asyncio
async def test_the_previous_repository_is_granted_read_only_beside_it(remote):
    grants = [{"client": HOST + ".previous", "token_sha256": [HASH],
               "operations": ["read"], "repo_dir": "h-1-old"}]  # fmt: skip
    await remote.backup_configure(_storage(grants=grants))
    text, _mode = remote.installed[access.grant_path(HOST + ".previous")]
    assert f"repository = {STORAGE_TARGET['mount_point']}/h-1-old\n" in text
    assert "operations = read\n" in text


@pytest.mark.asyncio
async def test_a_grant_outlives_neither_its_host_nor_the_proxy(remote):
    gone = access.grant_path("deleted-host")
    by_hand = access.grant_path("someone")
    other = access.grant_path("other-target")
    for path, label in ((gone, f"sysmanage-agent target {TID}"),
                        (by_hand, None),
                        (other, "sysmanage-agent target 9a000000-0000-4000-8000-000000000099")):  # fmt: skip
        with open(path, "w", encoding="utf-8") as out:
            out.write("repository = /srv/x\n" + (f"label = {label}\n" if label else ""))
    answer = await remote.backup_configure(_storage())
    assert answer["proxy_grants"]["removed"] == ["deleted-host"]
    assert remote.fake.ran("rm", "-f", "--", gone)
    assert not remote.fake.ran("rm", "-f", "--", by_hand)
    assert not remote.fake.ran("rm", "-f", "--", other)


@pytest.mark.asyncio
async def test_an_audit_that_could_not_run_is_reported_as_none(remote, monkeypatch):
    # Windows has no pwd: the audit says it could not run, and the proxy's
    # findings alone are never passed off as the whole audit.
    monkeypatch.setattr(remote, "_audit", lambda _entry: None)
    answer = await remote.backup_configure(_storage())
    assert answer["storage_audit"] is None


def test_the_proxy_certificate_is_audited():
    assert access.certificate_finding(_cert(90))["level"] == "ok"
    assert access.certificate_finding(_cert(5))["params"]["problem"] == "expiring"
    assert access.certificate_finding(_cert(-3))["params"]["problem"] == "expired"
    assert access.certificate_finding(None)["params"]["problem"] == "missing"


def test_each_grant_is_audited_as_the_proxy_reads_it():
    grants = [{"client": HOST}, {"client": HOST + ".previous"}]
    checked = {"schema": 1, "grants": [
        {"file": "x", "client": HOST, "ok": True},
        {"file": "y", "client": HOST + ".previous", "ok": False, "error": "bad key"},
    ]}  # fmt: skip
    found = access.grant_findings(grants, checked)
    assert [f["level"] for f in found] == ["ok", "error"]
    assert found[1]["params"]["error"] == "bad key"
    assert (
        access.grant_findings(grants, {"grants": []})[0]["params"]["problem"]
        == "missing"
    )
    assert access.grant_findings(grants, None)[0]["level"] == "warning"


def test_the_agent_says_it_reads_through_a_proxy_only_when_restate_can():
    assert contract.REMOTE_ABILITY in contract.host_abilities(REMOTE)
    assert contract.REMOTE_ABILITY not in contract.host_abilities(FEATURES)


# --- token rotation (2026-11-13) -------------------------------------------


@pytest.mark.asyncio
async def test_an_old_token_is_replaced_only_once_its_successor_is_granted(
    remote, monkeypatch
):
    """The host never uses a token the storage host does not hold yet: a
    due token gets a next one, reported only as its hash and kept in the
    agent's own state; the host installs it only when the server says the
    storage host's grant has it."""
    await remote.backup_configure(_proxy_policy())
    path = access.token_path(PID)
    with open(path, "w", encoding="ascii") as out:
        out.write(remote.installed[path][0])  # what the install put there
    current = remote._policy(PID)["proxy_tokens"]["current"]
    later = remote._policy(PID)["proxy_token_made"] + access.ROTATE_AFTER_SECONDS + 1
    monkeypatch.setattr(proxy_mixin.time, "time", lambda: later)
    remote.installed.clear()

    due = await remote.backup_configure(_proxy_policy())
    nxt = due["proxy_tokens"]["next"]
    assert due["proxy_tokens"]["current"] == current and nxt != current
    assert path not in remote.installed  # still the old token in use
    waiting = remote._next_token_path(PID)
    if os.name != "nt":  # Windows has no POSIX mode bits
        assert oct(os.stat(waiting).st_mode & 0o777) == "0o600"
    assert "proxy_token_made" not in due  # the agent's own record, never sent

    # Not granted yet: the same next token, still not used.
    again = await remote.backup_configure(_proxy_policy(granted=[current]))
    assert again["proxy_tokens"] == {"current": current, "next": nxt}
    assert path not in remote.installed

    # Granted: installed root's alone, reported as current, its file gone.
    switched = await remote.backup_configure(_proxy_policy(granted=[current, nxt]))
    assert switched["proxy_tokens"] == {"current": nxt}
    token, mode = remote.installed[path]
    assert mode == "600" and access.token_sha256(token) == nxt
    assert not os.path.exists(waiting)
    assert remote._policy(PID)["proxy_token_made"] == later


@pytest.mark.asyncio
async def test_a_fresh_token_is_not_rotated(remote):
    await remote.backup_configure(_proxy_policy())
    with open(access.token_path(PID), "w", encoding="ascii") as out:
        out.write("rsp_kept")
    again = await remote.backup_configure(_proxy_policy())
    assert set(again["proxy_tokens"]) == {"current"}


def test_granted_is_a_short_list_of_hashes():
    assert access.check_host_proxy({"url": URL, "granted": [HASH]})["granted"] == [HASH]
    for bad in ("x", ["nothex"], [HASH] * (access.MAX_GRANTED + 1)):
        with pytest.raises(PolicyError):
            access.check_host_proxy({"url": URL, "granted": bad})
