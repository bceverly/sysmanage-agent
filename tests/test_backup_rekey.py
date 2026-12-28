# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Post-quantum signatures and rekey (server ROADMAP 28.18).

restate 5.4 signs a snapshot with an OpenPGP and a post-quantum key at once
(``signatures.dual``); restate 5.5 moves a repository's older files onto its
post-quantum key (``rekey``) through restate-proxy, signing again what it
rewrites, and the storage host drops the proxy's undo journal afterwards."""

# pylint: disable=protected-access,redefined-outer-name

import sys

import pytest

from src.sysmanage_agent.backup import job_validation as v
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.backup import proxy_access as access
from src.sysmanage_agent.backup import rekey
from src.sysmanage_agent.backup import rekey_mixin
from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import signing
from src.sysmanage_agent.operations.backup_operations import BackupOperations
from tests.backup_ops_support import (  # noqa: F401  # pylint: disable=unused-import
    PID,
    PROXY_FEATURES,
    RID,
    STORAGE_TARGET,
    _host_policy,
    agent,
    ops,
)

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Linux-only feature")

HOST = "5e000000-0000-4000-8000-0000000000b2"
TID = "9a000000-0000-4000-8000-0000000000d1"
OLD = f"-----{key_files._ARMORED}-----\nold key\n"
SIGNER = f"-----{key_files._ARMORED}-----\nsigner\n"
PQ_SIGNER = "restate-signing-secret-key 1\nalg ML-DSA-87+Ed448\nid 00AA\nseed x\n"
KEM_PUBLIC = "restate-public-key 1\nkem ML-KEM-1024+X448\nid 0011223344556677\nkey y\n"
PQ_PUBLIC = ("restate-signing-public-key 1\nalg ML-DSA-87+Ed448\nid 0011223344556677\n"
             "name sysmanage-backup-signer\nkey " + "A" * 3532 + "\n")  # fmt: skip
NEW = dict(
    PROXY_FEATURES,
    job_keys=PROXY_FEATURES["job_keys"]
    + ["sign_with", "trusted_key", "decrypt_with", "drop_undo", "apply"],
    job_commands=["capture", "sign", "restore", "check", "rekey"],
    encryption={
        "post_quantum": "ML-KEM-1024+X448",
        "rekey": True,
        "rekey_resign": True,
    },
    signatures={"openpgp": True, "post_quantum": "ML-DSA-87+Ed448", "dual": True},
    grant_keys=["repository", "operations", "token_sha256", "label", "rekey_to"],
    post_quantum_marker=True,
    rekey_protected=True,
    rekey_apply_dirs=True,  # restate 6.0.0.2 fixes 6.0.0.1's Linux apply
)
PROXY = {
    "grant_keys": NEW["grant_keys"],
    "dual_signatures": True,
    "rekey_resign": True,
    "post_quantum_marker": True,
    "rekey_protected": True,
}


# --- what this host reports ------------------------------------------------


def test_a_5_5_restate_reports_dual_signatures_and_rekey():
    assert {"dual_signatures", "rekey"} <= set(contract.host_abilities(NEW))
    assert not {"dual_signatures", "rekey"} & set(
        contract.host_abilities(PROXY_FEATURES)
    )
    older = dict(NEW, encryption={"rekey": True})  # 5.1-5.4: no re-signing
    assert "rekey" not in contract.host_abilities(older)


def test_the_storage_host_needs_its_proxy_too():
    alone = contract.storage_abilities(contract.with_proxy(NEW, {"grant_keys": []}))
    assert "dual_signatures" not in alone and "rekey_undo" not in alone
    both = contract.storage_abilities(contract.with_proxy(NEW, PROXY))
    assert "dual_signatures" in both and "rekey_undo" in both


# --- keys ------------------------------------------------------------------


def test_a_pq_signing_secret_is_a_secret_key():
    assert key_files.check_keys({"keys": [PQ_SIGNER]}) == [PQ_SIGNER]
    assert key_files.check_keys({"keys": []}, "sign_keys", empty=True) == []
    assert key_files.check_keys({"keys": [OLD]}, "sign_keys", empty=True) == []
    with pytest.raises(key_files.KeyFetchError):
        key_files.check_keys({"keys": [KEM_PUBLIC]})


def test_the_pq_trusted_key_must_be_a_signing_public_key():
    assert v.check_signing_key(PQ_PUBLIC) == PQ_PUBLIC
    assert v.check_signing_key(None) is None
    for bad in (KEM_PUBLIC, PQ_SIGNER, PQ_PUBLIC.replace("name sys", "name \x01"), 7):
        with pytest.raises(v.PolicyError):
            v.check_signing_key(bad)


def test_one_key_signs_as_before_two_as_a_list():
    one = signing.build_sign_job({"policy_id": PID, "snapshot": "20261222T120000Z"},
                                 repository="/r", state_dir="/s", group="g",
                                 sign_with=["/k1"])  # fmt: skip
    assert one["sign_with"] == "/k1"
    two = signing.build_sign_job({"policy_id": PID, "snapshot": "20261222T120000Z"},
                                 repository="/r", state_dir="/s", group="g",
                                 sign_with=["/k1", "/k2"])  # fmt: skip
    assert two["sign_with"] == ["/k1", "/k2"]
    text = contract.render_job(two)
    assert "sign_with = /k1\n" in text and "sign_with = /k2\n" in text


# --- the proxy grant -------------------------------------------------------


def _grant(**over):
    grant = {"client": HOST, "token_sha256": ["a" * 64],
             "operations": ["append", "read", "rekey"],
             "rekey_to": ["0011223344556677"]}  # fmt: skip
    grant.update(over)
    return grant


def test_a_rekey_grant_names_its_keys():
    checked = access._check_grant(
        _grant(rekey_to=["0011223344556677", "0011223344556677"])
    )
    assert checked["operations"] == ["append", "read", "rekey"]
    assert checked["rekey_to"] == ["0011223344556677"]
    for bad in (_grant(rekey_to=None), _grant(rekey_to=[]), _grant(rekey_to=["xyz"]),
                _grant(operations=["read"]), _grant(rekey_to=["0" * 16] * 17)):  # fmt: skip
        if bad.get("operations") == ["read"] and bad.get("rekey_to"):
            with pytest.raises(v.PolicyError, match="needs the rekey"):
                access._check_grant(bad)
            continue
        with pytest.raises(v.PolicyError):
            access._check_grant(bad)


def test_a_rekey_grant_is_written_only_for_a_proxy_that_reads_it():
    checked = access._check_grant(_grant())
    text = access.render_grant("/srv/b/h", checked, TID, rekey=True)
    assert "operations = append, read, rekey\n" in text
    assert "rekey_to = 0011223344556677\n" in text
    old = access.render_grant("/srv/b/h", checked, TID, rekey=False)
    assert "rekey" not in old and "operations = append, read\n" in old
    assert access.rekey_supported(NEW) and not access.rekey_supported(PROXY_FEATURES)


# --- the jobs --------------------------------------------------------------


def test_a_dry_run_takes_no_key():
    job = rekey.build_rekey_job({"policy_id": PID, "dry_run": True}, repository="https://p/v1/h",
                                state_dir="/s", group="g", encrypt_to="/k.pub",
                                decrypt_with=["/old"], sign_with=["/sig"])  # fmt: skip
    assert job["command"] == "rekey" and job["dry_run"] is True
    assert "decrypt_with" not in job and "sign_with" not in job
    real = rekey.build_rekey_job({"policy_id": PID}, repository="https://p/v1/h",
                                 state_dir="/s", group="g", encrypt_to="/k.pub",
                                 decrypt_with=["/old"], sign_with=["/a", "/b"])  # fmt: skip
    assert real["decrypt_with"] == ["/old"] and real["sign_with"] == ["/a", "/b"]
    assert "drop_signatures" not in real  # never: restate refuses instead
    for params, signers in (({"policy_id": PID, "dry_run": "yes"}, []),
                            ({"policy_id": PID}, ["/a", "/b", "/c"]), ("x", [])):  # fmt: skip
        with pytest.raises(v.PolicyError):
            rekey.build_rekey_job(params, repository="r", state_dir="/s", group="g",
                                  encrypt_to="/k", sign_with=signers)  # fmt: skip


def test_the_undo_journal_is_the_clients_under_the_proxys_staging():
    job = rekey.build_drop_undo_job({"policy_id": PID, "client": HOST},
                                    repository="/srv/b/h", state_dir="/s", group="g",
                                    staging=rekey.BSD_STAGING)  # fmt: skip
    assert job["drop_undo"] == f"/var/db/restate-proxy/staging/{HOST}/rekey-undo"
    assert job["repository"] == "/srv/b/h" and job["command"] == "rekey"
    assert rekey.proxy_staging("Linux") == rekey.LINUX_STAGING
    assert rekey.proxy_staging("FreeBSD") == rekey.BSD_STAGING
    for client in ("../x", HOST + "/..", None, HOST.upper()):
        with pytest.raises(v.PolicyError):
            rekey.build_drop_undo_job({"policy_id": PID, "client": client},
                                      repository="/r", state_dir="/s", group="g")  # fmt: skip


# --- driving it ------------------------------------------------------------


@pytest.fixture
def rekey_ops(ops, monkeypatch, tmp_path):
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: NEW))
    keys = tmp_path / "keys"
    keys.mkdir()
    monkeypatch.setattr(contract, "KEYS_DIR", str(keys))
    answers = {"keys": [OLD], "sign_keys": [SIGNER, PQ_SIGNER]}

    async def fetch_answer(_agent, run_id):
        assert run_id == RID
        return answers

    monkeypatch.setattr(key_files, "fetch_answer", fetch_answer)
    real_stage = key_files.stage
    monkeypatch.setattr(
        key_files, "stage", lambda c: real_stage(c, dirs=(ops.state_dir,))
    )
    monkeypatch.setattr(rekey_mixin.repository_choice, "read_target", lambda *a: {
        "repository": "https://nas.lab:8443/v1/" + HOST, "previous": False,
        "remote": True, "keys": {"repository_token_file": "/t"}, "offsite": None})  # fmt: skip
    rendered = []
    real = contract.render_job
    monkeypatch.setattr(
        contract, "render_job", lambda job: rendered.append(job) or real(job)
    )
    ops.rendered, ops.answers, ops.keys_dir = rendered, answers, keys
    return ops


def _cancel(ops):
    for task in list(ops._tasks):
        task.cancel()


@pytest.mark.asyncio
async def test_the_host_rekeys_through_the_proxy_with_its_runs_keys(rekey_ops):
    ops = rekey_ops
    await ops.backup_configure(_host_policy())
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    assert contract.key_path(PID) == str(ops.keys_dir / f"{PID}.asc")
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                   "needs_key": True})  # fmt: skip
    assert answer["status"] == "started", answer
    job = ops.rendered[-1]
    assert job["command"] == "rekey" and job["encrypt_to"] == contract.key_path(PID)
    assert job["decrypt_with"] == [key_files.key_path(RID, 0)]
    assert job["sign_with"] == [key_files.key_path(RID, 1), key_files.key_path(RID, 2)]
    assert (
        job["repository"].startswith("https://")
        and job["repository_token_file"] == "/t"
    )
    assert OLD not in contract.render_job(job)
    _cancel(ops)


@pytest.mark.asyncio
async def test_a_rekey_refuses_a_classical_key_an_old_restate_or_no_proxy(
    rekey_ops, monkeypatch
):
    ops = rekey_ops
    await ops.backup_configure(_host_policy())
    run = {"run_id": RID, "policy_id": PID, "action": "rekey", "dry_run": True}
    missing = await ops.backup_run(dict(run))
    assert missing["success"] is False and "no encryption key" in missing["error"]
    (ops.keys_dir / f"{PID}.asc").write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    classical = await ops.backup_run(dict(run))
    assert "not a post-quantum" in classical["error"]
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    monkeypatch.setattr(rekey_mixin.repository_choice, "read_target",
                        lambda *a: {"repository": "/mnt/x", "remote": False, "keys": {}})  # fmt: skip
    local = await ops.backup_run(dict(run))
    assert "restate-proxy" in local["error"]
    ops.answers["sign_keys"] = [SIGNER] * 3
    monkeypatch.setattr(
        BackupOperations, "_features", staticmethod(lambda: PROXY_FEATURES)
    )
    old = await ops.backup_run(dict(run))
    assert old["reason"] == "tool_outdated"


@pytest.mark.asyncio
async def test_too_many_signing_keys_are_refused(rekey_ops):
    ops = rekey_ops
    await ops.backup_configure(_host_policy())
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    ops.answers["sign_keys"] = [SIGNER] * 3
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                   "needs_key": True})  # fmt: skip
    assert answer["success"] is False and answer["reason"] == "key_unavailable"


@pytest.mark.asyncio
async def test_a_dry_run_fetches_nothing(rekey_ops, monkeypatch):
    ops = rekey_ops

    async def never(*_a):
        raise AssertionError("a dry run fetched a key")

    monkeypatch.setattr(key_files, "fetch_answer", never)
    await ops.backup_configure(_host_policy())
    (ops.keys_dir / f"{PID}.asc").write_text(KEM_PUBLIC)
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID, "action": "rekey",
                                   "dry_run": True})  # fmt: skip
    assert answer["status"] == "started", answer
    assert ops.rendered[-1]["dry_run"] is True
    _cancel(ops)


@pytest.mark.asyncio
async def test_signing_with_two_keys_needs_restate_5_4(ops, monkeypatch):
    older = dict(NEW, signatures={"openpgp": True})
    monkeypatch.setattr(BackupOperations, "_features", staticmethod(lambda: older))

    async def for_run(*_a, **_kw):
        return ["/k1", "/k2"]

    monkeypatch.setattr(key_files, "for_run", for_run)
    policy = {"repository": "/srv/backups/restate/h-1"}
    answer = await ops._start_sign(RID, PID, policy,
                                   {"policy_id": PID, "snapshot": "20261222T120000Z"})  # fmt: skip
    assert answer["success"] is False and "two keys" in answer["error"]


def test_no_rekey_until_the_proxy_marks_the_repository_in_place():
    """restate up to 5.6.0.14 renames over the marker, which the prepared
    repository's append-only rule forbids (28.18, 2026-12-23)."""
    proxy = {k: v for k, v in PROXY.items() if k != "post_quantum_marker"}
    found = contract.storage_abilities(contract.with_proxy(NEW, proxy))
    assert "rekey_undo" not in found
    assert "dual_signatures" in found


def test_no_rekey_until_restate_can_rekey_a_protected_repository():
    """restate 5.6.0.15 renames a staged file over chunk-key, which the
    prepared repository's append-only rule and restate protect's immutable
    files forbid, so the move is offered only once restate reports
    rekey_protected (28.18, lab 2026-12-23)."""
    host = {k: v for k, v in NEW.items() if k != "rekey_protected"}
    found = contract.storage_abilities(contract.with_proxy(host, PROXY))
    assert "rekey_undo" not in found
    assert "post_quantum_keys" in found
    assert "rekey_undo" in contract.storage_abilities(contract.with_proxy(NEW, PROXY))


# --- restate 6.0: the storage host's root apply of what the proxy staged ----


def test_the_host_reports_rekey_only_once_it_counts_staged_files():
    """A rekey client before 6.0 does not know the proxy's 202 (staged for
    the storage host's root), so the host must report rekey_protected too."""
    older = {k: v for k, v in NEW.items() if k != "rekey_protected"}
    assert "rekey" not in contract.host_abilities(older)
    assert "rekey" in contract.host_abilities(NEW)


def test_the_storage_hosts_restate_and_proxy_must_both_take_the_apply():
    no_proxy = {k: v for k, v in PROXY.items() if k != "rekey_protected"}
    assert "rekey_undo" not in contract.storage_abilities(
        contract.with_proxy(NEW, no_proxy)
    )
    no_apply = dict(NEW, job_keys=[k for k in NEW["job_keys"] if k != "apply"])
    assert "rekey_undo" not in contract.storage_abilities(
        contract.with_proxy(no_apply, PROXY)
    )
    assert contract.applies_staged(contract.with_proxy(NEW, PROXY))
    assert not contract.applies_staged(contract.with_proxy(NEW, no_proxy))


def test_the_apply_is_the_clients_staging_under_the_proxys_own():
    job = rekey.build_apply_job({"policy_id": PID, "client": HOST},
                                repository="/srv/b/h", state_dir="/s", group="g",
                                staging=rekey.LINUX_STAGING)  # fmt: skip
    assert job["apply"] == f"/var/lib/restate-proxy/staging/{HOST}/rekey-apply"
    assert job["command"] == "rekey" and job["repository"] == "/srv/b/h"
    assert "drop_undo" not in job and "decrypt_with" not in job
    assert job["result"].endswith(f"{PID}.rekey_apply.result.json")
    text = contract.render_job(job)
    assert f"apply = /var/lib/restate-proxy/staging/{HOST}/rekey-apply\n" in text
    for client in ("../x", HOST + "/../..", "", None, 7, HOST.upper()):
        with pytest.raises(v.PolicyError):
            rekey.build_apply_job({"policy_id": PID, "client": client},
                                  repository="/r", state_dir="/s", group="g")  # fmt: skip
    with pytest.raises(v.PolicyError):
        rekey.build_apply_job("x", repository="/r", state_dir="/s", group="g")


def _storage_ops(ops, monkeypatch, features):
    monkeypatch.setattr(
        BackupOperations, "_features",
        staticmethod(lambda: contract.with_proxy(features, PROXY)),
    )  # fmt: skip
    installed, started = [], []

    async def install(text, path):
        installed.append((path, text))

    async def start(run_id, policy_id, action, *rest, **kw):
        started.append((run_id, policy_id, action))
        return {"success": True, "run_id": run_id, "status": "started"}

    monkeypatch.setattr(ops, "_install_root_file", install)
    monkeypatch.setattr(ops, "_start_job", start)
    return installed, started


@pytest.mark.asyncio
async def test_the_storage_host_applies_what_was_staged(ops, monkeypatch):
    installed, started = _storage_ops(ops, monkeypatch, NEW)
    policy = {"role": "storage", "repository": "/srv/backups/restate/h-1"}
    answer = await ops._start_apply(
        RID, PID, policy, {"policy_id": PID, "client": HOST}
    )
    assert answer["status"] == "started"
    assert started == [(RID, PID, rekey.APPLY_ACTION)]
    path, text = installed[0]
    assert path == contract.job_path(PID, "rekey_apply")
    assert "repository = /srv/backups/restate/h-1\n" in text
    assert f"/{HOST}/rekey-apply\n" in text
    # The repository is this host's own copy of the policy's, never a
    # parameter of the run's.
    await ops._start_apply(RID, PID, policy, {"policy_id": PID, "client": HOST,
                                              "repository": "/etc"})  # fmt: skip
    assert "repository = /srv/backups/restate/h-1\n" in installed[-1][1]


@pytest.mark.asyncio
async def test_an_apply_is_refused_by_an_older_storage_host(ops, monkeypatch):
    older = {k: v for k, v in NEW.items() if k != "rekey_protected"}
    installed, started = _storage_ops(ops, monkeypatch, older)
    policy = {"role": "storage", "repository": "/srv/b/h"}
    answer = await ops._start_apply(
        RID, PID, policy, {"policy_id": PID, "client": HOST}
    )
    assert answer["success"] is False and answer["reason"] == "tool_outdated"
    assert "6.0.0.2" in answer["error"]
    assert not installed and not started
    installed, started = _storage_ops(ops, monkeypatch, NEW)
    bad = await ops._start_apply(
        RID, PID, policy, {"policy_id": PID, "client": "../../etc"}
    )
    assert bad["success"] is False and not installed and not started


@pytest.mark.asyncio
async def test_the_drop_undo_still_runs_as_before(ops, monkeypatch):
    installed, started = _storage_ops(ops, monkeypatch, NEW)
    policy = {"role": "storage", "repository": "/srv/b/h"}
    answer = await ops._start_drop_undo(
        RID, PID, policy, {"policy_id": PID, "client": HOST}
    )
    assert answer["status"] == "started"
    assert started == [(RID, PID, rekey.DROP_UNDO_ACTION)]
    assert "drop_undo = " in installed[0][1] and "apply = " not in installed[0][1]


def test_only_a_storage_policy_allows_the_apply():
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations as ops_module,
    )

    assert "rekey_apply" in ops_module._allowed_actions({"role": "storage"})
    assert "rekey_apply" not in ops_module._allowed_actions({"role": "host"})
    assert "rekey_apply" not in ops_module._allowed_actions({"role": "self"})


def test_a_linux_storage_host_waits_for_restate_to_apply_into_protected_dirs():
    """restate 6.0.0.1 on Linux: protect makes each snapshot's directory
    immutable and --apply / --undo lift only the file's flag, so every
    snapshot file failed and the repository was left half moved (lab
    2026-12-23).  FreeBSD's protect sets no such flag (proven whole)."""
    v6001 = {k: val for k, val in NEW.items() if k != "rekey_apply_dirs"}
    merged = contract.with_proxy(v6001, PROXY)
    assert not contract.applies_staged(merged, "Linux")
    assert contract.applies_staged(merged, "FreeBSD")
    assert contract.applies_staged(contract.with_proxy(NEW, PROXY), "Linux")


# --- restate 6.0.0.10: stale checksums and copies brought across -----------

SUMS = dict(NEW, rekey_sums=True, copy_rewrap=True)


def test_a_6_0_0_10_storage_host_reports_the_sums_repair():
    assert contract.REKEY_SUMS in contract.storage_abilities(
        contract.with_proxy(SUMS, PROXY)
    )
    assert contract.REKEY_SUMS not in contract.storage_abilities(
        contract.with_proxy(NEW, PROXY)
    )
    # Without the rekey itself, there is nothing to repair with.
    bare = {k: v for k, v in SUMS.items() if k != "encryption"}
    assert not contract.repairs_sums(bare)


def test_copy_rewrap_needs_a_copy_into_a_proxy_too():
    assert not contract.copies_rewrapped({"copy_rewrap": True})
    assert not contract.copies_rewrapped(NEW)


def test_the_sums_job_runs_on_the_storage_host_with_the_public_key_only():
    job = rekey.build_sums_job(
        {"policy_id": PID, "dry_run": True}, repository="/srv/b/h",
        state_dir="/s", group="g", encrypt_to="/etc/restate/keys/x.asc",
    )  # fmt: skip
    assert job["command"] == "rekey" and job["dry_run"] is True
    assert job["repository"] == "/srv/b/h"
    assert job["encrypt_to"] == "/etc/restate/keys/x.asc"
    assert "decrypt_with" not in job and "sign_with" not in job
    assert job["result"] == f"/s/backup/{PID}.rekey_sums.result.json"
    for bad in ({"policy_id": "x"}, {"policy_id": PID, "dry_run": "yes"}, "x"):
        with pytest.raises(v.PolicyError):
            rekey.build_sums_job(bad, repository="/r", state_dir="/s", group="g",
                                 encrypt_to="/k")  # fmt: skip


@pytest.mark.asyncio
async def test_the_storage_host_repairs_the_sums_with_its_installed_key(
    ops, monkeypatch, tmp_path
):
    installed, started = _storage_ops(ops, monkeypatch, SUMS)
    key = tmp_path / f"{PID}.asc"
    key.write_text(KEM_PUBLIC)
    monkeypatch.setattr(contract, "key_path", lambda _pid: str(key))
    policy = {"role": "storage", "repository": "/srv/b/h"}
    answer = await ops.backup_run({"run_id": RID, "policy_id": PID,
                                   "action": "rekey_sums", "dry_run": True})  # fmt: skip
    assert answer["success"] is False  # not configured here: no policy saved
    answer = await ops._start_storage_rekey(
        RID, PID, policy, {"policy_id": PID, "dry_run": False}, rekey.SUMS_ACTION
    )
    assert answer["status"] == "started"
    assert started == [(RID, PID, rekey.SUMS_ACTION)]
    path, text = installed[0]
    assert path == contract.job_path(PID, "rekey_sums")
    assert f"encrypt_to = {key}\n" in text
    assert "repository = /srv/b/h\n" in text and "decrypt_with" not in text


@pytest.mark.asyncio
async def test_the_sums_repair_is_refused_without_a_post_quantum_key_or_restate(
    ops, monkeypatch, tmp_path
):
    policy = {"role": "storage", "repository": "/srv/b/h"}
    installed, started = _storage_ops(ops, monkeypatch, NEW)  # restate too old
    answer = await ops._start_storage_rekey(
        RID, PID, policy, {"policy_id": PID}, rekey.SUMS_ACTION
    )
    assert answer["reason"] == "tool_outdated" and "6.0.0.10" in answer["error"]
    assert not installed and not started
    installed, started = _storage_ops(ops, monkeypatch, SUMS)
    key = tmp_path / f"{PID}.asc"
    key.write_text(OLD)  # an OpenPGP key: nothing post-quantum to write sums for
    monkeypatch.setattr(contract, "key_path", lambda _pid: str(key))
    answer = await ops._start_storage_rekey(
        RID, PID, policy, {"policy_id": PID}, rekey.SUMS_ACTION
    )
    assert answer["success"] is False and not installed and not started


@pytest.mark.asyncio
async def test_a_replica_copys_staged_files_are_applied_under_its_client(
    ops, monkeypatch
):
    installed, _started = _storage_ops(ops, monkeypatch, NEW)
    replica = "replica-" + TID
    policy = {"role": "storage", "repository": "/srv/offsite/h"}
    answer = await ops._start_apply(
        RID, PID, policy, {"policy_id": PID, "client": replica}
    )
    assert answer["status"] == "started"
    assert f"/{replica}/rekey-apply\n" in installed[0][1]
    for bad in ("replica-x", "offsite-" + TID, "replica-../" + TID):
        installed.clear()
        refused = await ops._start_apply(
            RID, PID, policy, {"policy_id": PID, "client": bad}
        )
        assert refused["success"] is False and not installed, bad


def test_only_a_storage_policy_allows_the_sums_repair():
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations as ops_module,
    )

    assert "rekey_sums" in ops_module._allowed_actions({"role": "storage"})
    assert "rekey_sums" not in ops_module._allowed_actions({"role": "host"})


def test_the_pq_key_file_is_reported_with_dual_signatures():
    """2026-12-27: the server sent <policy>.trusted.pq.pub to every agent
    whose restate checks both signatures, and the helper of every agent
    before 3.16.1.52 refused the file, so each configure failed.  The server
    now sends it only to an agent that reports trusted_pq_file."""
    assert "trusted_pq_file" in contract.host_abilities(NEW)
    assert "trusted_pq_file" not in contract.host_abilities(PROXY_FEATURES)
    both = contract.storage_abilities(contract.with_proxy(NEW, PROXY))
    assert "trusted_pq_file" in both
    alone = contract.storage_abilities(contract.with_proxy(NEW, {"grant_keys": []}))
    assert "trusted_pq_file" not in alone
