# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's op ``rebind_host`` (installer/common/agent-helper-crypto,
Bryan's decision 2026-12-27): a helper bound to a host that was deleted on the
server and registered again moves to the new id, but only with the server's
rebind statement -- signed for the new host under the identity the helper
pins, valid for minutes, naming the id the helper is bound to -- and never
over the rules file's host id.  A statement is never a command and a command
is never a statement."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os
import time

import pytest

from src.security import pq_channel, signed_command
from tests.agent_helper_files_support import HOST, server  # noqa: F401
from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytestmark = pytest.mark.skip(reason="no ML-DSA-87 on this host")

OLD = "9d6cd2cf-1a2b-4c3d-8e4f-5a6b7c8d9e0f"
OTHER = "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"
PLAYBOOK = "- hosts: localhost\n  tasks:\n    - ping:\n"


def _statement(signing, host=HOST, moved_from=OLD, **change):
    """The server's rebind statement (backend/api/agent_helper_rebind.py)."""
    envelope = {"message_type": "helper_rebind", "message_id": "r-1",
                "data": {"purpose": "helper_rebind", "from_host_id": moved_from,
                         "to_host_id": host}}  # fmt: skip
    envelope["data"].update(change.pop("data", {}))
    envelope.update(change.pop("envelope", {}))
    now = int(time.time())
    issued, expires = change.pop("window", (now, now + 300))
    envelope["signature"] = signed_command.sign(
        envelope, host, signing, issued, expires
    )
    return json.loads(json.dumps(envelope))


def _command(signing, host=HOST):
    envelope = {"message_type": "command", "message_id": "m-1",
                "data": {"command_type": "apply_config_profile",
                         "parameters": {"profile": {"playbook": PLAYBOOK}}}}  # fmt: skip
    now = int(time.time())
    envelope["signature"] = signed_command.sign(
        envelope, host, signing, now, now + 3600
    )
    return json.loads(json.dumps(envelope))


@pytest.fixture
def env(helper, tmp_path, server):
    state = helper.State(str(tmp_path / "state"))
    state.write("trust.json", {"identity_sha256": server["pin"], "pinned_at": 1,
                               "host_id": OLD})  # fmt: skip
    return helper, state, helper.load_crypto()


def _rebind(crypto, state, server, envelope, rules=None):
    request = {"op": "rebind_host", "envelope": envelope,
               "announcement": server["document"]}  # fmt: skip
    return crypto["op_rebind_host"](
        rules or {"playbooks": {"signed": True}}, state, request, int(time.time())
    )


def _refused(helper, call, *args):
    with pytest.raises(helper.Refused) as caught:
        call(*args)
    return caught.value


def test_a_genuine_statement_rebinds_and_commands_for_the_new_host_run(env, server):
    helper, state, crypto = env
    answer = _rebind(crypto, state, server, _statement(server["signing"]))
    assert answer == {"ok": True, "host_id": HOST, "from_host_id": OLD}
    trust = state.read("trust.json", {})
    assert (trust["host_id"], trust["rebound_from"]) == (HOST, OLD)
    assert trust["identity_sha256"] == server["pin"]  # the identity is unchanged
    rules = {"playbooks": {"signed": True}}
    request = {
        "envelope": _command(server["signing"]),
        "announcement": server["document"],
    }
    assert (
        helper.signed_playbook(rules, state, request, int(time.time()))[0] == PLAYBOOK
    )
    # Replayed now, the statement no longer names the bound host.
    error = _refused(
        helper, _rebind, crypto, state, server, _statement(server["signing"])
    )
    assert error.code == "wrong_host"


def test_a_statement_from_another_host_is_refused(env, server):
    helper, state, crypto = env
    before = state.read("trust.json", {})
    error = _refused(helper, _rebind, crypto, state, server,
                     _statement(server["signing"], moved_from=OTHER))  # fmt: skip
    assert error.code == "wrong_host"
    assert state.read("trust.json", {}) == before


@pytest.mark.parametrize("change", [
    {"data": {"purpose": "command"}},
    {"envelope": {"message_type": "command"}},
])  # fmt: skip
def test_a_statement_with_another_purpose_is_refused(env, server, change):
    helper, state, crypto = env
    error = _refused(helper, _rebind, crypto, state, server,
                     _statement(server["signing"], **change))  # fmt: skip
    assert error.code == "not_rebind"
    assert state.read("trust.json", {})["host_id"] == OLD


def test_an_expired_or_long_lived_statement_is_refused(env, server):
    helper, state, crypto = env
    now = int(time.time())
    expired = _statement(server["signing"], window=(now - 2000, now - 1700))
    assert _refused(helper, _rebind, crypto, state, server, expired).code == "expired"
    long_lived = _statement(server["signing"], window=(now, now + 3600))
    assert (
        _refused(helper, _rebind, crypto, state, server, long_lived).code == "malformed"
    )
    assert state.read("trust.json", {})["host_id"] == OLD


def test_a_statement_from_an_unpinned_key_is_refused(env, server):
    # pylint: disable-next=import-outside-toplevel
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    helper, state, crypto = env
    ed_key = Ed25519PrivateKey.generate()
    ml_key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    kid = signed_command.key_id(ed_key.public_key().public_bytes_raw(),
                                ml_key.public_key().public_bytes_raw())  # fmt: skip
    rogue = _statement((ed_key, ml_key, kid))
    assert _refused(helper, _rebind, crypto, state, server, rogue).code == "unknown_key"
    # Its own command-keys document, under an identity this helper does not pin.
    public = signed_command.CommandKey(kid, ed_key.public_key().public_bytes_raw(),
                                       ml_key.public_key().public_bytes_raw(),
                                       int(time.time()) - 10)  # fmt: skip
    identity = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    other = {
        "document": signed_command.announcement([public], identity, int(time.time()))
    }
    assert (
        _refused(helper, _rebind, crypto, state, other, rogue).code == "bad_signature"
    )
    assert state.read("trust.json", {})["host_id"] == OLD


def test_a_command_is_not_a_statement_and_a_statement_is_not_a_command(env, server):
    helper, state, crypto = env
    command = _command(server["signing"])
    assert (
        _refused(helper, _rebind, crypto, state, server, command).code == "not_rebind"
    )
    rules = {"playbooks": {"signed": True}}
    state.write("trust.json", {"identity_sha256": server["pin"], "host_id": HOST})
    request = {
        "envelope": _statement(server["signing"]),
        "announcement": server["document"],
    }
    error = _refused(
        helper, helper.signed_playbook, rules, state, request, int(time.time())
    )
    assert error.code == "not_a_command"
    # Nor when only the data claims to be one.
    statement = _statement(server["signing"], envelope={"message_type": "command"})
    request["envelope"] = statement
    error = _refused(
        helper, helper.signed_playbook, rules, state, request, int(time.time())
    )
    assert error.code == "not_a_command"


def test_the_rules_files_host_id_wins(env, server):
    helper, state, crypto = env
    rules = {"playbooks": {"signed": True, "host_id": OLD}}
    error = _refused(helper, _rebind, crypto, state, server,
                     _statement(server["signing"]), rules)  # fmt: skip
    assert error.code == "rules_host"
    assert "playbooks.host_id" in error.detail
    assert state.read("trust.json", {})["host_id"] == OLD


def test_an_unbound_helper_is_not_rebound(env, server):
    helper, state, crypto = env
    state.write("trust.json", {"identity_sha256": server["pin"]})
    error = _refused(
        helper, _rebind, crypto, state, server, _statement(server["signing"])
    )
    assert error.code == "host_unbound"


def test_bound_other_names_the_bound_host(env, server):
    """The agent learns the id to rebind from (a structured field)."""
    helper, state, crypto = env
    request = {"announcement": server["document"], "host_id": HOST}
    error = _refused(helper, crypto["op_pin_identity"], {"playbooks": {"signed": True}},
                     state, request, int(time.time()))  # fmt: skip
    assert error.code == "bound_other"
    assert error.extra == {"bound_host_id": OLD}


def test_the_op_is_dispatched_through_the_helper(env, server, tmp_path):
    helper, state, _crypto = env
    assert helper.PARTS["rebind_host"] == "crypto"
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"playbooks": {"signed": True}}), encoding="utf-8")
    path.chmod(0o644)
    request = {"op": "rebind_host", "envelope": _statement(server["signing"]),
               "announcement": server["document"]}  # fmt: skip
    answer = helper.handle_request(request, str(path), state.directory)
    assert answer["host_id"] == HOST
