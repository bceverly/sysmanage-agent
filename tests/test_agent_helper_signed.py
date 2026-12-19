# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's signature checks (installer/common/agent-helper-crypto):
its standard-library Ed25519 and ML-DSA-87 agree with ``cryptography``, a
message signed by src/security/signed_command.py verifies there byte for
byte, and every way a forged, stale or replayed playbook is refused."""

# pylint: disable=unused-import  # _helper is a pytest fixture

import copy
import json
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.security import pq_channel, signed_command
from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)

HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"
PLAYBOOK = "- hosts: localhost\n  tasks:\n    - ping:\n"


@pytest.fixture(name="crypto")
def _crypto(helper):
    return helper.load_crypto()


@pytest.fixture(name="server")
def _server():
    ed_key = Ed25519PrivateKey.generate()
    mldsa_key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    ed_pub = ed_key.public_key().public_bytes_raw()
    ml_pub = mldsa_key.public_key().public_bytes_raw()
    kid = signed_command.key_id(ed_pub, ml_pub)
    public = signed_command.CommandKey(kid, ed_pub, ml_pub, int(time.time()) - 10)
    identity = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    document = signed_command.announcement([public], identity, int(time.time()))
    pin = pq_channel.key_sha256(identity.public_key().public_bytes_raw())
    return {"signing": (ed_key, mldsa_key, kid), "document": document, "pin": pin}


def signed(server, data=None, issued=None, lifetime=3600):
    issued = int(time.time()) if issued is None else issued
    envelope = {
        "message_type": "command",
        "message_id": "m-1",
        "data": data
        or {
            "command_type": "apply_config_profile",
            "parameters": {"profile": {"playbook": PLAYBOOK}, "check_mode": True},
        },
    }
    envelope["signature"] = signed_command.sign(
        envelope, HOST, server["signing"], issued, issued + lifetime
    )
    return json.loads(json.dumps(envelope))


# --------------------------------------------------------------- primitives


def test_ed25519_agrees_with_cryptography(crypto):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    for message in (b"", b"abc", os.urandom(777)):
        signature = key.sign(message)
        assert crypto["ed25519_verify"](public, message, signature)
        assert not crypto["ed25519_verify"](public, message + b"!", signature)
        bad = bytearray(signature)
        bad[5] ^= 1
        assert not crypto["ed25519_verify"](public, message, bytes(bad))
    assert not crypto["ed25519_verify"](public, b"x", b"short")
    # S >= L is refused (malleability).
    sig = bytearray(key.sign(b"m"))
    sig[32:] = (2**253).to_bytes(32, "little")
    assert not crypto["ed25519_verify"](public, b"m", bytes(sig))


def test_mldsa87_agrees_with_cryptography(crypto):
    key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    for message in (b"", b"hello", os.urandom(4000)):
        signature = key.sign(message)
        assert crypto["mldsa87_verify"](public, message, signature)
        assert not crypto["mldsa87_verify"](public, message + b"x", signature)
        for index in (3, 200, 4500, len(signature) - 2):
            bad = bytearray(signature)
            bad[index] ^= 1
            assert not crypto["mldsa87_verify"](public, message, bytes(bad))
    other = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    signature = key.sign(b"m")
    assert not crypto["mldsa87_verify"](
        other.public_key().public_bytes_raw(), b"m", signature
    )
    assert not crypto["mldsa87_verify"](public, b"m", signature[:-1])


# ---------------------------------------------------- the signed message


def test_a_message_signed_by_signed_command_verifies(crypto, server):
    identity, keys = crypto["announced_keys"](server["document"], server["pin"])
    assert identity == server["pin"]
    meta = crypto["verify_envelope"](signed(server), keys, int(time.time()))
    assert meta["host_id"] == HOST


def test_every_signed_field_is_bound(crypto, server):
    _identity, keys = crypto["announced_keys"](server["document"], server["pin"])
    envelope = signed(server)
    for mutate in (
        lambda e: e["data"]["parameters"]["profile"].update(playbook="- hosts: x"),
        lambda e: e["data"]["parameters"].update(check_mode=False),
        lambda e: e.update(message_id="m-2"),
        lambda e: e["signature"].update(nonce="AAAA"),
        lambda e: e["signature"].update(host_id="someone-else"),
    ):
        changed = copy.deepcopy(envelope)
        mutate(changed)
        with pytest.raises(Exception) as caught:
            crypto["verify_envelope"](changed, keys, int(time.time()))
        assert caught.value.code == "bad_signature"


@pytest.mark.parametrize(
    "envelope, code",
    [
        ({"message_type": "command", "data": {}}, "unsigned"),
        ({"signature": {"v": 2}}, "malformed"),
        ({"signature": {"v": 1, "issued_at": 1, "expires_at": "x"}}, "malformed"),
        ({"signature": {"v": 1, "issued_at": 1, "expires_at": 2}}, "malformed"),
        (
            {"signature": {"v": 1, "issued_at": 1, "expires_at": 2, "kid": "k",
                           "host_id": "h", "nonce": "n"}},
            "unknown_key",
        ),
    ],
)  # fmt: skip
def test_unusable_signatures_are_refused(crypto, server, envelope, code):
    _identity, keys = crypto["announced_keys"](server["document"], server["pin"])
    with pytest.raises(Exception) as caught:
        crypto["verify_envelope"](envelope, keys, int(time.time()))
    assert caught.value.code == code


@pytest.mark.parametrize(
    "issued_offset, lifetime, code",
    [
        (-7200, 600, "expired"),
        (7200, 600, "not_yet_valid"),
        (0, 9 * 24 * 3600, "malformed"),
    ],
)
def test_the_validity_window(crypto, server, issued_offset, lifetime, code):
    _identity, keys = crypto["announced_keys"](server["document"], server["pin"])
    envelope = signed(
        server, issued=int(time.time()) + issued_offset, lifetime=lifetime
    )
    with pytest.raises(Exception) as caught:
        crypto["verify_envelope"](envelope, keys, int(time.time()))
    assert caught.value.code == code


def test_the_announcement_needs_the_pinned_identity(crypto, server):
    with pytest.raises(Exception) as caught:
        crypto["announced_keys"](server["document"], "0" * 64)
    assert caught.value.code == "bad_signature"
    tampered = dict(server["document"])
    body = json.loads(tampered["body"])
    body["issued_at"] += 1
    tampered["body"] = json.dumps(body)
    with pytest.raises(Exception) as caught:
        crypto["announced_keys"](tampered, server["pin"])
    assert caught.value.code == "bad_signature"
    for broken in ("not json", {"smcmd": "other"}, {"smcmd": "command_keys"}):
        with pytest.raises(Exception) as caught:
            crypto["announced_keys"](broken, server["pin"])
        assert caught.value.code == "malformed"


# ------------------------------------------- the helper's playbook path


def _rules(helper_dir, **playbooks):
    return {"playbooks": {"signed": True, "host_id": HOST, **playbooks}}


def _impostor(server):
    other = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    return signed_command.announcement(
        signed_command._parse_keys(  # pylint: disable=protected-access
            json.loads(server["document"]["body"])["keys"]
        ),
        other,
        int(time.time()),
    )


def test_a_signed_request_never_pins(helper, server, tmp_path):
    """ROADMAP 28.3 (Bryan, 2026-12-18): no pin on first use -- a helper
    that was never pinned refuses every signed request."""
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, pin_on_first_use=True)
    request = {"envelope": signed(server), "announcement": server["document"]}
    with pytest.raises(helper.Refused) as caught:
        helper.signed_playbook(rules, state, request, int(time.time()))
    assert caught.value.code == "no_pin"
    assert state.read("trust.json", None) is None


def test_the_identity_is_pinned_at_enrollment_and_then_holds(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, pin_on_first_use=True, host_id=None)
    plan = helper.load_crypto()
    now = int(time.time())
    answer = plan["op_pin_identity"](
        rules, state, {"announcement": server["document"], "host_id": HOST}, now
    )
    assert answer == {"ok": True, "identity_sha256": server["pin"], "pinned": True,
                      "host_id": HOST}  # fmt: skip
    assert state.read("trust.json", {})["identity_sha256"] == server["pin"]
    assert state.read("trust.json", {})["host_id"] == HOST
    # Again: confirmed, not re-pinned.
    again = plan["op_pin_identity"](
        rules, state, {"announcement": server["document"]}, now
    )
    assert again["pinned"] is False
    request = {"envelope": signed(server), "announcement": server["document"]}
    playbook, check_mode, _timeout, message_id = helper.signed_playbook(
        rules, state, request, now
    )
    assert (playbook, check_mode, message_id) == (PLAYBOOK, True, "m-1")
    # Another server's document is refused from now on, to pin and to use.
    impostor = _impostor(server)
    with pytest.raises(helper.Refused) as caught:
        plan["op_pin_identity"](rules, state, {"announcement": impostor}, now)
    assert caught.value.code == "pinned_other"
    with pytest.raises(helper.Refused) as caught:
        plan["trusted_keys"](rules, state, impostor)
    assert caught.value.code == "bad_signature"


def test_pinning_needs_a_genuine_document_and_the_rules_allowing_it(
    helper, server, tmp_path
):
    state = helper.State(str(tmp_path / "state"))
    plan = helper.load_crypto()
    now = int(time.time())
    with pytest.raises(helper.Refused) as caught:
        plan["op_pin_identity"](_rules(tmp_path), state, {"announcement": server["document"]},
                                now)  # fmt: skip
    assert caught.value.code == "no_pin"
    tampered = copy.deepcopy(server["document"])
    tampered["body"] = tampered["body"].replace('"v": 1', '"v": 1 ')
    rules = _rules(tmp_path, pin_on_first_use=True)
    for document in (tampered, "not json", None):
        with pytest.raises(helper.Refused):
            plan["op_pin_identity"](rules, state, {"announcement": document}, now)
    assert state.read("trust.json", None) is None


def test_a_configured_pin_wins_over_enrollment(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, pin_on_first_use=True, server_identity_sha256="0" * 64)
    with pytest.raises(helper.Refused) as caught:
        helper.load_crypto()["op_pin_identity"](
            rules, state, {"announcement": server["document"]}, int(time.time())
        )
    assert caught.value.code == "pinned_other"


def test_no_pin_and_no_first_use_is_refused(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    with pytest.raises(helper.Refused) as caught:
        helper.load_crypto()["trusted_keys"](
            _rules(tmp_path), state, server["document"]
        )
    assert caught.value.code == "no_pin"


def test_a_configured_pin_is_used(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, server_identity_sha256=server["pin"])
    assert helper.load_crypto()["trusted_keys"](rules, state, server["document"])
    assert state.read("trust.json", None) is None


def test_a_replayed_command_is_refused(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, server_identity_sha256=server["pin"])
    request = {"envelope": signed(server), "announcement": server["document"]}
    helper.signed_playbook(rules, state, request, int(time.time()))
    with pytest.raises(helper.Refused) as caught:
        helper.signed_playbook(rules, state, request, int(time.time()))
    assert caught.value.code == "replayed"


@pytest.mark.parametrize(
    "data, code",
    [
        ({"command_type": "reboot_system", "parameters": {}}, "wrong_command"),
        ({"command_type": "apply_config_profile",
          "parameters": {"spec": {"engine": "puppet"}}}, "uses_spec"),
    ],
)  # fmt: skip
def test_only_a_built_in_profile_command_is_run(helper, server, tmp_path, data, code):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, server_identity_sha256=server["pin"])
    request = {
        "envelope": signed(server, data=data),
        "announcement": server["document"],
    }
    with pytest.raises(helper.Refused) as caught:
        helper.signed_playbook(rules, state, request, int(time.time()))
    assert caught.value.code == code


def test_a_wrapped_profile_command_is_unwrapped(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    rules = _rules(tmp_path, server_identity_sha256=server["pin"])
    inner = {
        "command_type": "apply_config_profile",
        "parameters": {"profile": {"playbook": PLAYBOOK}},
    }
    data = {"command_type": "generic_command", "parameters": inner}
    request = {
        "envelope": signed(server, data=data),
        "announcement": server["document"],
    }
    assert (
        helper.signed_playbook(rules, state, request, int(time.time()))[0] == PLAYBOOK
    )


def test_signed_playbooks_off_or_missing_are_refused(helper, server, tmp_path):
    state = helper.State(str(tmp_path / "state"))
    with pytest.raises(helper.Refused) as caught:
        helper.signed_playbook({}, state, {}, 0)
    assert caught.value.code == "op_disabled"
    with pytest.raises(helper.Refused) as caught:
        helper.signed_playbook(_rules(tmp_path), state, {"envelope": None}, 0)
    assert caught.value.code == "unsigned"
