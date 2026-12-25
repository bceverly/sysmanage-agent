# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Signed server messages (src/security/signed_command.py): what a forger,
a replayer and a middleman cannot get an agent to obey.

Identical in sysmanage (tests/test_signed_command.py) apart from the import
line, so the two copies of the protocol are tested the same way."""

import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.security import pq_channel, signed_command

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

NOW = 1_800_000_000
HOST = "0b3c6a5e-9f0e-4d43-a3a6-3f3d2a7c1e11"


def _key_pair():
    ed_key = Ed25519PrivateKey.generate()
    mldsa_key = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    public = signed_command.CommandKey(
        signed_command.key_id(
            ed_key.public_key().public_bytes_raw(),
            mldsa_key.public_key().public_bytes_raw(),
        ),
        ed_key.public_key().public_bytes_raw(),
        mldsa_key.public_key().public_bytes_raw(),
        NOW - 10,
    )
    return (ed_key, mldsa_key, public.kid), public


@pytest.fixture(name="server")
def _server():
    """``(signing keys, public key, identity key, identity pin)``."""
    signing, public = _key_pair()
    identity = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    pin = pq_channel.key_sha256(identity.public_key().public_bytes_raw())
    return signing, public, identity, pin


def _command(server, host=HOST, issued=NOW, lifetime=3600, data=None):
    envelope = {
        "message_type": "command",
        "message_id": "c1",
        "timestamp": "2026-12-10T00:00:00+00:00",
        "data": data or {"command_type": "reboot_system", "parameters": {}},
    }
    envelope["signature"] = signed_command.sign(
        envelope, host, server[0], issued, issued + lifetime
    )
    # What the agent receives: JSON on the wire.
    return json.loads(json.dumps(envelope))


def _verify(server, envelope, host=HOST, now=NOW):
    keys = {server[1].kid: server[1]}
    return signed_command.verify(envelope, keys, host, now)


def test_a_signed_command_verifies(server):
    meta = _verify(server, _command(server))
    assert meta["host_id"] == HOST and len(meta["nonce"]) >= 16


def test_every_signed_field_is_bound(server):
    envelope = _command(server)
    for path, value in (
        (("data", "command_type"), "execute_script"),
        (("data", "parameters"), {"x": 1}),
        (("message_id",), "other"),
        (("message_type",), "host_approved"),
        (("signature", "nonce"), "AAAAAAAAAAAAAAAAAAAAAA=="),
        (("signature", "expires_at"), NOW + 7200),
    ):
        tampered = copy.deepcopy(envelope)
        target = tampered
        for name in path[:-1]:
            target = target[name]
        target[path[-1]] = value
        with pytest.raises(signed_command.Refused) as caught:
            _verify(server, tampered)
        assert caught.value.code == "bad_signature", path


def test_a_command_for_another_host_is_refused(server):
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, _command(server), host="another-host")
    assert caught.value.code == "wrong_host"


def test_unsigned_and_unknown_keys_are_refused(server):
    envelope = _command(server)
    unsigned = {k: v for k, v in envelope.items() if k != "signature"}
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, unsigned)
    assert caught.value.code == "unsigned"
    other_signing, _public = _key_pair()
    forged = dict(envelope)
    forged["signature"] = signed_command.sign(
        envelope, HOST, other_signing, NOW, NOW + 60
    )
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, forged)
    assert caught.value.code == "unknown_key"


def test_one_valid_signature_is_not_enough(server):
    envelope = _command(server)
    other_ed = Ed25519PrivateKey.generate()
    data = signed_command._signed_bytes(  # pylint: disable=protected-access
        envelope, envelope["signature"]
    )
    envelope["signature"]["ed25519"] = signed_command._b64e(
        other_ed.sign(data)
    )  # pylint: disable=protected-access
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, envelope)
    assert caught.value.code == "bad_signature"


@pytest.mark.parametrize(
    "issued, lifetime, now, code",
    [
        (NOW, 3600, NOW + 3600 + signed_command.MAX_SKEW_SECONDS + 1, "expired"),
        (NOW + signed_command.MAX_SKEW_SECONDS + 5, 60, NOW, "not_yet_valid"),
        (NOW, signed_command.MAX_VALIDITY_SECONDS + 1, NOW, "malformed"),
    ],
)
def test_the_validity_window(server, issued, lifetime, now, code):
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, _command(server, issued=issued, lifetime=lifetime), now=now)
    assert caught.value.code == code


def test_a_little_clock_skew_is_tolerated(server):
    envelope = _command(server, issued=NOW + 60)
    assert _verify(server, envelope, now=NOW)["issued_at"] == NOW + 60


def test_payload_with_unicode_and_numbers_round_trips(server):
    data = {"command_type": "x", "parameters": {"name": "café", "f": 1.5, "n": None}}
    assert _verify(server, _command(server, data=data))


def test_the_announcement_is_trusted_only_under_the_pin(server):
    _signing, public, identity, pin = server
    document = signed_command.announcement([public], identity, NOW)
    found_pin, keys = signed_command.verify_announcement(document, pin)
    assert found_pin == pin and keys == [public]
    assert signed_command.verify_announcement(json.dumps(document), pin)[1] == [public]
    with pytest.raises(signed_command.Refused) as caught:
        signed_command.verify_announcement(document, None)
    assert caught.value.code == "no_pin"
    impostor = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    with pytest.raises(signed_command.Refused) as caught:
        signed_command.verify_announcement(
            signed_command.announcement([public], impostor, NOW), pin
        )
    assert caught.value.code == "bad_signature"


def test_a_tampered_announcement_is_refused(server):
    _signing, public, identity, pin = server
    document = signed_command.announcement([public], identity, NOW)
    other_signing, other = _key_pair()
    del other_signing
    body = json.loads(document["body"])
    body["keys"][0]["ed25519"] = signed_command._b64e(
        other.ed25519
    )  # pylint: disable=protected-access
    document["body"] = json.dumps(body)
    with pytest.raises(signed_command.Refused):
        signed_command.verify_announcement(document, pin)


def test_an_empty_announcement_is_refused(server):
    _signing, _public, identity, pin = server
    with pytest.raises(signed_command.Refused) as caught:
        signed_command.verify_announcement(
            signed_command.announcement([], identity, NOW), pin
        )
    assert caught.value.code == "malformed"


@pytest.mark.parametrize(
    "signature",
    [
        "x",
        {"v": 2},
        {"v": 1, "kid": "k", "host_id": HOST, "nonce": "n", "issued_at": "1"},
        {
            "v": 1,
            "kid": "",
            "host_id": HOST,
            "nonce": "n",
            "issued_at": 1,
            "expires_at": 2,
        },
        {
            "v": 1,
            "kid": "k",
            "host_id": HOST,
            "nonce": "n",
            "issued_at": True,
            "expires_at": 2,
        },
    ],
)
def test_malformed_signatures_are_refused(server, signature):
    envelope = _command(server)
    envelope["signature"] = signature
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, envelope)
    assert caught.value.code in ("malformed", "unknown_key")


# ML-DSA tamper: the Ed25519 half stays genuine in each, so only the
# post-quantum half can refuse it (an attacker who broke Ed25519 alone).


def test_mldsa_from_another_key_is_refused(server):
    envelope = _command(server)
    other_mldsa = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    data = signed_command._signed_bytes(  # pylint: disable=protected-access
        envelope, envelope["signature"]
    )
    envelope["signature"]["mldsa87"] = signed_command._b64e(
        other_mldsa.sign(data)
    )  # pylint: disable=protected-access
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, envelope)
    assert caught.value.code == "bad_signature"


def test_stripped_mldsa_signature_is_refused(server):
    envelope = _command(server)
    del envelope["signature"]["mldsa87"]
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, envelope)
    assert caught.value.code == "malformed"


def test_mldsa_swapped_in_from_another_message_is_refused(server):
    envelope = _command(server)
    other = _command(server, data={"command_type": "shutdown_system", "parameters": {}})
    envelope["signature"]["mldsa87"] = other["signature"]["mldsa87"]
    with pytest.raises(signed_command.Refused) as caught:
        _verify(server, envelope)
    assert caught.value.code == "bad_signature"
