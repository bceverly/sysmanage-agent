# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The sealed poll (src/security/pq_poll.py): what a middleman can and cannot do."""

# pylint: disable=redefined-outer-name

import copy
import json

import pytest

from src.security import pq_channel, pq_poll

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

NOW = 1_800_000_000


@pytest.fixture
def server():
    """``(signing_key, poll_key, keys_by_id, pin)``."""
    signing = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    poll_key = pq_poll.PollKey.generate(now=NOW)
    pin = pq_channel.key_sha256(signing.public_key().public_bytes_raw())
    return signing, poll_key, {poll_key.kid: poll_key}, pin


def _published(server):
    signing, poll_key, _keys, pin = server
    return pq_poll.verify_publication(pq_poll.publication(poll_key, signing), pin)


def test_round_trip(server):
    poll = pq_poll.SealedPoll(_published(server), '{"a": 1}', now=NOW)
    text, reply = pq_poll.open_request(server[2], poll.envelope, now=NOW)
    assert text == '{"a": 1}'
    assert poll.open_reply(reply.seal('{"b": 2}')) == '{"b": 2}'


def test_envelope_hides_the_payload(server):
    poll = pq_poll.SealedPoll(_published(server), '{"token": "SECRET"}', now=NOW)
    assert "SECRET" not in json.dumps(poll.envelope)


def test_key_survives_storage(server):
    _signing, poll_key, _keys, _pin = server
    again = pq_poll.PollKey.from_record(json.loads(json.dumps(poll_key.to_record())))
    poll = pq_poll.SealedPoll(_published(server), "x", now=NOW)
    assert pq_poll.open_request({again.kid: again}, poll.envelope, now=NOW)[0] == "x"


def test_a_key_signed_by_another_server_is_refused(server):
    _signing, poll_key, _keys, pin = server
    impostor = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
    with pytest.raises(pq_channel.ChannelError, match="has not pinned"):
        pq_poll.verify_publication(pq_poll.publication(poll_key, impostor), pin)


def test_first_contact_accepts_and_reports_the_signer(server):
    signing, poll_key, _keys, pin = server
    published = pq_poll.verify_publication(pq_poll.publication(poll_key, signing), None)
    assert published.server_key_sha256 == pin


@pytest.mark.parametrize("field", ["mlkem", "x25519", "kid", "not_after"])
def test_a_tampered_publication_is_refused(server, field):
    signing, poll_key, _keys, pin = server
    document = pq_poll.publication(poll_key, signing)
    body = json.loads(document["body"])
    body[field] = (
        body[field] + 1
        if isinstance(body[field], int)
        else body[field][:-4] + ("AAAA" if body[field][-4:] != "AAAA" else "BBBB")
    )
    document["body"] = json.dumps(body)
    with pytest.raises(pq_channel.ChannelError):
        pq_poll.verify_publication(document, pin)


@pytest.mark.parametrize("field", ["ct", "x25519", "data", "ts", "kid"])
def test_a_tampered_request_is_refused(server, field):
    poll = pq_poll.SealedPoll(_published(server), "x", now=NOW)
    envelope = copy.deepcopy(poll.envelope)
    if field == "ts":
        envelope["ts"] += 1
    elif field == "kid":
        envelope["kid"] = "0" * 32
    else:
        raw = bytearray(
            pq_channel._b64d(envelope[field])
        )  # pylint: disable=protected-access
        raw[0] ^= 1
        envelope[field] = pq_channel._b64e(
            bytes(raw)
        )  # pylint: disable=protected-access
    with pytest.raises(pq_channel.ChannelError):
        pq_poll.open_request(server[2], envelope, now=NOW)


def test_a_tampered_reply_is_refused(server):
    poll = pq_poll.SealedPoll(_published(server), "x", now=NOW)
    _text, reply = pq_poll.open_request(server[2], poll.envelope, now=NOW)
    sealed = reply.seal("answer")
    raw = bytearray(
        pq_channel._b64d(sealed["data"])
    )  # pylint: disable=protected-access
    raw[-1] ^= 1
    sealed["data"] = pq_channel._b64e(bytes(raw))  # pylint: disable=protected-access
    with pytest.raises(pq_channel.ChannelError):
        poll.open_reply(sealed)


def test_a_reply_to_another_poll_is_refused(server):
    first = pq_poll.SealedPoll(_published(server), "1", now=NOW)
    second = pq_poll.SealedPoll(_published(server), "2", now=NOW)
    _text, reply = pq_poll.open_request(server[2], first.envelope, now=NOW)
    with pytest.raises(pq_channel.ChannelError):
        second.open_reply(reply.seal("for the first"))


def test_a_replay_after_the_window_is_refused(server):
    poll = pq_poll.SealedPoll(_published(server), "x", now=NOW)
    later = NOW + pq_poll.MAX_SKEW_SECONDS + 1
    with pytest.raises(pq_channel.ChannelError, match="clock"):
        pq_poll.open_request(server[2], poll.envelope, now=later)


def test_an_expired_key_is_refused_by_both_sides(server):
    published = _published(server)
    expiry = published.not_after
    with pytest.raises(pq_channel.ChannelError, match="expire"):
        pq_poll.SealedPoll(published, "x", now=expiry - 10)
    with pytest.raises(pq_channel.ChannelError, match="expired"):
        pq_poll.open_request(
            server[2],
            pq_poll.SealedPoll(published, "x", now=NOW).envelope,
            now=expiry + 1,
        )


@pytest.mark.parametrize(
    "body", ["", "[]", '{"smpq_poll": "poll_response"}', "not json", {"x": 1}]
)
def test_garbage_is_a_channel_error(server, body):
    with pytest.raises(pq_channel.ChannelError):
        pq_poll.open_request(server[2], body, now=NOW)


def test_is_sealed_request(server):
    poll = pq_poll.SealedPoll(_published(server), "x", now=NOW)
    assert pq_poll.is_sealed_request(poll.envelope)
    assert not pq_poll.is_sealed_request({"host_id": "x", "messages": []})


FEATURES = {"sealed": ["/api/agent/auth", "/api/host/register"], "token_in_channel": 1}


def test_an_older_server_document_is_legacy_and_seals_only_backup_secrets(server):
    published = _published(server)
    assert published.legacy and not published.token_in_channel()
    assert published.seals("/api/agent/backup-key")
    assert not published.seals("/api/host/register")


def test_features_travel_signed(server):
    signing, poll_key, _keys, pin = server
    document = pq_poll.publication(poll_key, signing, FEATURES)
    published = pq_poll.verify_publication(document, pin)
    assert not published.legacy and published.token_in_channel()
    assert published.seals("/api/host/register")
    assert not published.seals("/api/agent/backup-key")  # only what it lists


def test_stripping_the_features_breaks_the_signature(server):
    """A middleman cannot make a current server look older to reach the
    agent's fallback: the features are inside the signed body."""
    signing, poll_key, _keys, pin = server
    document = pq_poll.publication(poll_key, signing, FEATURES)
    body = json.loads(document["body"])
    del body["features"]
    document["body"] = json.dumps(body)
    with pytest.raises(pq_channel.ChannelError):
        pq_poll.verify_publication(document, pin)


@pytest.mark.parametrize("features", [[], "x", {"sealed": "x"}])
def test_malformed_features_are_refused(server, features):
    signing, poll_key, _keys, pin = server
    with pytest.raises(pq_channel.ChannelError, match="features"):
        pq_poll.verify_publication(
            pq_poll.publication(poll_key, signing, features), pin
        )
