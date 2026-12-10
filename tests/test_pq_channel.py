# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The post-quantum channel protocol (ROADMAP 28.23).

Identical in sysmanage (tests/test_pq_channel.py) and sysmanage-agent
(tests/test_pq_channel.py), like the module it tests.
"""

import base64
import json

import pytest

try:
    from backend.security import pq_channel
except ImportError:  # the agent repository
    from src.security import pq_channel


def _build_native_fallback():
    """Where cryptography has no ML-KEM / ML-DSA (OpenBSD's LibreSSL, ports on
    OpenSSL 3.0), build the C fallback the packages ship, so these tests run
    there too -- on the implementation those hosts really use."""
    # pylint: disable-next=import-outside-toplevel
    import subprocess  # nosec B404
    import sys  # pylint: disable=import-outside-toplevel

    build = pq_channel.__file__.replace("pq_channel.py", "pqnative/build.py")
    subprocess.run(  # nosec B603  # fixed arguments
        [sys.executable, "-I", build, "--check"], capture_output=True, check=False
    )
    pq_channel._pq_modules.cache_clear()  # pylint: disable=protected-access


if not pq_channel.supported():
    _build_native_fallback()
if not pq_channel.supported():
    pytest.skip(
        "no ML-KEM / ML-DSA here: neither cryptography's nor the C fallback",
        allow_module_level=True,
    )

# cryptography's, or the C fallback: whichever this host's channel uses.
mldsa = pq_channel.modules()[1]

ChannelError = pq_channel.ChannelError


@pytest.fixture(scope="module")
def server_key():
    return mldsa.MLDSA87PrivateKey.generate()


@pytest.fixture(scope="module")
def server_pin(server_key):
    return pq_channel.key_sha256(server_key.public_key().public_bytes_raw())


def _handshake(server_key, pinned):
    """Run all four frames; return ``(client_session, server_session)``."""
    client = pq_channel.ClientHandshake()
    server = pq_channel.ServerHandshake(server_key)
    server_hello = server.reply(client.hello())
    client_finish = client.finish(server_hello, pinned)
    server_finish, server_session = server.accept(client_finish)
    return client.complete(server_finish), server_session


def test_handshake_and_messages_both_ways(server_key, server_pin):
    client, server = _handshake(server_key, server_pin)
    for text in ('{"message_type": "heartbeat"}', '{"command": "reboot"}'):
        # open() advances the counters: called outside the asserts.
        received = server.open(client.seal(text))
        answered = client.open(server.seal(text))
        assert received == text
        assert answered == text


def test_sealed_frames_do_not_carry_the_message(server_key, server_pin):
    client, _server = _handshake(server_key, server_pin)
    frame = client.seal('{"secret": "hunter2"}')
    assert "hunter2" not in frame
    assert set(json.loads(frame)) == {pq_channel.DATA_KEY}


def test_first_contact_returns_the_key_to_pin(server_key, server_pin):
    client = pq_channel.ClientHandshake()
    server = pq_channel.ServerHandshake(server_key)
    client.finish(server.reply(client.hello()), None)
    assert client.server_key_sha256 == server_pin


def test_a_middleman_with_its_own_key_is_refused(server_pin):
    """The forged-certificate attacker: it can run the handshake, but only
    with an ML-DSA key of its own, which is not the pinned one."""
    middleman = pq_channel.ServerHandshake(mldsa.MLDSA87PrivateKey.generate())
    client = pq_channel.ClientHandshake()
    with pytest.raises(ChannelError, match="not pinned"):
        client.finish(middleman.reply(client.hello()), server_pin)


def test_a_middleman_reusing_the_servers_public_key_is_refused(server_key, server_pin):
    """Claiming the real server's public key does not help: the signature
    must be made with its private key."""
    middleman_key = mldsa.MLDSA87PrivateKey.generate()
    client = pq_channel.ClientHandshake()
    hello = json.loads(pq_channel.ServerHandshake(middleman_key).reply(client.hello()))
    body = json.loads(hello["body"])
    body["mldsa"] = base64.b64encode(
        server_key.public_key().public_bytes_raw()
    ).decode()
    hello["body"] = json.dumps(body)
    with pytest.raises(ChannelError, match="signature"):
        client.finish(json.dumps(hello), server_pin)


def test_a_swapped_ml_kem_key_breaks_the_signature(server_key, server_pin):
    """Replacing the server's ephemeral ML-KEM key (to decapsulate the
    agent's secret yourself) changes the signed body."""
    client = pq_channel.ClientHandshake()
    hello = json.loads(pq_channel.ServerHandshake(server_key).reply(client.hello()))
    body = json.loads(hello["body"])
    attacker = pq_channel.ServerHandshake(mldsa.MLDSA87PrivateKey.generate())
    attacker.reply(pq_channel.ClientHandshake().hello())
    body["mlkem"] = json.loads(attacker._body)[
        "mlkem"
    ]  # pylint: disable=protected-access
    hello["body"] = json.dumps(body)
    with pytest.raises(ChannelError, match="signature"):
        client.finish(json.dumps(hello), server_pin)


def test_a_signature_over_another_hello_is_refused(server_key, server_pin):
    """A server hello recorded from another connection does not replay."""
    old = pq_channel.ServerHandshake(server_key).reply(
        pq_channel.ClientHandshake().hello()
    )
    with pytest.raises(ChannelError, match="signature"):
        pq_channel.ClientHandshake().finish(old, server_pin)


def test_an_altered_client_finish_is_refused(server_key, server_pin):
    client = pq_channel.ClientHandshake()
    server = pq_channel.ServerHandshake(server_key)
    finish = json.loads(client.finish(server.reply(client.hello()), server_pin))
    ciphertext = bytearray(base64.b64decode(finish["ct"]))
    ciphertext[0] ^= 1
    finish["ct"] = base64.b64encode(bytes(ciphertext)).decode()
    # ML-KEM's implicit rejection yields another secret, so other keys: the
    # sealed confirmation no longer opens.
    with pytest.raises(ChannelError):
        server.accept(json.dumps(finish))


def test_a_forged_server_finish_is_refused(server_key, server_pin):
    client = pq_channel.ClientHandshake()
    server = pq_channel.ServerHandshake(server_key)
    client.finish(server.reply(client.hello()), server_pin)
    forged = json.dumps(
        {"smpq": "server_finish", "confirm": base64.b64encode(b"x" * 80).decode()}
    )
    with pytest.raises(ChannelError):
        client.complete(forged)


@pytest.mark.parametrize("field,value", [("v", 2), ("suite", "X25519-RSA")])
def test_another_version_or_suite_is_refused(server_key, field, value):
    hello = json.loads(pq_channel.ClientHandshake().hello())
    hello[field] = value
    with pytest.raises(ChannelError, match="version or suite"):
        pq_channel.ServerHandshake(server_key).reply(json.dumps(hello))


def test_replayed_frame_is_refused(server_key, server_pin):
    client, server = _handshake(server_key, server_pin)
    frame = client.seal('{"n": 1}')
    server.open(frame)
    with pytest.raises(ChannelError, match="authentication"):
        server.open(frame)


def test_reordered_frames_are_refused(server_key, server_pin):
    client, server = _handshake(server_key, server_pin)
    _first, second = client.seal('{"n": 1}'), client.seal('{"n": 2}')
    with pytest.raises(ChannelError):
        server.open(second)


def test_a_frame_for_the_other_direction_is_refused(server_key, server_pin):
    """Per-direction keys: a frame the agent sent cannot be reflected back."""
    client, _server = _handshake(server_key, server_pin)
    with pytest.raises(ChannelError):
        client.open(client.seal('{"n": 1}'))


def test_altered_ciphertext_is_refused(server_key, server_pin):
    client, server = _handshake(server_key, server_pin)
    outer = json.loads(client.seal('{"command": "ls"}'))
    raw = bytearray(base64.b64decode(outer[pq_channel.DATA_KEY]))
    raw[3] ^= 0x20
    outer[pq_channel.DATA_KEY] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(ChannelError):
        server.open(json.dumps(outer))


@pytest.mark.parametrize(
    "frame",
    [
        '{"message_type": "command", "data": {"command": "rm -rf /"}}',
        "not json",
        b'{"smpq_data": "AAAA"}',
        '{"smpq_data": "AAAA", "extra": 1}',
        '{"smpq_data": "***"}',
    ],
)
def test_plain_or_malformed_frames_after_the_handshake_are_refused(
    server_key, server_pin, frame
):
    client, _server = _handshake(server_key, server_pin)
    with pytest.raises(ChannelError):
        client.open(frame)


def test_sessions_are_independent(server_key, server_pin):
    """Fresh keys per connection: a frame from one connection is noise on
    another (and recording one tells nothing about the next)."""
    client_a, _ = _handshake(server_key, server_pin)
    _, server_b = _handshake(server_key, server_pin)
    with pytest.raises(ChannelError):
        server_b.open(client_a.seal('{"n": 1}'))


@pytest.mark.parametrize(
    "text,expected",
    [
        ("CLIENT_HELLO", True),  # built in the test: ids must be stable for xdist
        ('{"message_type": "system_info"}', False),
        ("[1, 2]", False),
        ("", False),
        (b"{}", False),
    ],
)
def test_is_client_hello(text, expected):
    if text == "CLIENT_HELLO":
        text = pq_channel.ClientHandshake().hello()
    assert pq_channel.is_client_hello(text) is expected


def test_oversized_handshake_frames_are_refused(server_key):
    with pytest.raises(ChannelError):
        pq_channel.ServerHandshake(server_key).reply("{" + " " * 70000 + "}")
