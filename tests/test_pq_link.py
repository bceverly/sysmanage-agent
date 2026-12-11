# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's end of the post-quantum channel (ROADMAP 28.23)."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from src.security import pq_channel
from src.sysmanage_agent.communication import pq_link

if not pq_channel.supported():
    pytest.skip(
        "this cryptography's OpenSSL has no ML-KEM / ML-DSA", allow_module_level=True
    )

# pylint: disable-next=wrong-import-position,wrong-import-order
from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: E402


class FakeServer:
    """A websocket whose far end is a real ServerHandshake."""

    def __init__(self, key):
        self.handshake = pq_channel.ServerHandshake(key)
        self.inbox = asyncio.Queue()
        self.sent = []
        self.session = None
        self.closed = None

    async def send(self, text):
        self.sent.append(text)
        frame = json.loads(text)
        kind = frame.get("smpq")
        if kind == "client_hello":
            await self.inbox.put(self.handshake.reply(text))
        elif kind == "client_finish":
            finish, self.session = self.handshake.accept(text)
            await self.inbox.put(finish)

    async def recv(self):
        return await self.inbox.get()

    async def close(self, code=1000):
        self.closed = code


class SilentServer(FakeServer):
    """Accepts the hello and never answers (an old server)."""

    async def send(self, text):
        self.sent.append(text)


class Store:
    def __init__(self, path, pins=None):
        self.config_dir = path
        self._pins = pins

    def load_pins(self):
        return self._pins


class Config:
    def __init__(self, values=None):
        self.values = values or {}

    def get(self, key, default=None):
        return self.values.get(key, default)


def _agent(tmp_path, pins=None, config=None):
    return SimpleNamespace(
        cert_store=Store(tmp_path, pins),
        config=Config(config),
        auth_helper=SimpleNamespace(pq_channel_offered=1),
        tls_report={"group": "X25519MLKEM768"},
    )


@pytest.fixture(scope="module")
def key():
    return mldsa.MLDSA87PrivateKey.generate()


@pytest.fixture(scope="module")
def key_pin(key):
    return pq_channel.key_sha256(key.public_key().public_bytes_raw())


def _run(coro):
    return asyncio.run(coro)


def test_not_offered_and_never_used_connects_as_before(tmp_path, key):
    agent = _agent(tmp_path)
    server = FakeServer(key)
    assert _run(pq_link.secure(agent, server, 0)) is server
    assert server.sent == []
    assert pq_link.state(agent) == "not_offered"


def test_first_use_pins_the_key_and_seals_messages(tmp_path, key, key_pin):
    agent = _agent(tmp_path)
    server = FakeServer(key)
    secured = _run(pq_link.secure(agent, server, 1))
    assert isinstance(secured, pq_link.SecureClientSocket)
    assert pq_link.state(agent) == "authenticated"
    saved = json.loads((tmp_path / pq_link.PIN_FILE).read_text())
    assert saved == {"v": 1, "mldsa_sha256": key_pin}
    assert pq_link.required(agent)

    async def exchange():
        await secured.send('{"message_type": "heartbeat"}')
        assert "heartbeat" not in server.sent[-1]
        opened = server.session.open(server.sent[-1])
        assert opened == '{"message_type": "heartbeat"}'
        await server.inbox.put(server.session.seal('{"command": "x"}'))
        return await secured.recv()

    assert _run(exchange()) == '{"command": "x"}'


def test_a_pinned_agent_refuses_a_server_that_stops_offering(tmp_path, key):
    agent = _agent(tmp_path)
    _run(pq_link.secure(agent, FakeServer(key), 1))
    with pytest.raises(pq_link.ChannelRefused, match="did not offer"):
        _run(pq_link.secure(agent, FakeServer(key), 0))


def test_a_pinned_agent_refuses_another_key(tmp_path, key):
    agent = _agent(tmp_path)
    _run(pq_link.secure(agent, FakeServer(key), 1))
    middleman = FakeServer(mldsa.MLDSA87PrivateKey.generate())
    with pytest.raises(pq_link.ChannelRefused, match="not pinned"):
        _run(pq_link.secure(agent, middleman, 1))


def test_the_configured_key_wins_from_the_first_contact(tmp_path, key):
    """Set out of band, it means even the first connection trusts nothing
    classical: a middleman is refused before anything is pinned."""
    agent = _agent(tmp_path, config={pq_link.CONFIG_KEY: "AB" * 32})
    assert pq_link.required(agent)
    with pytest.raises(pq_link.ChannelRefused, match="not pinned"):
        _run(pq_link.secure(agent, FakeServer(key), 1))
    assert not (tmp_path / pq_link.PIN_FILE).exists()


def test_the_enrollment_token_fingerprint_pins_from_the_first_contact(
    tmp_path, key, key_pin
):
    """An agent enrolled with a token that carries the server's key trusts
    that key from its first connection, and refuses any other."""
    token = f"sme_secret{pq_link.TOKEN_MARKER}{key_pin}"
    agent = _agent(tmp_path, config={pq_link.TOKEN_KEY: token})
    assert pq_link.required(agent)
    assert pq_link.pinned_key(agent) == key_pin
    middleman = FakeServer(mldsa.MLDSA87PrivateKey.generate())
    with pytest.raises(pq_link.ChannelRefused, match="not pinned"):
        _run(pq_link.secure(agent, middleman, 1))
    # The real server's key is accepted.
    _run(pq_link.secure(agent, FakeServer(key), 1))


def test_a_token_without_a_fingerprint_changes_nothing(tmp_path):
    agent = _agent(tmp_path, config={pq_link.TOKEN_KEY: "sme_secret"})
    assert not pq_link.required(agent)
    assert pq_link.pinned_key(agent) is None


@pytest.mark.parametrize(
    "token, expected",
    [
        ("sme_x.pq1." + "AB" * 32, "ab" * 32),
        ("sme_x.pq1.nothex", None),
        ("sme_x.pq1." + "ab" * 31, None),
        ("sme_x", None),
        (None, None),
    ],
)
def test_token_fingerprint(token, expected):
    assert pq_link.token_fingerprint(token) == expected


def test_the_identity_statement_pin_is_used(tmp_path, key, key_pin):
    agent = _agent(tmp_path, pins={"pq_sha256": key_pin.upper()})
    assert not pq_link.required(agent)  # a 3.16 server pinned it, no channel yet
    _run(pq_link.secure(agent, FakeServer(key), 1))
    middleman = _agent(tmp_path / "other", pins={"pq_sha256": key_pin})
    (tmp_path / "other").mkdir()
    with pytest.raises(pq_link.ChannelRefused):
        _run(
            pq_link.secure(middleman, FakeServer(mldsa.MLDSA87PrivateKey.generate()), 1)
        )


def test_an_unreadable_pin_fails_closed(tmp_path, key):
    (tmp_path / pq_link.PIN_FILE).write_text("{not json")
    agent = _agent(tmp_path)
    assert pq_link.required(agent)
    with pytest.raises(pq_link.ChannelRefused, match="unreadable"):
        _run(pq_link.secure(agent, FakeServer(key), 1))


def test_a_server_that_never_answers_times_out(tmp_path, key, monkeypatch):
    monkeypatch.setattr(pq_link, "HANDSHAKE_TIMEOUT_SECONDS", 0.05)
    with pytest.raises(pq_link.ChannelRefused, match="could not be established"):
        _run(pq_link.secure(_agent(tmp_path), SilentServer(key), 1))


def test_without_ml_kem_the_agent_connects_unless_required(tmp_path, key, monkeypatch):
    monkeypatch.setattr(pq_channel, "supported", lambda: False)
    agent = _agent(tmp_path)
    server = FakeServer(key)
    assert _run(pq_link.secure(agent, server, 1)) is server
    assert pq_link.state(agent) == "offered_unsupported"
    (tmp_path / pq_link.PIN_FILE).write_text('{"v": 1, "mldsa_sha256": "ab"}')
    with pytest.raises(pq_link.ChannelRefused, match="no ML-KEM"):
        _run(pq_link.secure(agent, server, 1))


def test_an_injected_frame_closes_the_connection(tmp_path, key):
    agent = _agent(tmp_path)
    server = FakeServer(key)
    secured = _run(pq_link.secure(agent, server, 1))

    async def inject():
        await server.inbox.put('{"message_type": "command", "data": {}}')
        await secured.recv()

    with pytest.raises(pq_link.ChannelRefused):
        _run(inject())
    assert server.closed == 4430


def test_connect_records_the_state_in_the_tls_report(tmp_path, key):
    agent = _agent(tmp_path)
    _run(pq_link.connect(agent, FakeServer(key)))
    assert agent.tls_report["channel"] == "authenticated"


def test_secure_socket_passes_everything_else_through(tmp_path, key):
    server = FakeServer(key)
    server.response = "headers"
    secured = _run(pq_link.secure(_agent(tmp_path), server, 1))
    assert secured.response == "headers"


def test_the_pin_reset_forgets_the_channel_pin(tmp_path, key):
    """The documented recovery for a replaced server must clear this pin too."""
    from src.security.certificate_store import (  # pylint: disable=import-outside-toplevel
        CertificateStore,
    )

    agent = _agent(tmp_path)
    _run(pq_link.secure(agent, FakeServer(key), 1))
    store = CertificateStore(config_dir=str(tmp_path))
    assert store.pq_channel_pin_path == tmp_path / pq_link.PIN_FILE
    assert store.clear_pins() is True
    assert not pq_link.required(agent)


def test_a_changed_key_says_how_to_recover(tmp_path, key):
    agent = _agent(tmp_path)
    _run(pq_link.secure(agent, FakeServer(key), 1))
    with pytest.raises(pq_link.ChannelRefused, match="pin reset"):
        _run(pq_link.secure(agent, FakeServer(mldsa.MLDSA87PrivateKey.generate()), 1))


# ------------------------------------------- the connection token in the channel


def _offering(agent, offered=1, token_in_channel=1, legacy=False):
    agent.auth_helper = SimpleNamespace(
        pq_channel_offered=offered,
        pq_channel_token=token_in_channel,
        pq_server_legacy=legacy,
    )
    return agent


def test_the_token_stays_out_of_the_url_and_goes_sealed(tmp_path, key):
    agent = _offering(_agent(tmp_path))
    url, token = pq_link.socket_url(agent, "wss://s/api/agent/connect", "T0KEN")
    assert url == "wss://s/api/agent/connect" and token == "T0KEN"
    server = FakeServer(key)
    _run(pq_link.connect(agent, server, token))
    # Hello and finish in the clear (no token in them), then the token sealed.
    assert not any("T0KEN" in frame for frame in server.sent)
    first = json.loads(server.session.open(server.sent[-1]))
    assert first == {"message_type": pq_link.TOKEN_MESSAGE, "token": "T0KEN"}


def test_an_older_server_gets_the_token_in_the_url(tmp_path):
    agent = _offering(_agent(tmp_path), token_in_channel=0)
    url, token = pq_link.socket_url(agent, "wss://s/c", "T")
    assert url == "wss://s/c?token=T" and token is None


def test_without_the_channel_the_token_goes_in_the_url(tmp_path, monkeypatch):
    agent = _offering(_agent(tmp_path), offered=0)
    assert pq_link.socket_url(agent, "wss://s/c", "T") == ("wss://s/c?token=T", None)
    monkeypatch.setattr(pq_channel, "supported", lambda: False)
    agent = _offering(_agent(tmp_path))
    assert pq_link.socket_url(agent, "wss://s/c", "T") == ("wss://s/c?token=T", None)


def test_an_insisting_agent_never_puts_the_token_in_the_url(tmp_path, monkeypatch):
    (tmp_path / pq_link.PIN_FILE).write_text('{"v": 1, "mldsa_sha256": "ab"}')
    # The server takes no token in the channel: refused, before connecting.
    agent = _offering(_agent(tmp_path), token_in_channel=0)
    with pytest.raises(pq_link.ChannelRefused, match="connection token inside"):
        pq_link.socket_url(agent, "wss://s/c", "T")
    # The server stopped offering the channel: refused with that reason.
    agent = _offering(_agent(tmp_path), offered=0)
    with pytest.raises(pq_link.ChannelRefused, match="did not offer"):
        pq_link.socket_url(agent, "wss://s/c", "T")
    monkeypatch.setattr(pq_channel, "supported", lambda: False)
    agent = _offering(_agent(tmp_path))
    with pytest.raises(pq_link.ChannelRefused, match="no ML-KEM"):
        pq_link.socket_url(agent, "wss://s/c", "T")


def test_the_token_is_never_sent_on_a_plain_socket(tmp_path, key):
    agent = _offering(_agent(tmp_path), offered=0)
    server = FakeServer(key)
    with pytest.raises(pq_link.ChannelRefused):
        _run(pq_link.connect(agent, server, "T"))
    assert server.sent == []


def test_a_pinned_agent_puts_the_token_in_the_url_only_for_an_older_server(
    tmp_path, caplog
):
    """Server 3.16.0.5 cannot take the token in the channel; its own signed
    poll key says it is older (pq_server_legacy).  An agent that pinned the
    key on first use connects (the channel still opens, pinned) and says to
    upgrade the server; it refuses when the server is not known to be older."""
    (tmp_path / pq_link.PIN_FILE).write_text('{"v": 1, "mldsa_sha256": "ab"}')
    agent = _offering(_agent(tmp_path), token_in_channel=0, legacy=True)
    assert pq_link.socket_url(agent, "wss://s/c", "T") == ("wss://s/c?token=T", None)
    assert "Upgrade the SysManage server" in caplog.text
    agent = _offering(_agent(tmp_path), token_in_channel=0, legacy=False)
    with pytest.raises(pq_link.ChannelRefused, match="connection token inside"):
        pq_link.socket_url(agent, "wss://s/c", "T")


def test_an_agent_told_to_require_the_channel_never_falls_back(tmp_path):
    agent = _offering(
        _agent(tmp_path, config={pq_link.CONFIG_KEY: "ab" * 32}),
        token_in_channel=0,
        legacy=True,
    )
    with pytest.raises(pq_link.ChannelRefused, match="connection token inside"):
        pq_link.socket_url(agent, "wss://s/c", "T")
