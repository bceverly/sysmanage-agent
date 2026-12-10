# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The agent's sealed polling (http_polling.py + security/pq_poll.py).

Against a fake server that runs the REAL server half of the seal: polls go
sealed with the tokens inside, a rotated key is fetched again, and an agent
that insists on the channel never falls back to plain polling -- refusing the
WebSocket upgrade must not be a way round the channel.
"""

# pylint: disable=protected-access,redefined-outer-name

import json
from unittest.mock import AsyncMock, Mock

import pytest

from src.security import pq_channel, pq_poll
from src.sysmanage_agent.communication import pq_link, sealed_rest
from src.sysmanage_agent.communication.http_polling import HttpPollingTransport

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)


class _Response:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    async def json(self):
        return self._body

    async def text(self):
        return json.dumps(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


class FakeServer:
    """GET pq-poll-key and POST poll-sealed, with pq_poll's server half."""

    def __init__(self, signing=None, can_seal=True):
        self.signing = signing or pq_channel.modules()[1].MLDSA87PrivateKey.generate()
        self.poll_key = pq_poll.PollKey.generate()
        self.keys = {self.poll_key.kid: self.poll_key}
        self.can_seal = can_seal
        self.received = []
        self.envelopes = []
        self.plain_posts = 0
        self.rotate_next = False

    @property
    def pin(self):
        return pq_channel.key_sha256(self.signing.public_key().public_bytes_raw())

    def get(self, url, **_):
        if not self.can_seal:
            return _Response(404, {})
        assert url.endswith("/api/agent/pq-poll-key")
        return _Response(200, pq_poll.publication(self.poll_key, self.signing))

    def post(self, url, json=None, **_):  # pylint: disable=redefined-outer-name
        if url.endswith("/api/agent/poll"):
            self.plain_posts += 1
            return _Response(200, {"messages": [], "poll_interval": 5})
        self.envelopes.append(json)
        if self.rotate_next:
            self.rotate_next = False
            self.poll_key = pq_poll.PollKey.generate()
            self.keys = {self.poll_key.kid: self.poll_key}
        try:
            text, reply = pq_poll.open_request(self.keys, json)
        except pq_poll.StaleKey:
            return _Response(409, {"detail": {"code": "pq_poll_key_stale"}})
        inner = __import__("json").loads(text)
        self.received.append(inner)
        answer = {
            "messages": [{"message_id": "m1", "message_type": "noop", "data": {}}],
            "poll_interval": 7,
        }
        return _Response(200, reply.seal(__import__("json").dumps(answer)))


@pytest.fixture(autouse=True)
def _fresh_cache():
    sealed_rest._keys.clear()
    yield
    sealed_rest._keys.clear()


def _agent(tmp_path, config=None):
    agent = Mock()
    agent.logger = Mock()
    agent.config.get = lambda key, default=None: (config or {}).get(key, default)
    agent.cert_store.config_dir = str(tmp_path)
    agent.cert_store.load_pins.return_value = {}
    agent.get_auth_token = AsyncMock(return_value="conn-token")
    agent.get_stored_host_token = AsyncMock(return_value="host-secret")
    agent.message_handler._dispatch_received_message = AsyncMock()
    agent.message_handler.queue_manager.dequeue_messages.return_value = []
    return agent


def _endpoint():
    endpoint = Mock()
    endpoint.rest_url = lambda path: "https://s.example" + path
    endpoint.proxy.return_value = None
    return endpoint


@pytest.mark.asyncio
async def test_polls_are_sealed_with_the_tokens_inside(tmp_path):
    server, agent = FakeServer(), _agent(tmp_path)
    transport = HttpPollingTransport(agent)
    interval = await transport.poll_once(server, _endpoint(), "host-42")
    assert interval == 7 and server.plain_posts == 0
    assert server.received[0]["authorization"] == "Bearer conn-token"
    assert server.received[0]["host_token"] == "host-secret"
    assert server.received[0]["poll"]["host_id"] == "host-42"
    assert "host-secret" not in json.dumps(server.envelopes[0])
    agent.message_handler._dispatch_received_message.assert_awaited_once()


@pytest.mark.asyncio
async def test_first_contact_pins_the_servers_key(tmp_path):
    server, agent = FakeServer(), _agent(tmp_path)
    await HttpPollingTransport(agent).poll_once(server, _endpoint(), "host-42")
    assert pq_link.pinned_key(agent) == server.pin
    assert pq_link.required(agent)  # from now on, polls must be sealed


@pytest.mark.asyncio
async def test_a_key_signed_by_someone_else_is_refused(tmp_path):
    pinned = FakeServer()
    impostor, agent = FakeServer(), _agent(
        tmp_path, {"security.server_pq_key_sha256": pinned.pin}
    )
    with pytest.raises(pq_link.ChannelRefused):
        await HttpPollingTransport(agent).poll_once(impostor, _endpoint(), "host-42")
    assert impostor.envelopes == [] and impostor.plain_posts == 0


@pytest.mark.asyncio
async def test_a_rotated_key_is_fetched_again(tmp_path):
    server, agent = FakeServer(), _agent(tmp_path)
    transport = HttpPollingTransport(agent)
    await transport.poll_once(server, _endpoint(), "host-42")
    server.rotate_next = True
    assert await transport.poll_once(server, _endpoint(), "host-42") == 7
    assert len(server.received) == 2


@pytest.mark.asyncio
async def test_an_insisting_agent_never_polls_plain(tmp_path):
    """A middleman cannot downgrade: refuse the upgrade AND hide the seal."""
    server = FakeServer(can_seal=False)
    agent = _agent(tmp_path, {"security.server_pq_key_sha256": server.pin})
    with pytest.raises(pq_link.ChannelRefused, match="Not polling.*seal polls"):
        await HttpPollingTransport(agent).poll_once(server, _endpoint(), "host-42")
    assert server.plain_posts == 0


@pytest.mark.asyncio
async def test_an_older_server_is_polled_plain_by_an_agent_that_does_not_insist(
    tmp_path,
):
    server, agent = FakeServer(can_seal=False), _agent(tmp_path)
    await HttpPollingTransport(agent).poll_once(server, _endpoint(), "host-42")
    assert server.plain_posts == 1


@pytest.mark.asyncio
async def test_a_forged_answer_is_refused(tmp_path):
    server, agent = FakeServer(), _agent(tmp_path)
    original = server.post

    def forged(url, json=None, **kwargs):  # pylint: disable=redefined-outer-name
        response = original(url, json=json, **kwargs)
        body = dict(response._body)
        raw = bytearray(pq_channel._b64d(body["data"]))
        raw[0] ^= 1
        body["data"] = pq_channel._b64e(bytes(raw))
        return _Response(200, body)

    server.post = forged
    with pytest.raises(pq_link.ChannelRefused):
        await HttpPollingTransport(agent).poll_once(server, _endpoint(), "host-42")
    agent.message_handler._dispatch_received_message.assert_not_awaited()
