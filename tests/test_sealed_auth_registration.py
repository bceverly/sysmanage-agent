# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Registration and /api/agent/auth inside the post-quantum seal.

Registration's reply is the host token and its request may carry an
enrollment token; /api/agent/auth sends the host token and returns the
connection token.  Against a fake server that runs the REAL server half of
the seal, none of them crosses the wire readable, a server that cannot seal
gets the plain call only from an agent that does not insist on the channel,
and a key signed by anyone but the pinned server is refused.
"""

# pylint: disable=protected-access,redefined-outer-name

import json
from unittest.mock import Mock, patch

import pytest

from src.security import pq_channel, pq_poll
from src.sysmanage_agent.communication import pq_link, sealed_rest
from src.sysmanage_agent.core.auth_helper import AuthenticationHelper, AuthRateLimited
from src.sysmanage_agent.registration import client_registration as cr

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

HOST_TOKEN = "host-secret-of-this-host"
ENROLLMENT = "enrollment-secret"


class _Response:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    async def json(self, **_kwargs):
        return self._body

    async def text(self):
        return json.dumps(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


class FakeServer:
    """GET pq-poll-key, POST /api/agent/sealed (sealed) or the plain path."""

    def __init__(self, answer, signing=None, can_seal=True):
        self.answer = answer  # (status, body) the handler returns
        self.signing = signing or pq_channel.modules()[1].MLDSA87PrivateKey.generate()
        self.poll_key = pq_poll.PollKey.generate()
        self.can_seal = can_seal
        self.wire = []  # everything that crossed the wire, both ways
        self.opened = []
        self.plain = []

    @property
    def pin(self):
        return pq_channel.key_sha256(self.signing.public_key().public_bytes_raw())

    def get(self, url, **_):
        assert url.endswith(sealed_rest.KEY_PATH)
        if not self.can_seal:
            return _Response(404, {})
        # As a current server publishes it: what it seals, signed (2026-12-11).
        features = {
            "sealed": ["/api/agent/auth", "/api/host/register"],
            "token_in_channel": 1,
        }
        return _Response(
            200, pq_poll.publication(self.poll_key, self.signing, features)
        )

    def post(
        self, url, json=None, headers=None, **_
    ):  # pylint: disable=redefined-outer-name
        status, body = self.answer
        if not url.endswith(sealed_rest.SEALED_PATH):
            self.plain.append({"url": url, "headers": headers, "body": json})
            return _Response(status, body)
        text, reply = pq_poll.open_request({self.poll_key.kid: self.poll_key}, json)
        self.opened.append(__import__("json").loads(text))
        sealed = reply.seal(__import__("json").dumps({"status": status, "body": body}))
        self.wire += [json, sealed]
        return _Response(200, sealed)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


@pytest.fixture(autouse=True)
def _fresh_cache():
    sealed_rest._keys.clear()
    yield
    sealed_rest._keys.clear()


def _endpoint():
    endpoint = Mock()
    endpoint.rest_url = lambda path: "https://s.example" + path
    endpoint.proxy.return_value = None
    endpoint.session_kwargs.return_value = {}
    return endpoint


def _config(values=None):
    config = Mock()
    config.get = lambda key, default=None: (values or {}).get(key, default)
    return config


def _store(tmp_path):
    store = Mock()
    store.config_dir = str(tmp_path)
    store.load_pins.return_value = {}
    return store


# ---------------------------------------------------------------- /agent/auth


def _helper(tmp_path, values=None):
    agent = Mock()
    agent.config = _config(values)
    agent.cert_store = _store(tmp_path)
    agent.get_stored_host_id_sync.return_value = "host-42"
    agent.get_stored_host_token_sync.return_value = HOST_TOKEN
    return AuthenticationHelper(agent, Mock())


async def _auth(helper, server):
    with patch(
        "src.sysmanage_agent.core.auth_helper.ServerEndpoint",
        return_value=_endpoint(),
    ), patch(
        "src.sysmanage_agent.core.auth_helper.aiohttp.ClientSession",
        return_value=server,
    ):
        return await helper.get_auth_token()


@pytest.mark.asyncio
async def test_auth_sends_the_host_token_and_gets_its_token_sealed(tmp_path):
    server = FakeServer(
        (200, {"connection_token": "CONNECTION-TOKEN", "expires_in": 3600})
    )
    helper = _helper(tmp_path)
    assert await _auth(helper, server) == "CONNECTION-TOKEN"
    assert server.plain == []
    inner = server.opened[0]
    assert inner["path"] == "/api/agent/auth"
    assert inner["headers"]["x-host-token"] == HOST_TOKEN
    assert inner["headers"]["x-host-id"] == "host-42"
    wire = json.dumps(server.wire)
    assert HOST_TOKEN not in wire and "CONNECTION-TOKEN" not in wire
    assert pq_link.pinned_key(helper.agent) == server.pin  # pinned on first use


@pytest.mark.asyncio
async def test_a_sealed_rate_limit_keeps_the_servers_wait(tmp_path):
    server = FakeServer((429, {"error": "Rate limit exceeded", "retry_after": 30}))
    with pytest.raises(AuthRateLimited) as limited:
        await _auth(_helper(tmp_path), server)
    assert 30 <= limited.value.retry_after <= 36


@pytest.mark.asyncio
async def test_auth_is_plain_only_for_an_agent_that_does_not_insist(tmp_path):
    server = FakeServer((200, {"connection_token": "t"}), can_seal=False)
    assert await _auth(_helper(tmp_path), server) == "t"
    assert server.plain[0]["headers"]["x-host-token"] == HOST_TOKEN


@pytest.mark.asyncio
async def test_a_pinned_agent_never_sends_its_host_token_plain(tmp_path):
    server = FakeServer((200, {"connection_token": "t"}), can_seal=False)
    helper = _helper(tmp_path, {pq_link.CONFIG_KEY: server.pin})
    with pytest.raises(pq_link.ChannelRefused, match="Not connecting.*seal requests"):
        await _auth(helper, server)
    assert server.plain == []


@pytest.mark.asyncio
async def test_auth_refuses_a_key_signed_by_someone_else(tmp_path):
    pinned = FakeServer((200, {}))
    impostor = FakeServer((200, {"connection_token": "t"}))
    helper = _helper(tmp_path, {pq_link.CONFIG_KEY: pinned.pin})
    with pytest.raises(pq_link.ChannelRefused):
        await _auth(helper, impostor)
    assert impostor.opened == [] and impostor.plain == []


# --------------------------------------------------------------- registration


def _registration(tmp_path, values=None):
    with patch(
        "src.sysmanage_agent.registration.client_registration.get_db_session"
    ) as session:
        empty = Mock()
        empty.query.return_value.filter.return_value.first.return_value = None
        session.return_value.__enter__.return_value = empty
        registration = cr.ClientRegistration(_config(values))
    registration._store_auth_data = Mock()
    return registration, _store(tmp_path)


async def _register(registration, store, server):
    with patch.object(cr, "default_store", return_value=store):
        return await registration._post_registration(
            server,
            _endpoint(),
            {"hostname": "h", "fqdn": "h.example", "enrollment_token": ENROLLMENT},
            True,
        )


@pytest.mark.asyncio
async def test_registration_travels_sealed_and_stores_the_host_token(tmp_path):
    server = FakeServer(
        (200, {"id": "host-42", "host_token": HOST_TOKEN, "approval_status": "pending"})
    )
    registration, store = _registration(tmp_path)
    assert await _register(registration, store, server) is True
    assert server.plain == []
    assert server.opened[0]["path"] == "/api/host/register"
    assert server.opened[0]["body"]["enrollment_token"] == ENROLLMENT
    wire = json.dumps(server.wire)
    assert HOST_TOKEN not in wire and ENROLLMENT not in wire
    registration._store_auth_data.assert_called_once_with(
        "host-42", HOST_TOKEN, "pending"
    )


@pytest.mark.asyncio
async def test_a_sealed_refusal_is_a_failed_registration(tmp_path):
    server = FakeServer((403, {"detail": "unknown enrollment token"}))
    registration, store = _registration(tmp_path)
    assert await _register(registration, store, server) is False
    registration._store_auth_data.assert_not_called()


@pytest.mark.asyncio
async def test_registration_with_a_pinning_token_refuses_an_impostor(tmp_path):
    pinned = FakeServer((200, {}))
    impostor = FakeServer((200, {"id": "x", "host_token": "y"}))
    token = "secret" + pq_link.TOKEN_MARKER + pinned.pin
    registration, store = _registration(tmp_path, {pq_link.TOKEN_KEY: token})
    with pytest.raises(pq_link.ChannelRefused):
        await _register(registration, store, impostor)
    assert impostor.opened == [] and impostor.plain == []
