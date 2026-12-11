# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""Agent REST calls that return secrets travel inside the post-quantum seal
(communication/sealed_rest.py): a backup run's keys, cloud passwords and
credentials.  Against a fake server running the REAL server half of the seal.
"""

# pylint: disable=protected-access

import json
from unittest.mock import AsyncMock, Mock

import pytest

from src.security import pq_channel, pq_poll
from src.sysmanage_agent.backup import key_files
from src.sysmanage_agent.communication import pq_link, sealed_rest

if not pq_channel.supported():
    pytest.skip("no ML-KEM / ML-DSA here", allow_module_level=True)

SECRET = f"-----{key_files._ARMORED}-----\nsecret material\n"


class _Response:
    def __init__(self, status, body):
        self.status, self._body = status, body

    async def json(self, **_kwargs):
        return self._body

    async def text(self):
        return json.dumps(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


class FakeServer:
    """GET pq-poll-key and POST /api/agent/sealed, dispatching opened calls
    to ``handlers`` (path -> function(inner) -> (status, body))."""

    def __init__(self, handlers, can_seal=True, features=None):
        self.signing = pq_channel.modules()[1].MLDSA87PrivateKey.generate()
        self.key = pq_poll.PollKey.generate()
        self.handlers, self.can_seal = handlers, can_seal
        # None = an older server (3.16.0.5): no signed ``features``.
        self.features = features
        self.envelopes, self.plain = [], []

    @property
    def pin(self):
        return pq_channel.key_sha256(self.signing.public_key().public_bytes_raw())

    def get(self, _url, **_):
        if not self.can_seal:
            return _Response(404, {})
        return _Response(
            200, pq_poll.publication(self.key, self.signing, self.features)
        )

    def post(self, url, json=None, **kwargs):  # pylint: disable=redefined-outer-name
        if not url.endswith(sealed_rest.SEALED_PATH):
            self.plain.append((url, json, kwargs))
            return _Response(200, {"keys": [SECRET]})
        self.envelopes.append(json)
        text, reply = pq_poll.open_request({self.key.kid: self.key}, json)
        inner = __import__("json").loads(text)
        status, body = self.handlers[inner["path"]](inner)
        return _Response(
            200, reply.seal(__import__("json").dumps({"status": status, "body": body}))
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False


@pytest.fixture(autouse=True)
def _fresh_cache():
    sealed_rest._keys.clear()
    yield
    sealed_rest._keys.clear()


@pytest.fixture
def endpoint(monkeypatch):
    from src.sysmanage_agent.core import server_endpoint  # noqa: PLC0415

    class Endpoint:
        def __init__(self, _config=None):
            pass

        def rest_url(self, path):
            return "https://server" + path

        def proxy(self):
            return None

        def session_kwargs(self):
            return {}

    monkeypatch.setattr(server_endpoint, "ServerEndpoint", Endpoint)
    return Endpoint()


def _agent(tmp_path, config=None):
    agent = Mock()
    agent.config.get = lambda key, default=None: (config or {}).get(key, default)
    agent.cert_store.config_dir = str(tmp_path)
    agent.cert_store.load_pins.return_value = {}
    agent.get_auth_token = AsyncMock(return_value="conn-token")
    agent.get_stored_host_token = AsyncMock(return_value="host-secret")
    agent.registration_manager.get_host_approval_from_db.return_value = Mock(
        host_id="host-1"
    )
    return agent


@pytest.mark.asyncio
async def test_the_backup_key_comes_back_sealed(tmp_path, endpoint):
    seen = []

    def release(inner):
        seen.append(inner)
        return 200, {"keys": [SECRET]}

    server = FakeServer({"/api/agent/backup-key": release})
    agent = _agent(tmp_path)
    keys = await key_files.fetch(agent, "run-1", session_factory=lambda: server)
    assert keys == [SECRET] and server.plain == []
    assert seen[0]["host_token"] == "host-secret"
    assert seen[0]["authorization"] == "Bearer conn-token"
    assert seen[0]["body"] == {"host_id": "host-1", "run_id": "run-1"}
    assert "host-secret" not in json.dumps(server.envelopes)
    assert pq_link.pinned_key(agent) == server.pin  # first contact pins


@pytest.mark.asyncio
async def test_a_refusal_inside_the_seal_keeps_its_status(tmp_path, endpoint):
    server = FakeServer(
        {"/api/agent/backup-key": lambda _i: (409, {"detail": "already released"})}
    )
    with pytest.raises(key_files.KeyFetchError, match="409.*already released"):
        await key_files.fetch(_agent(tmp_path), "run-1", session_factory=lambda: server)


@pytest.mark.asyncio
async def test_an_insisting_agent_never_fetches_secrets_plain(tmp_path, endpoint):
    server = FakeServer({}, can_seal=False)
    agent = _agent(tmp_path, {"security.server_pq_key_sha256": server.pin})
    with pytest.raises(pq_link.ChannelRefused):
        await sealed_rest.post(
            agent, server, endpoint, "/api/agent/backup-key", {"run_id": "r"}
        )
    assert server.plain == []


@pytest.mark.asyncio
async def test_an_impostor_key_is_refused_before_anything_is_sent(tmp_path, endpoint):
    pinned = FakeServer({})
    impostor = FakeServer({"/api/agent/backup-key": lambda _i: (200, {})})
    agent = _agent(tmp_path, {"security.server_pq_key_sha256": pinned.pin})
    with pytest.raises(pq_link.ChannelRefused):
        await sealed_rest.post(
            agent, impostor, endpoint, "/api/agent/backup-key", {"run_id": "r"}
        )
    assert impostor.envelopes == [] and impostor.plain == []


@pytest.mark.asyncio
async def test_an_older_server_is_asked_plain_by_an_agent_that_does_not_insist(
    tmp_path, endpoint
):
    server = FakeServer({}, can_seal=False)
    status, body = await sealed_rest.post(
        _agent(tmp_path), server, endpoint, "/api/agent/backup-key", {"run_id": "r"}
    )
    assert (status, body) == (200, {"keys": [SECRET]})
    assert server.plain[0][2]["headers"]["X-Host-Token"] == "host-secret"


@pytest.mark.asyncio
async def test_a_cached_key_is_not_reused_once_a_different_key_is_pinned(
    tmp_path, endpoint
):
    """A key checked under one pin is never trusted under another."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = FakeServer({"/api/agent/backup-key": lambda _i: (200, {"keys": [SECRET]})})
    await sealed_rest.post(
        _agent(tmp_path / "a"), first, endpoint, "/api/agent/backup-key", {}
    )
    other = FakeServer({})
    agent = _agent(tmp_path / "b", {"security.server_pq_key_sha256": other.pin})
    with pytest.raises(pq_link.ChannelRefused):
        await sealed_rest.post(agent, first, endpoint, "/api/agent/backup-key", {})


@pytest.mark.asyncio
async def test_a_401_fetches_a_fresh_connection_token_and_tries_once_more(
    tmp_path, endpoint
):
    """The server serves a key-enrolled host only with a connection token
    issued to that host: one from before that rule is refused until replaced."""
    seen = []

    def release(inner):
        seen.append(inner["authorization"])
        if len(seen) == 1:
            return 401, {"detail": "Invalid or expired connection token"}
        return 200, {"keys": [SECRET]}

    server = FakeServer({"/api/agent/backup-key": release})
    agent = _agent(tmp_path)
    agent.get_auth_token = AsyncMock(side_effect=["old-token", "new-token"])
    keys = await key_files.fetch(agent, "run-1", session_factory=lambda: server)
    assert keys == [SECRET]
    assert seen == ["Bearer old-token", "Bearer new-token"]
    agent.auth_helper.invalidate_auth_token.assert_called_once()


@pytest.mark.asyncio
async def test_a_second_401_is_returned_not_retried_forever(tmp_path, endpoint):
    calls = []

    def refuse(inner):
        calls.append(inner)
        return 401, {"detail": "nope"}

    server = FakeServer({"/api/agent/backup-key": refuse})
    agent = _agent(tmp_path)
    status, _ = await sealed_rest.post(
        agent, server, endpoint, "/api/agent/backup-key", {"run_id": "r"}
    )
    assert status == 401 and len(calls) == 2


REGISTER = "/api/host/register"
MODERN = {"sealed": [REGISTER, "/api/agent/auth"], "token_in_channel": 1}


@pytest.mark.asyncio
async def test_an_older_server_gets_registration_over_tls_only_and_a_warning(
    tmp_path, endpoint, caplog
):
    """Server 3.16.0.5 seals only the backup-secret calls and its signed poll
    key says nothing about features: agent 3.16.0.9 sealed its registration
    anyway, got "malformed" and never registered (production, 2026-12-11)."""
    server = FakeServer({})
    status, body = await sealed_rest.call(
        _agent(tmp_path), server, endpoint, REGISTER, {"hostname": "h"}
    )
    assert (status, body) == (200, {"keys": [SECRET]})
    assert server.plain[0][0].endswith(REGISTER) and server.envelopes == []
    assert "Upgrade the SysManage server" in caplog.text


@pytest.mark.asyncio
async def test_an_agent_told_to_require_the_channel_never_registers_plain(
    tmp_path, endpoint
):
    server = FakeServer({})
    agent = _agent(tmp_path, {"security.server_pq_key_sha256": server.pin})
    with pytest.raises(pq_link.ChannelRefused, match="Upgrade the SysManage server"):
        await sealed_rest.call(agent, server, endpoint, REGISTER, {"hostname": "h"})
    assert server.plain == []


@pytest.mark.asyncio
async def test_a_server_that_says_it_seals_registration_gets_it_sealed(
    tmp_path, endpoint
):
    server = FakeServer(
        {REGISTER: lambda _i: (200, {"host_token": "t"})}, features=MODERN
    )
    status, body = await sealed_rest.call(
        _agent(tmp_path), server, endpoint, REGISTER, {"hostname": "h"}
    )
    assert (status, body) == (200, {"host_token": "t"})
    assert server.plain == [] and len(server.envelopes) == 1


@pytest.mark.asyncio
async def test_an_older_document_from_a_server_that_said_more_is_refused(
    tmp_path, endpoint
):
    """The fallback must not be reachable by replaying a signed document from
    before the server's upgrade (they stay valid up to a day) or by a
    downgrade: once a key has said what it seals, it must keep saying so."""
    server = FakeServer({REGISTER: lambda _i: (200, {})}, features=MODERN)
    agent = _agent(tmp_path)
    await sealed_rest.call(agent, server, endpoint, REGISTER, {"hostname": "h"})
    assert pq_link.features_seen(agent, server.pin)
    sealed_rest._keys.clear()
    server.features = None  # the same key, an older-style document
    with pytest.raises(pq_link.ChannelRefused, match="replaying an old document"):
        await sealed_rest.call(agent, server, endpoint, REGISTER, {"hostname": "h"})
    assert server.plain == []


@pytest.mark.asyncio
async def test_the_ratchet_survives_a_rewritten_pin(tmp_path, endpoint):
    server = FakeServer({REGISTER: lambda _i: (200, {})}, features=MODERN)
    agent = _agent(tmp_path)
    await sealed_rest.call(agent, server, endpoint, REGISTER, {"hostname": "h"})
    pq_link.remember_key(agent, server.pin, server.pin)  # rewrites the pin file
    assert pq_link.features_seen(agent, server.pin)
