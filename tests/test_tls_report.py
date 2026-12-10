# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent relays the key exchange nginx negotiated (28.18)."""

import ssl
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from websockets.datastructures import Headers

from src.sysmanage_agent.communication import tls_report
from src.sysmanage_agent.communication.message_handler import MessageHandler


def test_the_group_comes_from_the_server_response_header():
    websocket = SimpleNamespace(
        response=SimpleNamespace(
            headers=Headers({"x-sysmanage-tls-group": "X25519MLKEM768"})
        )
    )
    report = tls_report.from_connection(websocket)
    assert report == {
        "group": "X25519MLKEM768",
        "library": ssl.OPENSSL_VERSION,
        "policy": None,
    }


def test_an_older_server_says_nothing():
    websocket = SimpleNamespace(response=SimpleNamespace(headers=Headers()))
    assert tls_report.from_connection(websocket)["group"] is None
    assert tls_report.from_connection(object())["group"] is None


def test_the_legacy_client_headers_are_read_too():
    websocket = SimpleNamespace(response_headers=Headers({tls_report.HEADER: "X25519"}))
    assert tls_report.from_connection(websocket)["group"] == "X25519"


def test_hybrid_groups():
    assert tls_report.is_post_quantum("X25519MLKEM768")
    assert tls_report.is_post_quantum("0x11EC")
    assert not tls_report.is_post_quantum("X25519")
    assert not tls_report.is_post_quantum(None)


def test_the_heartbeat_carries_the_report():
    agent = MagicMock()
    agent.tls_report = {"group": "X25519", "library": "OpenSSL 3.0.13"}
    agent.registration.get_system_info.return_value = {
        "hostname": "h",
        "ipv4": None,
        "ipv6": None,
    }
    handler = MessageHandler.__new__(MessageHandler)
    handler.agent = agent
    handler.logger = MagicMock()
    handler.activity = lambda: {}
    handler.create_message = lambda kind, payload: payload
    assert handler.create_heartbeat_message()["tls"] == agent.tls_report


class _Response:
    def __init__(self, status, headers):
        self.status = status
        self.headers = Headers(headers)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False


class _Session:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.urls = response, error, []

    def get(self, url, proxy=None):  # pylint: disable=unused-argument
        self.urls.append(url)
        if self.error:
            raise self.error
        return self.response


def _endpoint(base="https://sm.example"):
    return SimpleNamespace(rest_url=lambda path: base + path, proxy=lambda: None)


def test_a_server_that_requires_it_refuses_a_classical_connection():
    headers = {tls_report.HEADER: "X25519", tls_report.REQUIRED_HEADER: "r"}
    assert "requires post-quantum" in tls_report.refusal(Headers(headers))
    assert (
        tls_report.refusal(Headers(headers | {tls_report.HEADER: "X25519MLKEM768"}))
        is None
    )
    assert tls_report.refusal(Headers({tls_report.HEADER: "X25519"})) is None  # allowed
    assert tls_report.refusal(Headers(), status=426)  # an nginx gate with no headers


def test_a_fips_host_is_told_about_the_override(monkeypatch):
    from src.sysmanage_agent import crypto_policy

    headers = Headers({tls_report.REQUIRED_HEADER: "1", tls_report.HEADER: "X25519"})
    monkeypatch.setattr(crypto_policy, "_fips", lambda: True)
    monkeypatch.setattr(crypto_policy, "fips_override", lambda *a: False)
    assert "post_quantum_in_fips" in tls_report.refusal(headers)
    monkeypatch.setattr(crypto_policy, "fips_override", lambda *a: True)
    assert "Upgrade this agent" in tls_report.refusal(headers)
    monkeypatch.setattr(crypto_policy, "_fips", lambda: False)
    assert "post_quantum_in_fips" not in tls_report.refusal(headers)


@pytest.mark.asyncio
async def test_the_probe_asks_without_sending_anything_secret():
    session = _Session(
        _Response(426, {tls_report.HEADER: "X25519", tls_report.REQUIRED_HEADER: "r"})
    )
    assert await tls_report.probe(session, _endpoint())
    assert session.urls == ["https://sm.example/api/agent/server-identity"]


@pytest.mark.asyncio
async def test_the_probe_stays_out_of_the_way():
    ok = _Session(_Response(200, {tls_report.HEADER: "X25519MLKEM768"}))
    assert await tls_report.probe(ok, _endpoint()) is None
    plain = _Session(_Response(200, {}))
    assert await tls_report.probe(plain, _endpoint("http://dev:8080")) is None
    assert not plain.urls  # a plain-HTTP dev server is not asked
    broken = _Session(error=OSError("refused"))
    assert await tls_report.probe(broken, _endpoint()) is None
