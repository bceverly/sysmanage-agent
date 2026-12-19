# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""``verify_ssl: false`` needs a pinned server key (ROADMAP 28.4, Bryan's
decision of 2026-12-18).

With certificate verification off and no pin, nothing tells the real server
from anyone in the network path, so the agent refuses to connect and says
how to fix it.  A pin configured in ``server.server_spki_sha256``, or the
pins this host stored at enrollment, keep it authenticated; with
``tls_inspection`` (which turns pinning off) it is refused either way.
"""

import ssl

import pytest

from src.security import client_tls
from src.security.certificate_store import CertificateStore
from src.security.server_pinning import PinMismatchError
from src.sysmanage_agent.core.server_endpoint import ServerEndpoint
from tests.mtls_support import LoopbackTlsServer, Pki, ServerConfig, spki_of


@pytest.fixture(autouse=True)
def _fresh_warnings():
    client_tls._warned.clear()  # pylint: disable=protected-access
    yield
    client_tls._warned.clear()  # pylint: disable=protected-access


@pytest.fixture
def pki():
    return Pki()


@pytest.fixture
def tls_cert(pki):
    return pki.issue("localhost", server=True)


def _connect(context, port):
    import socket  # pylint: disable=import-outside-toplevel

    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as conn:
            return conn.getpeercert(binary_form=True)


def _unverified(port, store, **server):
    settings = {"url": f"https://localhost:{port}"}
    settings.update(server)
    return ServerEndpoint(ServerConfig(settings, verify_ssl=False), store)


def test_no_pin_refuses_to_connect_with_one_clear_log_line(tmp_path, caplog):
    store = CertificateStore(str(tmp_path / "certs"))
    endpoint = _unverified(443, store)
    with caplog.at_level("ERROR"):
        with pytest.raises(client_tls.UnverifiedTlsRefused) as refused:
            endpoint.ssl_context()
        with pytest.raises(client_tls.UnverifiedTlsRefused):
            endpoint.ssl_context()
    assert "server.ca_bundle" in str(refused.value)
    assert "server.server_spki_sha256" in str(refused.value)
    errors = [r for r in caplog.records if "Refusing to connect" in r.getMessage()]
    assert len(errors) == 1


def test_a_configured_pin_lets_it_connect_to_that_server_only(pki, tls_cert, tmp_path):
    cert, key = tls_cert
    store = CertificateStore(str(tmp_path / "certs"))
    with LoopbackTlsServer(cert, key, tmp_path) as server:
        good = _unverified(server.port, store, server_spki_sha256=spki_of(cert))
        context = good.ssl_context()
        assert context.verify_mode == ssl.CERT_NONE
        assert _connect(context, server.port)
        bad = _unverified(server.port, store, server_spki_sha256=["2" * 64])
        with pytest.raises(PinMismatchError):
            _connect(bad.ssl_context(), server.port)


def test_a_pin_with_colons_and_capitals_is_accepted(tmp_path):
    pin = ":".join(["AB"] * 32)
    assert client_tls.configured_pins({"server_spki_sha256": pin}) == ["ab" * 32]


@pytest.mark.parametrize("bad", ["not-hex", "ab" * 31, ["ab" * 32, "zz"]])
def test_a_malformed_pin_is_an_error_not_ignored(bad):
    with pytest.raises(ValueError):
        client_tls.configured_pins({"server_spki_sha256": bad})


def test_pins_stored_at_enrollment_are_enough(pki, tls_cert, tmp_path):
    cert, key = tls_cert
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins(pki.sha256, [spki_of(cert)])
    with LoopbackTlsServer(cert, key, tmp_path) as server:
        assert _connect(_unverified(server.port, store).ssl_context(), server.port)


def test_tls_inspection_is_refused_even_with_a_pin(tmp_path):
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins("0" * 64, ["1" * 64])
    endpoint = _unverified(443, store, tls_inspection=True,
                           server_spki_sha256="ab" * 32)  # fmt: skip
    with pytest.raises(client_tls.UnverifiedTlsRefused):
        endpoint.ssl_context()


def test_verification_on_needs_no_pin(tmp_path):
    store = CertificateStore(str(tmp_path / "certs"))
    endpoint = ServerEndpoint(ServerConfig({"url": "https://e.example"}), store)
    assert endpoint.ssl_context().verify_mode == ssl.CERT_REQUIRED
