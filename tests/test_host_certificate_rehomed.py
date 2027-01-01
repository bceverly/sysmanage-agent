# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A certificate issued to another host id is replaced, not presented forever.

nextcloud, 2026-12-27: moved from a laptop to a VM, its old host deleted on
the server and the new registration approved.  The agent kept presenting the
certificate issued to the deleted host (subject OU = the old host id); the
server refused it on every connection (host_certificate_invalid, never
lifted) and the host stayed down until the pair was moved aside by hand.
"""

# pylint: disable=redefined-outer-name,protected-access

import asyncio
from datetime import timedelta
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from src.security import client_tls
from src.security.certificate_store import CertificateStore
from src.sysmanage_agent.registration import host_certificate
from src.sysmanage_agent.registration.host_certificate import HostCertificateManager
from tests.mtls_support import NOW, Pki, key_pem, pem
from tests.test_host_certificate import _agent, _issuing, _run, _Session

THIS_HOST = "0b6f6c5e-1111-4222-8333-444455556666"  # what _agent() is approved as
OLD_HOST = "9d6cd2cf-8a2d-4336-8bf5-f70cca09073c"


@pytest.fixture(autouse=True)
def _isolated():
    client_tls._warned.clear()
    yield
    client_tls.set_listener(None)


@pytest.fixture
def pki():
    return Pki()


@pytest.fixture
def store(tmp_path):
    return CertificateStore(str(tmp_path / "certs"))


def _put_for_host(store, pki, host_id):
    """Store a current certificate shaped like the server's: OU = host id."""
    key = ec.generate_private_key(ec.SECP384R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, "nextcloud.example.com"),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, host_id),
                ]
            )
        )
        .issuer_name(pki.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=200))
        .sign(pki.key, hashes.SHA256())
    )
    store.store_issued(pem(cert), key_pem(key), pem(pki.cert))
    store.save_pins(pki.sha256, ["a" * 64])
    return cert


def test_another_hosts_certificate_is_discarded_and_replaced(store, pki):
    old = _put_for_host(store, pki, OLD_HOST)
    agent = _agent(store)
    manager = HostCertificateManager(agent)
    session = _Session(_issuing(pki))
    issued, _first_pin = _run(manager, session)
    assert issued is True
    assert len(session.posts) == 1, "asks although the old pair is still in date"
    assert session.posts[0][1]["host_id"] == THIS_HOST
    assert store.load_client_certificate().serial_number != old.serial_number
    assert manager._rehomed is True
    agent.logger.warning.assert_called_once()
    assert store.load_pins() is not None, "the server pins stay"


def test_this_hosts_own_current_certificate_is_kept(store, pki):
    own = _put_for_host(store, pki, THIS_HOST)
    manager = HostCertificateManager(_agent(store))
    session = _Session(_issuing(pki))
    issued, _first_pin = _run(manager, session)
    assert issued is False
    assert not session.posts
    assert store.load_client_certificate().serial_number == own.serial_number
    assert manager._rehomed is False


def test_the_request_is_made_without_the_old_pair(store, pki):
    """The server never lifts a refusal for a wrong certificate, so the
    request for the new one must not present it."""
    _put_for_host(store, pki, OLD_HOST)
    manager = HostCertificateManager(_agent(store))
    seen = []

    def reply(body):
        seen.append(store.presentable_paths())
        return _issuing(pki)(body)

    _run(manager, _Session(reply))
    assert seen == [None]


def test_invalid_refusal_of_another_hosts_certificate_asks_for_one(store, pki):
    _put_for_host(store, pki, OLD_HOST)
    agent = _agent(store)
    manager = HostCertificateManager(agent)
    with patch.object(manager, "_kick_threadsafe") as kick:
        client_tls.notify_refusal("host_certificate_invalid", "wrong host")
    kick.assert_called_once_with("rehomed", force=True, reconnect=True)
    agent.logger.error.assert_not_called()


def test_invalid_refusal_of_this_hosts_certificate_still_asks_nothing(store, pki):
    """Replaced or revoked by the server: still for an administrator."""
    _put_for_host(store, pki, THIS_HOST)
    agent = _agent(store)
    manager = HostCertificateManager(agent)
    with patch.object(manager, "_kick_threadsafe") as kick:
        client_tls.notify_refusal("host_certificate_invalid", "revoked")
    kick.assert_not_called()
    agent.logger.error.assert_called_once()


def test_the_replacement_reconnects_to_be_presented(store, pki):
    _put_for_host(store, pki, OLD_HOST)
    agent = _agent(store)
    agent.websocket = object()
    session = _Session(_issuing(pki))
    with patch.object(host_certificate.aiohttp, "ClientSession", return_value=session):
        with patch.object(host_certificate.server_identity, "first_pin"):
            asyncio.run(HostCertificateManager(agent)._safe_check())
    assert len(session.posts) == 1
    assert agent.running is False


def test_discard_keeps_the_ca_and_pins(store, pki):
    _put_for_host(store, pki, OLD_HOST)
    store.discard_client_certificate()
    assert store.load_client_certificate() is None
    assert not store.client_key_path.exists()
    assert store.ca_cert_path.exists()
    assert store.load_pins() is not None
