# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The server's ML-DSA-87 identity key: pinned, then required (ROADMAP 28.18).

The identity statement's classical chain (pinned CA -> identity certificate ->
RSA/ECDSA signature) is what a quantum attacker would forge.  Once the agent
has pinned the server's ML-DSA key, a re-pin also needs that key's signature,
so a forged chain alone cannot move the agent to another certificate.
"""

# pylint: disable=redefined-outer-name,protected-access

import base64

import pytest

from src.security import server_identity, server_pinning
from src.security.certificate_store import CertificateStore, sha256_hex
from src.security.server_pinning import IdentityError, verify_pq_statement
from src.sysmanage_agent.core.server_endpoint import ServerEndpoint
from tests.mtls_support import (
    LoopbackTlsServer,
    Pki,
    ServerConfig,
    identity_document,
    key_pem,
    pem,
    spki_of,
)

mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
try:
    mldsa.MLDSA87PrivateKey.generate()
except Exception:  # pylint: disable=broad-except
    # The module imports even where the OpenSSL behind cryptography has no
    # ML-DSA (FreeBSD ports and NetBSD pkgsrc, on OpenSSL 3.0).
    pytest.skip("this cryptography's OpenSSL has no ML-DSA", allow_module_level=True)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def pki():
    return Pki()


@pytest.fixture
def pq_key():
    return mldsa.MLDSA87PrivateKey.generate()


def _with_pq(document, key):
    """Add the post-quantum fields the server adds (identity_pq.sign_statement)."""
    statement = base64.b64decode(document["statement"])
    return {
        **document,
        "pq_algorithm": "ML-DSA-87",
        "pq_public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode(),
        "pq_signature": base64.b64encode(key.sign(statement)).decode(),
    }


def _pin_of(key):
    return sha256_hex(key.public_key().public_bytes_raw())


# -- the check ------------------------------------------------------------------


def test_first_sight_returns_the_key_to_pin(pki, pq_key):
    doc = _with_pq(identity_document(pki, ["a" * 64]), pq_key)
    assert verify_pq_statement(doc, None) == _pin_of(pq_key)


def test_pinned_key_signing_passes(pki, pq_key):
    doc = _with_pq(identity_document(pki, ["a" * 64]), pq_key)
    assert verify_pq_statement(doc, _pin_of(pq_key)) == _pin_of(pq_key)


def test_another_pq_key_is_refused(pki, pq_key):
    """A forged classical chain plus the attacker's own ML-DSA key."""
    other = mldsa.MLDSA87PrivateKey.generate()
    doc = _with_pq(identity_document(pki, ["a" * 64]), other)
    with pytest.raises(IdentityError, match="has not pinned"):
        verify_pq_statement(doc, _pin_of(pq_key))


def test_dropping_the_pq_signature_is_refused_once_pinned(pki, pq_key):
    """The downgrade: strip the post-quantum fields, keep the classical ones."""
    doc = identity_document(pki, ["a" * 64])
    with pytest.raises(IdentityError, match="no post-quantum signature"):
        verify_pq_statement(doc, _pin_of(pq_key))


def test_pinned_key_over_another_statement_is_refused(pki, pq_key):
    """A pinned-key signature replayed from an older statement."""
    old = _with_pq(identity_document(pki, ["a" * 64]), pq_key)
    new = identity_document(pki, ["b" * 64])
    replay = {
        **new,
        "pq_public_key": old["pq_public_key"],
        "pq_signature": old["pq_signature"],
    }
    with pytest.raises(IdentityError, match="does not verify"):
        verify_pq_statement(replay, _pin_of(pq_key))


def test_server_without_pq_and_agent_without_pin_is_classical(pki):
    assert verify_pq_statement(identity_document(pki, ["a" * 64]), None) is None


def test_agent_library_without_mldsa_keeps_what_it_had(pki, pq_key, monkeypatch):
    monkeypatch.setattr(server_pinning, "_mldsa87", lambda: None)
    doc = _with_pq(identity_document(pki, ["a" * 64]), pq_key)
    assert verify_pq_statement(doc, None) is None


# -- the pins file ----------------------------------------------------------------


def test_pins_file_keeps_the_pq_pin_through_add_pin(tmp_path):
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins("c" * 64, ["1" * 64], "d" * 64)
    store.add_pin("2" * 64, "e" * 64)  # an already pinned key is never replaced
    pins = store.load_pins()
    assert pins["pq_sha256"] == "d" * 64
    assert pins["spki_sha256"] == ["2" * 64, "1" * 64]


def test_pins_written_before_the_pq_layer_still_load(tmp_path):
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins("c" * 64, ["1" * 64])
    assert "pq_sha256" not in store.load_pins()
    store.add_pin("2" * 64, "d" * 64)
    assert store.load_pins()["pq_sha256"] == "d" * 64


# -- over the network --------------------------------------------------------------


def _endpoint(pki, tmp_path, port, store):
    settings = {"url": f"https://localhost:{port}", "ca_bundle": pki.write_ca(tmp_path)}
    return ServerEndpoint(ServerConfig(settings), store)


def test_first_pin_pins_the_pq_key(pki, pq_key, tmp_path):
    cert, key = pki.issue("localhost", server=True)
    store = CertificateStore(str(tmp_path / "certs"))
    client, client_key = pki.issue("host")
    store.store_issued(pem(client), key_pem(client_key), pem(pki.cert))
    with LoopbackTlsServer(cert, key, tmp_path) as server:
        server.body = _with_pq(identity_document(pki, [spki_of(cert)]), pq_key)
        endpoint = _endpoint(pki, tmp_path, server.port, store)
        assert server_identity.first_pin(endpoint, store) is True
    assert store.load_pins()["pq_sha256"] == _pin_of(pq_key)


def test_repin_with_a_forged_chain_but_no_pq_key_is_refused(pki, pq_key, tmp_path):
    """Valid classical statement, pinned PQ key absent: the pins stay."""
    cert, key = pki.issue("localhost", server=True)
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins(pki.sha256, ["1" * 64], _pin_of(pq_key))
    with LoopbackTlsServer(cert, key, tmp_path) as server:
        server.body = identity_document(pki, [spki_of(cert)])
        endpoint = _endpoint(pki, tmp_path, server.port, store)
        assert server_identity.repin(endpoint, store) is False
    assert store.load_pins()["spki_sha256"] == ["1" * 64]


def test_repin_signed_by_the_pinned_pq_key_is_trusted(pki, pq_key, tmp_path):
    cert, key = pki.issue("localhost", server=True)
    store = CertificateStore(str(tmp_path / "certs"))
    store.save_pins(pki.sha256, ["1" * 64], _pin_of(pq_key))
    with LoopbackTlsServer(cert, key, tmp_path) as server:
        server.body = _with_pq(identity_document(pki, [spki_of(cert)]), pq_key)
        endpoint = _endpoint(pki, tmp_path, server.port, store)
        assert server_identity.repin(endpoint, store) is True
    assert store.load_pins()["spki_sha256"] == [spki_of(cert), "1" * 64]
