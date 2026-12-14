# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Can this host reach its backup storage? A TCP connection to the
restate-proxy port of the address the server sent, then a TLS handshake --
and nothing else.  There is no NFS port to try any more (28.10)."""

# pylint: disable=protected-access

import asyncio
from unittest.mock import patch

import pytest

from src.sysmanage_agent.backup import storage_reach
from src.sysmanage_agent.communication import message_handler_queue
from src.sysmanage_agent.core import capabilities, capability_probes


class _Writer:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    async def wait_closed(self):
        return None


PROXY = {"port": 8443}
TLS_OK = {"ok": True, "error": None, "spki_sha256": None}


def _check(address, connect, timeout=1.0, proxy=None):
    async def tls(_connect, _address, _proxy):
        return TLS_OK

    params = {"address": address, "proxy": PROXY if proxy is None else proxy}
    with patch.object(storage_reach, "CONNECT_SECONDS", timeout), patch.object(
        storage_reach, "_tls", tls
    ):
        return asyncio.run(storage_reach.check(params, connect))


def test_a_reachable_storage_host_is_connected_to_and_let_go():
    seen, writer = [], _Writer()

    async def connect(host, port):
        seen.append((host, port))
        return None, writer

    answer = _check("192.168.4.10", connect)
    assert answer == {"success": True, "reachable": True, "address": "192.168.4.10",
                      "port": 8443, "error": None, "tls": TLS_OK}  # fmt: skip
    assert seen == [("192.168.4.10", 8443)] and writer.closed


def test_a_refused_or_unrouted_connection_is_unreachable():
    async def refused(_host, _port):
        raise ConnectionRefusedError(111, "Connection refused")

    answer = _check("nas.lab", refused)
    assert answer["success"] is True and answer["reachable"] is False
    assert answer["error"] == "Connection refused" and "tls" not in answer


def test_no_answer_in_time_is_unreachable():
    async def hangs(_host, _port):
        await asyncio.sleep(10)

    answer = _check("192.168.4.10", hangs, timeout=0.05)
    assert answer["reachable"] is False and answer["error"] == "timeout"


@pytest.mark.parametrize("proxy", [{}, {"port": 0}, {"port": "8443"}, {"port": True}])
def test_without_a_proxy_port_there_is_nothing_to_try(proxy):
    # An older server's request for a target on NFS: no NFS port any more.
    async def never(_host, _port):
        raise AssertionError("must not connect")

    answer = _check("192.168.4.10", never, proxy=proxy)
    assert answer == {"success": False, "reachable": None, "address": "192.168.4.10",
                      "port": None, "error": "no_proxy"}  # fmt: skip
    assert "local_port" not in answer


@pytest.mark.parametrize(
    "address",
    [None, "", "http://nas", "nas:2049", "nas;rm -rf /", "-nas", 12, "a" * 300],
)
def test_only_an_ip_or_a_host_name_is_tried(address):
    async def never(_host, _port):
        raise AssertionError("must not connect")

    answer = _check(address, never)
    assert answer["success"] is False and answer["error"] == "invalid_address"


def test_ipv6_and_names_are_valid():
    assert storage_reach.valid_address("fd00::10")
    assert storage_reach.valid_address("nas.theeverlys.com")


def test_every_agent_can_check():
    # Windows too, since it backs up through restate-proxy (2026-11-30).
    for system in ("Linux", "FreeBSD", "Windows"):
        assert storage_reach.unavailable_reason(None, system) is None


def test_the_check_is_its_own_capability_and_runs_in_the_express_lane():
    assert capabilities.CAPABILITY_GROUPS["backup_reach"] == ("check_backup_storage",)
    assert "check_backup_storage" in capability_probes._REASONED_LOCATORS
    assert message_handler_queue.is_express(
        {"data": {"command_type": "check_backup_storage"}}
    )


def _prod_like_chain(tmp_path):
    """A CA and a proxy certificate made as the SysManage CA made them before
    2026-11-12: no Subject Key Identifier on the CA, no Authority Key
    Identifier on the leaf -- which Python 3.13's strict default refuses."""
    # pylint: disable=import-outside-toplevel
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SysManage CA")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )  # fmt: skip
    key = ec.generate_private_key(ec.SECP384R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(2)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),
                       critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )  # fmt: skip
    cert = tmp_path / "proxy.crt"
    cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    keyfile = tmp_path / "proxy.key"
    keyfile.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))  # fmt: skip
    return ca.public_bytes(serialization.Encoding.PEM).decode(), cert, keyfile


def _handshake(context, cert, keyfile):
    """True when ``context`` verifies the proxy's certificate in a TLS
    handshake.  Run over memory BIOs: the same OpenSSL verification as a
    socket, without a socket or an event loop -- a transport still closing
    when the loop ended failed NetBSD CI even with every close awaited
    (2026-11-15, 2026-11-16)."""
    import ssl  # pylint: disable=import-outside-toplevel

    server_side = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_side.load_cert_chain(cert, keyfile)
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    from_client, from_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(to_client, from_client, server_hostname="localhost")
    server = server_side.wrap_bio(to_server, from_server, server_side=True)
    done = {"client": False, "server": False}
    for _ in range(20):
        for name, side in (("client", client), ("server", server)):
            if done[name]:
                continue
            try:
                side.do_handshake()
                done[name] = True
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError:
                return False
        to_server.write(from_client.read())
        to_client.write(from_server.read())
        if done["client"] and done["server"]:
            return True
    raise AssertionError("the handshake neither finished nor failed")


def test_a_certificate_curl_accepts_is_accepted_on_strict_pythons(tmp_path):
    """The check verifies as restate's curl does: the SysManage CA's
    certificates without key identifiers, which Python 3.13 and later refuse
    by default, are reachable (prod, 2026-11-12)."""
    import ssl  # pylint: disable=import-outside-toplevel

    ca, cert, keyfile = _prod_like_chain(tmp_path)

    # The refusal itself is OpenSSL's: its strict mode (3.0 and later) wants
    # the key identifiers. LibreSSL (OpenBSD's Python) has the same flag but
    # does not check them, so there the default context accepts this chain.
    if getattr(
        ssl, "VERIFY_X509_STRICT", 0
    ) & ssl.create_default_context().verify_flags and ssl.OPENSSL_VERSION.startswith(
        "OpenSSL"
    ):
        assert _handshake(ssl.create_default_context(cadata=ca), cert, keyfile) is False
    assert _handshake(storage_reach._tls_context(ca), cert, keyfile) is True
