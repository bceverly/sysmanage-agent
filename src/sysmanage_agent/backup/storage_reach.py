# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Can this host reach its backup storage? (ROADMAP Phase 24)

A backed-up host reaches its repository through restate-proxy on the
storage host (25.5; the only way since 28.10), over HTTPS.  The server sends
the storage host's address, the proxy's port and how its certificate is
trusted (``proxy``: ``port``, and optionally ``ca`` and ``pin_sha256``) --
nothing else -- and the agent opens a TCP connection to that port, briefly,
and closes it.  A second one completes a TLS handshake as restate's curl
will: the certificate checked against the site CA if one was sent, else the
system's, for the proxy's name, and its key against the pin.  ``tls`` says
how that went, so a host that reaches the port but would refuse the
certificate is told before its first backup fails, and a host with no
network path there (production, 2026-10-30: the server's own cloud droplet
and the home NAS) is not offered backups rather than failing every night.
NAT does not matter: the proxy knows a host by its token, not its address.

A request without the proxy part (an older server's, for a target on NFS)
is answered ``no_proxy``: there is no other port to try.
"""

import asyncio
import hashlib
import ipaddress
import re
import ssl
from typing import Any, Callable, Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import serialization

CONNECT_SECONDS = 5.0
# A host name as DNS allows it: letters, digits and hyphens per label.
_HOST_NAME = re.compile(
    r"\A(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\Z"  # \Z: no "\n" (28.2)
)


def valid_address(address: Any) -> bool:
    """An IP address or a host name -- never a URL, a port or anything else."""
    if not isinstance(address, str) or not address:
        return False
    try:
        ipaddress.ip_address(address)
        return True
    except ValueError:
        return bool(_HOST_NAME.match(address))


def unavailable_reason(
    _lookup: Optional[Callable] = None, system: Optional[str] = None
) -> Optional[str]:
    """Never: the check is a plain TCP connection, which every agent can
    make -- Windows' too, now that it backs up through restate-proxy."""
    del system  # every platform can


async def _open(connect: Callable, address: str, port: int, **tls):
    """``connect`` to the port, given CONNECT_SECONDS at most -- inside a
    timeout context where Python has one (3.11+), ``wait_for`` on 3.9/3.10."""
    if hasattr(asyncio, "timeout"):
        async with asyncio.timeout(CONNECT_SECONDS):
            return await connect(address, port, **tls)
    return await asyncio.wait_for(connect(address, port, **tls), CONNECT_SECONDS)


def _proxy(parameters: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The proxy part of the request, checked, or None (none, or not valid)."""
    proxy = (parameters or {}).get("proxy")
    if not isinstance(proxy, dict):
        return None
    port = proxy.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    pin = proxy.get("pin_sha256")
    pin = pin if isinstance(pin, str) and re.match(r"^[0-9a-f]{64}\Z", pin) else None
    ca = proxy.get("ca")
    ca = ca if isinstance(ca, str) and "-----BEGIN CERTIFICATE-----" in ca else None
    return {"port": port, "pin_sha256": pin, "ca": ca}


def spki_sha256(der: bytes) -> str:
    """The SHA-256 of a certificate's public key, in hex."""
    key = x509.load_der_x509_certificate(der).public_key()
    return hashlib.sha256(
        key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    ).hexdigest()


def _tls_context(ca: Optional[str]) -> ssl.SSLContext:
    """Verifying as restate's curl does, which is what the check predicts.
    Python 3.13 made its default context X.509-strict, which refuses a
    certificate without an Authority Key Identifier, or a CA without a
    Subject Key Identifier -- as the SysManage CA's certificates before
    2026-11-12 are; curl (OpenSSL's defaults) accepts them.  So hosts on
    3.13 and later were told they could not reach a proxy their backups
    could reach (prod, 2026-11-12)."""
    context = (
        ssl.create_default_context(cadata=ca) if ca else (ssl.create_default_context())
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return context


async def _tls(
    connect: Callable, address: str, proxy: Dict[str, Any]
) -> Dict[str, Any]:
    """``{"ok", "error", "spki_sha256"}``: a TLS handshake with the proxy as
    restate's curl makes it."""
    try:
        context = _tls_context(proxy["ca"])
        _reader, writer = await _open(
            connect, address, proxy["port"], ssl=context, server_hostname=address
        )
    except asyncio.TimeoutError:
        return {"ok": False, "error": "timeout", "spki_sha256": None}
    except (OSError, ValueError) as error:  # ssl.SSLError, CertificateError too
        reason = (
            getattr(error, "verify_message", None)
            or getattr(error, "reason", None)
            or str(error)
        )
        return {"ok": False, "error": str(reason)[:200], "spki_sha256": None}
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        found = spki_sha256(der) if der else None
    except (AttributeError, ValueError):
        found = None
    await _close(writer)
    if proxy["pin_sha256"] and found != proxy["pin_sha256"]:
        return {"ok": False, "error": "pin_mismatch", "spki_sha256": found}
    return {"ok": True, "error": None, "spki_sha256": found}


async def check(
    parameters: Dict[str, Any],
    connect: Callable = asyncio.open_connection,
) -> Dict[str, Any]:
    """``{"success", "reachable", "address", "port", "error", "tls"}`` for
    the address and proxy port the server sent."""
    address = (parameters or {}).get("address")
    proxy = _proxy(parameters)
    port = proxy["port"] if proxy else None
    if not valid_address(address):
        return {"success": False, "reachable": None, "address": None,
                "port": port, "error": "invalid_address"}  # fmt: skip
    if proxy is None:
        return {"success": False, "reachable": None, "address": address,
                "port": None, "error": "no_proxy"}  # fmt: skip
    try:
        _reader, writer = await _open(connect, address, port)
    except asyncio.TimeoutError:
        return _answer(address, False, "timeout", port)
    except OSError as error:
        return _answer(address, False, (error.strerror or str(error))[:200], port)
    answer = _answer(address, True, None, port)
    await _close(writer)
    answer["tls"] = await _tls(connect, address, proxy)
    return answer


async def _close(writer) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass  # connected is what was asked; how it closed does not matter


def _answer(
    address: str, reachable: bool, error: Optional[str], port: int
) -> Dict[str, Any]:
    return {"success": True, "reachable": reachable, "address": address,
            "port": port, "error": error}  # fmt: skip
