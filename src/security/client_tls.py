# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's side of mutual TLS on every connection to the server (25.10).

``apply`` is called by ``ServerEndpoint.ssl_context()``, which builds the
context for every REST call and for the WebSocket, so there is one place that
decides:

* the client certificate is presented when the store holds an UNEXPIRED
  certificate and its key.  An expired one is never presented; that is logged
  once and a renewal is requested;
* the SysManage CA is ADDED to the trust (``load_verify_locations``).  The
  system trust store stays: the server's TLS certificate is usually a public
  one;
* when pins exist (stored at enrollment, or configured in
  ``server.server_spki_sha256``) and ``server.tls_inspection`` is not true,
  the context refuses any server certificate that is not pinned;
* ``verify_ssl: false`` is refused outright unless such a pin exists
  (``check_unverified_allowed``, 28.4).

The certificate manager (registration/host_certificate.py) registers itself as
the listener, so a refusal noticed here -- an expired local certificate, or a
REST 403 naming a certificate problem -- turns into a renewal there.
"""

import logging
import re
import ssl
from typing import Any, Dict, List, Optional

from src.i18n import _
from src.security import server_identity
from src.security.certificate_store import CertificateStore
from src.security.server_pinning import PinChecker, install_pin_check

# The refusal codes the server uses for certificate problems (contract
# section 4), on the WebSocket and in REST 403 bodies alike.
REFUSAL_CODES = frozenset(
    (
        "host_certificate_required",
        "host_certificate_invalid",
        "host_certificate_expired",
    )
)

logger = logging.getLogger(__name__)

# Things logged once per process, not once per connection.
_warned = set()
_listener: Dict[str, Any] = {"target": None}


def set_listener(target) -> None:
    """Who hears about certificate problems: an object with
    ``certificate_expired()`` and ``certificate_refused(code, message)``.
    Both may be called from any thread."""
    _listener["target"] = target


def notify_refusal(code: str, message: str) -> None:
    target = _listener["target"]
    if target is None or code not in REFUSAL_CODES:
        return
    try:
        target.certificate_refused(code, message)
    except Exception as error:  # pylint: disable=broad-except
        logger.debug("Certificate refusal listener failed: %s", error)


def _notify_expired() -> None:
    target = _listener["target"]
    if target is None:
        return
    try:
        target.certificate_expired()
    except Exception as error:  # pylint: disable=broad-except
        logger.debug("Certificate expiry listener failed: %s", error)


def tls_inspection_enabled(server: Dict[str, Any]) -> bool:
    """``server.tls_inspection: true`` -- a TLS-inspecting proxy is expected."""
    return server.get("tls_inspection") is True


def _load_client_certificate(context: ssl.SSLContext, store: CertificateStore):
    state, not_after = store.certificate_state()
    if state == "expired":
        marker = ("expired", not_after)
        if marker not in _warned:
            _warned.add(marker)
            logger.warning(
                _("This host's certificate expired on %s; requesting a new one"),
                not_after.strftime("%Y-%m-%d %H:%M UTC"),
            )
        _notify_expired()
        return
    if state != "valid":
        return
    try:
        context.load_cert_chain(str(store.client_cert_path), str(store.client_key_path))
    except OSError as error:  # ssl.SSLError too
        logger.warning(
            _("This host's certificate could not be loaded and is not presented: %s"),
            error,
        )


_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")


def configured_pins(server: Dict[str, Any]) -> List[str]:
    """``server.server_spki_sha256``: pins an administrator wrote into the
    configuration (a hex SHA-256 of the server's TLS public key, or a list of
    them).  A malformed entry raises ValueError: a pin that silently did not
    count would leave the connection unauthenticated."""
    raw = server.get("server_spki_sha256")
    if raw in (None, "", []):
        return []
    values = raw if isinstance(raw, list) else [raw]
    pins = []
    for value in values:
        text = str(value).strip().lower().replace(":", "")
        if not _HEX64.match(text):
            raise ValueError(
                _(
                    "server.server_spki_sha256 must be the hex SHA-256 of the "
                    "server's TLS public key (64 hex digits), or a list of them."
                )
            )
        pins.append(text)
    return pins


class UnverifiedTlsRefused(RuntimeError):
    """``verify_ssl: false`` with nothing that still authenticates the server."""


def check_unverified_allowed(
    server: Dict[str, Any], store: Optional[CertificateStore]
) -> None:
    """28.4 (Bryan, 2026-12-18): ``verify_ssl: false`` is refused unless the
    server is still authenticated by a pin -- one configured in
    ``server.server_spki_sha256``, or the pins this host stored when it was
    enrolled -- and ``server.tls_inspection`` is not true (it turns pinning
    off).  Without one, nothing would tell the real server from anyone in the
    network path.  Raises UnverifiedTlsRefused, logged once."""
    if not tls_inspection_enabled(server):
        if configured_pins(server):
            return
        if store is not None and store.load_pins() is not None:
            return
    message = _(
        "Refusing to connect: server.verify_ssl is false and the server's key "
        "is not pinned, so nothing would prove this is your SysManage server. "
        "Trust its certificate authority with server.ca_bundle and set "
        "verify_ssl back to true, or pin the server's key with "
        "server.server_spki_sha256 (and do not set server.tls_inspection)."
    )
    if "unverified_refused" not in _warned:
        _warned.add("unverified_refused")
        logger.error(message)
    raise UnverifiedTlsRefused(message)


def _install_pinning(
    context: ssl.SSLContext, endpoint, store: Optional[CertificateStore], server: Dict
):
    if tls_inspection_enabled(server):
        if "tls_inspection" not in _warned:
            _warned.add("tls_inspection")
            logger.warning(
                _(
                    "server.tls_inspection is true: the server's TLS certificate is "
                    "not pinned on this host. A TLS-inspecting proxy also removes "
                    "this host's client certificate, so the server must accept "
                    "this host without one."
                )
            )
        return
    stored = store.load_pins() if store is not None else None
    pins = configured_pins(server) + (stored["spki_sha256"] if stored else [])
    if not pins:
        return

    def _on_mismatch(_observed: str) -> None:
        if store is not None:
            server_identity.schedule_repin(endpoint, store)

    install_pin_check(context, PinChecker(pins, _on_mismatch))


def apply(
    context: ssl.SSLContext,
    endpoint,
    store: Optional[CertificateStore],
    server: Dict[str, Any],
    pin: bool = True,
) -> ssl.SSLContext:
    """Add the client certificate, the SysManage CA and the pin check."""
    if store is not None:
        _load_client_certificate(context, store)
        if store.ca_cert_path.exists():
            try:
                context.load_verify_locations(cafile=str(store.ca_cert_path))
            except OSError as error:  # ssl.SSLError too
                logger.debug("SysManage CA not loaded: %s", error)
    if pin:
        _install_pinning(context, endpoint, store, server)
    return context


async def _on_request_end(_session, _ctx, params) -> None:
    """aiohttp trace hook: a REST 403 naming a certificate problem."""
    response = params.response
    if response.status != 403:
        return
    try:
        body = await response.json(content_type=None)
    except Exception:  # pylint: disable=broad-except
        return
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, dict) and detail.get("code") in REFUSAL_CODES:
        notify_refusal(str(detail["code"]), str(detail.get("message") or ""))


def refusal_trace_config():
    """An ``aiohttp.TraceConfig`` that reports certificate refusals.

    Installed on every server-bound session (ServerEndpoint.session_kwargs),
    so no REST caller has to remember to look for them.  The body is read
    only for a 403; aiohttp keeps it, so the caller can still read it.
    """
    import aiohttp  # noqa: PLC0415 - keeps this module importable without aiohttp

    trace = aiohttp.TraceConfig()
    trace.on_request_end.append(_on_request_end)
    return trace
