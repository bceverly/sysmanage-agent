# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Which key exchange this agent's connection to the server negotiated (28.18).

Traffic recorded today can be decrypted once a large quantum computer exists
unless its key exchange was post-quantum.  Python's ssl module cannot say
which group a connection negotiated (before 3.15), but the server's nginx
can: the SysManage package makes it answer every agent connection with the
group in a response header.  The agent relays that, with the name of its own
TLS library, in its heartbeat, and the server lists the hosts still on
classical key exchange.
"""

import ssl
from typing import Any, Dict, Optional

HEADER = "X-SysManage-TLS-Group"


def _headers(websocket) -> Optional[Any]:
    response = getattr(websocket, "response", None)  # websockets >= 14
    headers = getattr(response, "headers", None)
    if headers is None:
        headers = getattr(websocket, "response_headers", None)  # legacy client
    return headers


def from_connection(websocket, policy=None) -> Dict[str, Optional[str]]:
    """``{"group": ..., "library": ..., "policy": ...}``; ``group`` is None
    when the server does not say (its nginx is older than 1.21.5, or its
    package predates this).  ``policy`` is what crypto_policy.apply() did."""
    group = None
    headers = _headers(websocket)
    if headers is not None:
        try:
            group = headers.get(HEADER) or None
        except Exception:  # pylint: disable=broad-except
            group = None
    return {"group": group, "library": ssl.OPENSSL_VERSION, "policy": policy}


def log(logger, report: Dict[str, Optional[str]]) -> None:
    """Say which key exchange the connection uses; warn when it is classical."""
    group = report.get("group")
    if group and not is_post_quantum(group) and report.get("policy") == "fips":
        logger.warning(
            "Connected with classical key exchange (%s): this host is in FIPS "
            "mode, so the agent keeps its system crypto policy, which offers "
            "no post-quantum group.",
            group,
        )
    elif report.get("policy") == "fips-override":
        logger.warning(
            "This host is in FIPS mode, but the agent's configuration sets "
            "security.post_quantum_in_fips, so the agent offers post-quantum "
            "key exchange (negotiated: %s). ML-KEM is in no FIPS 140-3 "
            "validated module yet: this connection is outside the FIPS "
            "boundary. Remove the setting to keep the agent FIPS-only.",
            group or "unknown",
        )
    elif group and not is_post_quantum(group):
        logger.warning(
            "Connected with classical key exchange (%s, %s): traffic recorded "
            "today could be decrypted by a future quantum computer. Upgrade "
            "the agent's TLS library (OpenSSL 3.5 or LibreSSL 4.3 and later).",
            group,
            report.get("library"),
        )
    elif group:
        logger.info("Connected with post-quantum key exchange (%s)", group)


def is_post_quantum(group: Optional[str]) -> bool:
    """A hybrid ML-KEM group, by name or by IANA codepoint."""
    if not group:
        return False
    value = group.strip().lower()
    return "mlkem" in value or value in {"0x11eb", "0x11ec", "0x11ed"}


# -- the server's requirement (28.18) ---------------------------------------
#
# A server that refuses classical key exchange says so on every response
# (``X-SysManage-PQ-Required``), and its nginx refuses an agent path over a
# classical connection with 426.  The agent asks first, with a request that
# carries nothing secret, and stops before registering or connecting -- so
# it never sends its token over a connection the server would refuse.

REQUIRED_HEADER = "X-SysManage-PQ-Required"
PROBE_PATH = "/api/agent/server-identity"  # token-free, and an agent path


def refusal(headers, status: Optional[int] = None) -> Optional[str]:
    """Why this connection must not be used, or None when it may."""
    group = None
    required = False
    if headers is not None:
        try:
            group = headers.get(HEADER) or None
            required = bool(headers.get(REQUIRED_HEADER))
        except Exception:  # pylint: disable=broad-except
            pass
    if status == 426 or (required and not is_post_quantum(group)):
        reason = (
            "The server requires post-quantum key exchange, and this connection "
            f"negotiated {group or 'a classical group'} with {ssl.OPENSSL_VERSION}. "
        )
        if _fips_kept():
            return reason + (
                "This host is in FIPS mode, so the agent keeps the system crypto "
                "policy. To connect anyway, set security.post_quantum_in_fips: "
                "true in the agent's configuration (the connection is then "
                "outside the FIPS boundary); nothing was sent."
            )
        return reason + (
            "Upgrade this agent (or its TLS library to OpenSSL 3.5 or LibreSSL "
            "4.3 or later); nothing was sent."
        )
    return None


def _fips_kept() -> bool:
    """FIPS mode with no override: the policy, not an old library, is why."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent import crypto_policy

    return (
        crypto_policy._fips() and not crypto_policy.fips_override()
    )  # pylint: disable=protected-access


async def probe(session, endpoint) -> Optional[str]:
    """Ask the server, carrying nothing secret; the refusal, or None.

    Only over TLS: a plain-HTTP development server has nothing to require.
    A probe that fails for any other reason says nothing here -- the caller's
    own request reports that failure as it always has."""
    url = endpoint.rest_url(PROBE_PATH)
    if not url.startswith("https://"):
        return None
    try:
        async with session.get(url, proxy=endpoint.proxy()) as response:
            return refusal(response.headers, response.status)
    except Exception:  # pylint: disable=broad-except
        return None
