# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's end of the post-quantum channel (ROADMAP 28.23).

The protocol itself is in ``src/security/pq_channel.py``.  This module
decides whether to use it and fits it to the WebSocket:

WHICH KEY THE AGENT TRUSTS, in this order
-----------------------------------------
1. ``security.server_pq_key_sha256`` in the agent's configuration -- set out
   of band (the enrollment instructions show it), so even the first contact
   trusts nothing classical;
2. the fingerprint inside the enrollment token (``security.enrollment_token``,
   ``<secret>.pq1.<sha256>``): the token is handed over out of band too, so
   an agent enrolled with one is in the same position as 1.  The server
   stores only the secret; it is the server that adds the fingerprint;
3. the ML-DSA key pinned from the server's signed identity statement
   (``server_pins.json``, ROADMAP 25.10 / 28.18);
4. the key pinned by this module the first time a handshake succeeded
   (``server_pq_channel.json``).
With none of them, the first handshake trusts the key the server offers
(trust on first use, over a TLS connection the agent already verified) and
pins it.

WHEN THE AGENT INSISTS
----------------------
Once the configuration names a key (1 or 2) or a channel pin exists, the agent
REFUSES a connection without the channel: a server that "stopped offering"
it is exactly what a middleman with a forged classical certificate would
pretend.  For the same reason such an agent polls (when its network refuses
the WebSocket) only inside the post-quantum seal (security/pq_poll.py,
http_polling.py), and does not poll at all where the server cannot seal: a
middleman who refuses the upgrade must not get it onto plain polling.  To
undo a pin deliberately
(a replaced server whose key was lost), run the agent's pin reset
(``python -m src.security.pin_reset``), or delete ``server_pq_channel.json``
and ``server_pins.json`` from the agent's configuration directory, and
restart the agent.  A key named in the configuration (1 or 2) is changed
there: a new enrollment token from the replaced server, or the new key.

An agent whose crypto library has no ML-KEM / ML-DSA, talking to a server
that does not offer the channel, connects exactly as before.
"""

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any, Optional, Tuple

from src.i18n import _
from src.security import pq_channel

PIN_FILE = "server_pq_channel.json"
PIN_VERSION = 1
CONFIG_KEY = "security.server_pq_key_sha256"
TOKEN_KEY = "security.enrollment_token"
# Must match the server (backend/services/enrollment_service.py PQ_MARKER).
TOKEN_MARKER = ".pq1."
HANDSHAKE_TIMEOUT_SECONDS = 30
# The largest frame the agent takes from the server.  websockets' default is
# 1 MiB, and a clone's plan carries restate's autoinstall seed: restate
# 6.0.0.1's was 6 MB, so the plan closed the connection (1009) every time it
# was sent and the clone never started (27.2 C5 lab, 2026-12-23).  The server
# takes 100 MB from agents (backend/main.py ws_max_size).
MAX_FRAME_BYTES = 64 * 1024 * 1024
# The first sealed message of a connection whose token is not in the URL;
# must match the server (backend/websocket/pq_link.py TOKEN_MESSAGE).
TOKEN_MESSAGE = "channel_token"

logger = logging.getLogger(__name__)


class ChannelRefused(Exception):
    """This connection must not be used: the channel is required and failed."""


def _config_dir(agent) -> Optional[Path]:
    store = getattr(agent, "cert_store", None)
    path = getattr(store, "config_dir", None)
    return Path(path) if path else None


def pin_path(agent) -> Optional[Path]:
    directory = _config_dir(agent)
    return directory / PIN_FILE if directory else None


def _configured_key(agent) -> Optional[str]:
    try:
        value = agent.config.get(CONFIG_KEY)
    except Exception:  # pylint: disable=broad-except
        return None
    if isinstance(value, str) and value.strip():
        return value.strip().lower()
    return None


def token_fingerprint(token) -> Optional[str]:
    """The server key's SHA-256 an enrollment token carries, or None."""
    if not isinstance(token, str):
        return None
    _secret, marker, fingerprint = token.partition(TOKEN_MARKER)
    fingerprint = fingerprint.strip().lower()
    if (
        not marker
        or len(fingerprint) != 64
        or any(c not in "0123456789abcdef" for c in fingerprint)
    ):
        return None
    return fingerprint


def _token_key(agent) -> Optional[str]:
    try:
        return token_fingerprint(agent.config.get(TOKEN_KEY))
    except Exception:  # pylint: disable=broad-except
        return None


def _channel_pin(agent) -> Optional[str]:
    path = pin_path(agent)
    if path is None or not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # An unreadable pin still means "a handshake succeeded here once":
        # insist on the channel, but with no key to compare against the
        # handshake below fails closed (see pinned_key).
        return "unreadable"
    if isinstance(data, dict) and data.get("v") == PIN_VERSION:
        value = data.get("mldsa_sha256")
        if isinstance(value, str) and value:
            return value.lower()
    return "unreadable"


def _identity_pin(agent) -> Optional[str]:
    store = getattr(agent, "cert_store", None)
    try:
        pins = store.load_pins() if store is not None else None
    except Exception:  # pylint: disable=broad-except
        return None
    value = (pins or {}).get("pq_sha256")
    return value.lower() if isinstance(value, str) and value else None


def pinned_key(agent) -> Optional[str]:
    """The SHA-256 of the server ML-DSA key this agent trusts, or None."""
    return (
        _configured_key(agent)
        or _token_key(agent)
        or _identity_pin(agent)
        or _channel_pin(agent)
    )


def required(agent) -> bool:
    """Whether this agent refuses a connection without the channel."""
    return bool(_configured_key(agent) or _token_key(agent) or _channel_pin(agent))


def insists_explicitly(agent) -> bool:
    """Whether an administrator told this agent which server key to require
    (its configuration or its enrollment token), rather than it pinning the
    key on first use.  Such an agent never falls back for an older server."""
    return bool(_configured_key(agent) or _token_key(agent))


def _pin_record(agent) -> dict:
    path = pin_path(agent)
    if path is None or not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def features_seen(agent, key_sha256: str) -> bool:
    """Whether the holder of ``key_sha256`` has signed a poll-key document
    saying what it seals.  Once it has, a document without that (an older
    server's) is refused: it can only be a downgrade or an old document
    replayed, and the fallback for older servers must not be reachable then."""
    record = _pin_record(agent)
    return bool(
        record.get("features_seen")
        and str(record.get("mldsa_sha256", "")).lower() == key_sha256.lower()
    )


def note_features(agent, key_sha256: str) -> None:
    """Remember that the holder of ``key_sha256`` says what it seals."""
    if not features_seen(agent, key_sha256) and _channel_pin(agent) == key_sha256:
        _save_pin(agent, key_sha256, features=True)


def _save_pin(agent, key_sha256: str, features: Optional[bool] = None) -> None:
    path = pin_path(agent)
    if path is None:
        return
    record = {"v": PIN_VERSION, "mldsa_sha256": key_sha256}
    if features or (features is None and features_seen(agent, key_sha256)):
        record["features_seen"] = True
    data = json.dumps(record) + "\n"
    tmp = path.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(data)
    os.replace(tmp, path)


def remember_key(agent, pinned: Optional[str], key_sha256: str) -> None:
    """After a server proved it holds ``key_sha256`` (a channel handshake or a
    signed poll key): pin it on first use, saying so, or record the channel
    pin when only the identity statement had pinned it."""
    if not pinned:
        _save_pin(agent, key_sha256)
        logger.warning(
            _(
                "Pinned this server's post-quantum key on first use (SHA-256 %s). "
                "Compare it with the fingerprint on the server's Settings > "
                "Configuration page (Post-quantum agent channel); from now on this "
                "agent connects only to the holder of this key."
            ),
            key_sha256,
        )
    elif _channel_pin(agent) is None:
        _save_pin(agent, key_sha256)


class SecureClientSocket:
    """A ``websockets`` connection whose messages travel sealed.

    Only ``send`` and ``recv`` change; everything else (close, ping,
    ``response`` ...) is the underlying connection's.
    """

    def __init__(self, websocket, session: pq_channel.Session):
        self._websocket = websocket
        self._session = session
        self._send_lock = asyncio.Lock()
        self.pq_channel = True

    def __getattr__(self, name):
        return getattr(self._websocket, name)

    async def send(self, message: Any) -> None:
        if isinstance(message, bytes):
            message = message.decode("utf-8")
        async with self._send_lock:
            await self._websocket.send(self._session.seal(message))

    async def recv(self, *args, **kwargs) -> str:
        frame = await self._websocket.recv(*args, **kwargs)
        try:
            return self._session.open(frame)
        except pq_channel.ChannelError as error:
            # Never hand a frame that failed authentication to the handlers.
            logger.exception(
                _(
                    "A message on the post-quantum channel failed authentication "
                    "(%s); closing the connection"
                ),
                error,
            )
            await self._websocket.close(code=4430)
            raise ChannelRefused(str(error)) from error


def state(agent) -> str:
    """For the heartbeat: ``authenticated``, ``offered_unsupported``,
    ``not_offered`` or ``unsupported``."""
    return getattr(agent, "pq_channel_state", None) or "not_offered"


async def _recv(websocket) -> str:
    frame = await asyncio.wait_for(websocket.recv(), timeout=HANDSHAKE_TIMEOUT_SECONDS)
    if isinstance(frame, bytes):
        frame = frame.decode("utf-8", "replace")
    return frame


def _refusal(agent, offered: int) -> Optional[ChannelRefused]:
    """Why this agent must not use a connection to this server at all, or
    None.  Checked before connecting, so nothing is sent on a refused one."""
    insist = required(agent)
    if not offered:
        if not insist:
            return None
        return ChannelRefused(
            _(
                "This agent has used the post-quantum channel with this "
                "server before, and the server did not offer it now. That is "
                "what a middleman would do; not connecting. If the server "
                "really was downgraded or replaced, delete %s and restart "
                "the agent."
            )
            % pin_path(agent)
        )
    if not pq_channel.supported():
        if not insist:
            return None
        return ChannelRefused(
            _(
                "The post-quantum channel is required, and this agent's "
                "crypto library has no ML-KEM / ML-DSA"
            )
        )
    if pinned_key(agent) == "unreadable":
        return ChannelRefused(
            _("The post-quantum channel pin %s is unreadable; not connecting")
            % pin_path(agent)
        )
    return None


def socket_url(agent, server_url: str, token: str) -> Tuple[str, Optional[str]]:
    """``(WebSocket URL, token to send inside the channel)``.

    Where the channel will open and the server takes the token inside it
    (``pq_channel_token`` in its /api/agent/auth answer), the URL carries no
    token, so it never crosses classical TLS; otherwise it goes in the URL
    as before (second value None).  An agent that insists on the channel
    never puts it there: it refuses instead, before connecting."""
    helper = agent.auth_helper
    offered = helper.pq_channel_offered
    refusal = _refusal(agent, offered)
    if refusal is not None:
        raise refusal
    if offered and pq_channel.supported():
        if getattr(helper, "pq_channel_token", 0):
            return server_url, token
        if getattr(helper, "pq_server_legacy", False) and not insists_explicitly(agent):
            # The server's own signed poll-key document says it is older than
            # this agent, so it cannot take the token inside the channel; the
            # channel itself still opens, pinned.  Said every time: the fix
            # is upgrading the server.
            logger.warning(
                _(
                    "The SysManage server is older than this agent and cannot "
                    "take the connection token inside the post-quantum channel, "
                    "so the token goes in the URL, protected by TLS only. "
                    "Upgrade the SysManage server."
                )
            )
            return f"{server_url}?token={token}", None
        if required(agent):
            raise ChannelRefused(
                _(
                    "Not connecting: the post-quantum channel is required and "
                    "this server cannot take the connection token inside it "
                    "(upgrade the server)"
                )
            )
    return f"{server_url}?token={token}", None


async def secure(agent, websocket, offered: int):
    """Open the channel on a fresh connection when it should be; return the
    socket to use from now on.  Raises :class:`ChannelRefused` when this
    connection must not be used."""
    refusal = _refusal(agent, offered)
    if not offered:
        agent.pq_channel_state = "not_offered"
    elif not pq_channel.supported():
        agent.pq_channel_state = "offered_unsupported"
    if refusal is not None:
        raise refusal
    if not offered:
        return websocket
    if not pq_channel.supported():
        logger.warning(
            _(
                "The server offers the post-quantum channel, but this agent's "
                "crypto library has no ML-KEM / ML-DSA; continuing without it"
            )
        )
        return websocket
    pinned = pinned_key(agent)
    client = pq_channel.ClientHandshake()
    try:
        await websocket.send(client.hello())
        await websocket.send(client.finish(await _recv(websocket), pinned))
        session = client.complete(await _recv(websocket))
    except (pq_channel.ChannelError, asyncio.TimeoutError) as error:
        message = _("The post-quantum channel could not be established: %s") % (
            error or "timed out"
        )
        if "not pinned" in str(error):
            message += " " + _(
                "If this server really was replaced and its post-quantum key "
                "lost, run the agent's pin reset (python -m src.security.pin_reset) "
                "and restart the agent."
            )
        raise ChannelRefused(message) from error
    remember_key(agent, pinned, client.server_key_sha256)
    agent.pq_channel_state = "authenticated"
    logger.info(
        _("Post-quantum channel open (%s); server key %s..."),
        # Technical identifiers, not prose: the suite and which implementation
        # ran it (cryptography, or the BSD packages' C module).
        f"{pq_channel.SUITE}, {pq_channel.backend()}",
        client.server_key_sha256[:16],
    )
    return SecureClientSocket(websocket, session)


async def connect(agent, websocket, token: Optional[str] = None):
    """:func:`secure` with the offer from the agent's last auth response, and
    the outcome recorded in the heartbeat's TLS report.  ``token`` (from
    :func:`socket_url`) is the connection token kept out of the URL: it is
    sent as the first message inside the channel, and never on a plain one."""
    secured = await secure(agent, websocket, agent.auth_helper.pq_channel_offered)
    if token is not None:
        if not isinstance(secured, SecureClientSocket):
            raise ChannelRefused(
                _("The post-quantum channel could not be established: %s")
                % "not opened"
            )
        await secured.send(json.dumps({"message_type": TOKEN_MESSAGE, "token": token}))
    if isinstance(getattr(agent, "tls_report", None), dict):
        agent.tls_report["channel"] = state(agent)
    return secured
