# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Agent REST calls inside the post-quantum seal (security/pq_poll.py).

The WebSocket channel protects what travels on the socket.  Some requests go
over plain REST instead -- polling, and the ones that fetch a backup run's
keys and cloud credentials -- and those carry the agent's credentials and
return secrets.  A middleman with a forged classical certificate would read
them.  This module sends them sealed to the server's poll key, which is
signed by the ML-DSA key this agent pins:

* :func:`poll_key` fetches and checks that key (cached per server until it
  nears expiry), pinning on first contact as the channel does;
* :func:`post` sends one sealed REST call through ``POST /api/agent/sealed``
  (the server dispatches it to the same handler the plain path reaches) and
  returns ``(status, body)`` like a plain call would;
* :func:`call` does the same for the calls made before there is a connection
  token -- registration (whose reply is the host token) and /api/agent/auth
  (which sends the host token and returns the connection token).

Where the server cannot seal (an older server: 404 on the key), an agent that
does not insist on the channel makes the plain call; one that insists
(pq_link.required) refuses -- otherwise hiding the key would be the way round
the channel.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Optional, Tuple

from src.i18n import _
from src.security import pq_channel, pq_poll
from src.sysmanage_agent.communication import command_guard, pq_link

logger = logging.getLogger(__name__)

KEY_PATH = "/api/agent/pq-poll-key"
SEALED_PATH = "/api/agent/sealed"

# Checked poll keys by server base URL.
_keys: Dict[str, pq_poll.PublishedKey] = {}


def _refused(message: str) -> pq_link.ChannelRefused:
    return pq_link.ChannelRefused(message)


def _cannot(purpose: str, crypto: bool) -> pq_link.ChannelRefused:
    """Why an agent that insists on the channel sends nothing here.  Polling
    keeps its own wording; registration, auth and secrets say "connecting"."""
    if purpose == "poll":
        if crypto:
            return _refused(
                _(
                    "Not polling: the post-quantum channel is required and "
                    "this agent's crypto library has no ML-KEM / ML-DSA"
                )
            )
        return _refused(
            _(
                "Not polling: the post-quantum channel is required "
                "and this server cannot seal polls (upgrade the server)"
            )
        )
    if crypto:
        return _refused(
            _(
                "Not connecting: the post-quantum channel is required and "
                "this agent's crypto library has no ML-KEM / ML-DSA"
            )
        )
    return _refused(
        _(
            "Not connecting: the post-quantum channel is required and this "
            "server cannot seal requests (upgrade the server)"
        )
    )


def forget(endpoint) -> None:
    """Drop the cached key for this server (it rotated)."""
    _keys.pop(endpoint.rest_url(KEY_PATH), None)


async def poll_key(
    agent, session, endpoint, purpose: str = "poll"
) -> Optional[pq_poll.PublishedKey]:
    """The server's checked poll key; None = send plain (allowed only for an
    agent that does not insist on the channel).  Raises
    :class:`pq_link.ChannelRefused` when this agent must not send at all;
    ``purpose`` ("poll" or "request") picks the refusal's wording."""
    cached = _keys.get(endpoint.rest_url(KEY_PATH))
    # Reuse a checked key only while it is fresh AND still signed by the key
    # this agent pins now (a pin configured since must not be bypassed).
    if (
        cached is not None
        and cached.fresh()
        and cached.server_key_sha256 == pq_link.pinned_key(agent)
        and not command_guard.take_refresh()
    ):
        return cached
    if not pq_channel.supported():
        if pq_link.required(agent):
            raise _cannot(purpose, crypto=True)
        return None
    async with session.get(
        endpoint.rest_url(KEY_PATH), proxy=endpoint.proxy()
    ) as response:
        if response.status == 404:
            if pq_link.required(agent):
                raise _cannot(purpose, crypto=False)
            return None
        if response.status != 200:
            body = (await response.text())[:200]
            raise ConnectionError(f"poll key returned HTTP {response.status}: {body}")
        document = await response.json()
    pinned = pq_link.pinned_key(agent)
    if pinned == "unreadable":
        raise _refused(
            _("The post-quantum channel pin %s is unreadable; not connecting")
            % pq_link.pin_path(agent)
        )
    try:
        published = pq_poll.verify_publication(document, pinned)
    except pq_channel.ChannelError as error:
        raise _refused(
            _("The post-quantum channel could not be established: %s") % error
        ) from error
    pq_link.remember_key(agent, pinned, published.server_key_sha256)
    _check_features(agent, published)
    # The command-signing keys travel with it, signed by the same identity
    # key (ROADMAP 28.4); kept only under this agent's pin.
    await asyncio.to_thread(
        command_guard.accept_announcement, agent, document.get("command_keys")
    )
    _keys[endpoint.rest_url(KEY_PATH)] = published
    return published


def _check_features(agent, published: pq_poll.PublishedKey) -> None:
    """Remember a server that says what it seals; refuse an older-style
    document from one that has said so before (a downgrade or a replay)."""
    key = published.server_key_sha256
    if not published.legacy:
        pq_link.note_features(agent, key)
        return
    if pq_link.features_seen(agent, key):
        raise _refused(
            _(
                "This server's signed poll key no longer says what it takes "
                "sealed, though it did before: the server was downgraded, or "
                "someone is replaying an old document. Not connecting. If the "
                "server really was downgraded, delete %s and restart the agent."
            )
            % pq_link.pin_path(agent)
        )


def cached(endpoint) -> Optional[pq_poll.PublishedKey]:
    """The checked poll key held for this server, if any."""
    return _keys.get(endpoint.rest_url(KEY_PATH))


def _not_sealed_here(owner, path: str) -> None:
    """The server's signed poll key says it is older than this agent and does
    not take ``path`` sealed.  An agent an administrator told to require the
    channel refuses; one that pinned the key on first use goes on over TLS
    only, as agents before 3.16.0.9 did, and says what to upgrade."""
    if pq_link.insists_explicitly(owner):
        raise _refused(
            _(
                "Not connecting: this agent is set to require the post-quantum "
                "channel, and the SysManage server is older than this agent and "
                "cannot take %s inside it. Upgrade the SysManage server."
            )
            % path
        )
    logger.warning(
        _(
            "The SysManage server is older than this agent and cannot take %s "
            "inside the post-quantum seal, so it goes over TLS only. Upgrade "
            "the SysManage server."
        ),
        path,
    )


async def seal_and_send(  # pylint: disable=too-many-arguments
    agent, session, endpoint, path: str, inner: Dict[str, Any], *, purpose="poll"
) -> Tuple[int, Any]:
    """POST ``inner`` sealed to ``path``; ``(status, opened body)``.  A
    rotated key is fetched again and the call retried once."""
    for attempt in (1, 2):
        published = await poll_key(agent, session, endpoint, purpose)
        if published is None:
            raise LookupError("this server cannot seal")
        sealed = pq_poll.SealedPoll(published, json.dumps(inner))
        async with session.post(
            endpoint.rest_url(path), json=sealed.envelope, proxy=endpoint.proxy()
        ) as response:
            if response.status == 409 and attempt == 1:
                forget(endpoint)
                continue
            if response.status != 200:
                # Unsealed: the server could not open the call at all.
                return response.status, await _answer(response)
            try:
                return 200, json.loads(sealed.open_reply(await response.json()))
            except pq_channel.ChannelError as error:
                # Only someone without the poll key answers like this.
                raise _refused(
                    _("The post-quantum channel could not be established: %s") % error
                ) from error
    raise ConnectionError("the server's poll key kept changing")


async def _answer(response) -> Any:
    """A reply's JSON, or its text when a proxy answered with a page."""
    try:
        return await response.json(content_type=None)
    except ValueError:
        return {"detail": (await response.text())[:200]}


async def call(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    owner,
    session,
    endpoint,
    path: str,
    body: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any]:
    """POST ``body`` to ``path`` with ``headers``, inside the seal where the
    server can open it; ``(status, body)`` either way.

    ``owner`` is anything with the agent's ``config`` and ``cert_store`` (the
    pin lives there).  Sealed, the headers travel inside the seal."""
    headers = {name.lower(): value for name, value in (headers or {}).items()}
    published = await poll_key(owner, session, endpoint, "request")
    if published is not None and not published.seals(path):
        _not_sealed_here(owner, path)
        published = None
    if published is None:
        async with session.post(
            endpoint.rest_url(path), json=body, headers=headers, proxy=endpoint.proxy()
        ) as response:
            return response.status, await _answer(response)
    status, answer = await seal_and_send(
        owner,
        session,
        endpoint,
        SEALED_PATH,
        {"path": path, "headers": headers, "body": body},
        purpose="request",
    )
    if status != 200:
        return status, answer
    return int(answer.get("status", 500)), answer.get("body")


async def post(
    agent, session, endpoint, path: str, body: Dict[str, Any]
) -> Tuple[int, Any]:
    """One agent REST call (``path`` such as ``/api/agent/backup-key``) with
    this host's credentials, sealed where the server can open it.

    Returns ``(status, body)`` -- the handler's own status and JSON, as the
    plain call would.  A 401 drops the cached connection token and tries once
    more with a fresh one: the server serves a host whose agent key is on
    record only with a token issued to that host, so a token fetched before
    that rule (or before the key was recorded) is refused until replaced."""
    status, answer = await _post_once(agent, session, endpoint, path, body)
    if status == 401:
        agent.auth_helper.invalidate_auth_token()
        status, answer = await _post_once(agent, session, endpoint, path, body)
    return status, answer


async def _post_once(
    agent, session, endpoint, path: str, body: Dict[str, Any]
) -> Tuple[int, Any]:
    token = await agent.get_auth_token()
    host_token = await agent.get_stored_host_token()
    if await poll_key(agent, session, endpoint, "request") is None:
        async with session.post(
            endpoint.rest_url(path),
            json=body,
            headers={
                "Authorization": f"Bearer {token}",
                "X-Host-Token": host_token or "",
            },
            proxy=endpoint.proxy(),
        ) as response:
            return response.status, await response.json(content_type=None)
    status, answer = await seal_and_send(
        agent,
        session,
        endpoint,
        SEALED_PATH,
        {
            "path": path,
            "authorization": f"Bearer {token}",
            "host_token": host_token or "",
            "body": body,
        },
        purpose="request",
    )
    if status != 200:
        return status, answer
    # The server's sealed answer carries the handler's own status and body.
    return int(answer.get("status", 500)), answer.get("body")
