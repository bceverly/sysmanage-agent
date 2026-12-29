# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper follows this host to its new id when the host was deleted
on the server and registered again (Bryan's decision 2026-12-27).

The helper obeys only commands signed for the host id it recorded
(installer/common/agent-helper-crypto, host binding).  A host deleted and
registered again gets a new id, and its helper kept refusing every signed
root operation (``bound_other`` / ``wrong_host``) until root ran
``sysmanage-agent-helper reset-pin`` (nextcloud, moved to a new machine,
2026-12-27).

Now, when the helper answers ``bound_other`` for this host's current id, the
agent asks the server (``POST /api/agent/helper-rebind``, with this host's
credentials, sealed where the server can open it) for a rebind statement
from the id the helper names (``bound_host_id``).  The server signs one with
its command-signing key only when that old id no longer exists as a host; the
helper's op ``rebind_host`` checks it under the identity it pins and moves
its record.  The agent cannot make such a statement itself, and a server it
does not already pin cannot either: moving to another server still needs
reset-pin.
"""

import asyncio
import logging
import threading
from typing import Any, Callable, Dict, Optional, Set

from src.i18n import _
from src.sysmanage_agent.core import root_helper

logger = logging.getLogger(__name__)

ROUTE = "/api/agent/helper-rebind"
REBIND_TIMEOUT = 60
_busy: Set[str] = set()
_lock = threading.Lock()


class RebindRefused(Exception):
    """The server gave no rebind statement.  ``final``: it said no (asking
    again with the same ids gets the same answer); otherwise it may work
    later (no answer, a server error)."""

    def __init__(self, reason: str, final: bool):
        super().__init__(reason)
        self.reason = reason
        self.final = final


def busy(host_id: Optional[str]) -> bool:
    """A rebind for ``host_id`` is under way (its REST call may fetch the
    command keys again, which hands them to the helper again)."""
    with _lock:
        return str(host_id or "") in _busy


async def _fetch(agent: Any, host_id: str, from_host_id: str) -> Dict[str, Any]:
    # pylint: disable=import-outside-toplevel
    import aiohttp

    from src.sysmanage_agent.communication import sealed_rest
    from src.sysmanage_agent.core.server_endpoint import ServerEndpoint

    endpoint = ServerEndpoint(agent.config)
    body = {"host_id": host_id, "from_host_id": from_host_id}
    async with aiohttp.ClientSession(**endpoint.session_kwargs()) as session:
        status, answer = await sealed_rest.post(agent, session, endpoint, ROUTE, body)
    statement = answer.get("statement") if isinstance(answer, dict) else None
    if status == 200 and isinstance(statement, dict):
        return statement
    detail = answer.get("detail") if isinstance(answer, dict) else None
    if isinstance(detail, dict):
        detail = f"{detail.get('code') or '-'}: {detail.get('message') or ''}"
    reason = f"HTTP {status}, {str(detail or '-')[:300]}"
    raise RebindRefused(reason, final=400 <= status < 500 and status not in (401, 429))


def fetcher(agent: Any, host_id: str) -> Callable[[str], Dict[str, Any]]:
    """The server's rebind statement for ``host_id`` from an old id, fetched
    from blocking code (a thread with no event loop)."""

    def fetch(from_host_id: str) -> Dict[str, Any]:
        try:
            return asyncio.run(_fetch(agent, host_id, from_host_id))
        except RebindRefused:
            raise
        except Exception as error:  # pylint: disable=broad-except
            raise RebindRefused(str(error)[:300], final=False) from error

    return fetch


def rebind(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    host_id: str,
    bound: Optional[str],
    document: Any,
    fetch: Callable[[str], Dict[str, Any]],
    request: Callable[..., Dict[str, Any]],
) -> Optional[bool]:
    """Rebind the helper from ``bound`` to ``host_id``.  True when it did,
    False when the server or the helper said no (do not ask again with these
    ids), None when it may work later."""
    if not bound or bound == host_id:
        return False
    with _lock:
        _busy.add(str(host_id))
    try:
        statement = fetch(bound)
    except RebindRefused as refused:
        logger.exception(
            _(
                "The server did not give the root helper a rebind statement from "
                "host %s to this host %s: %s. Signed root operations stay refused "
                "until an administrator runs 'sysmanage-agent-helper reset-pin' as "
                "root and restarts the agent"
            ),
            bound,
            host_id,
            refused.reason,
        )
        return False if refused.final else None
    finally:
        with _lock:
            _busy.discard(str(host_id))
    answer = request(
        {"op": "rebind_host", "envelope": statement, "announcement": document},
        timeout=REBIND_TIMEOUT,
    )
    if answer.get("ok"):
        logger.info(
            _(
                "Root helper rebound from deleted host %s to this host %s with the "
                "server's signed statement; signed root operations work again"
            ),
            bound,
            host_id,
        )
        return True
    if answer.get("code") in (root_helper.CODE_NO_ANSWER, "timeout"):
        return None
    logger.error(
        _("The root helper refused the server's rebind statement: %s (%s)"),
        answer.get("code") or "-",
        answer.get("detail") or "-",
    )
    return False
