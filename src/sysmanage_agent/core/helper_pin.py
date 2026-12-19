# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's server identity, pinned at enrollment (ROADMAP 28.3,
Bryan's decision 2026-12-18).

The helper used to pin the identity of the first signed request it was
handed (``pin_on_first_use``), so a helper that had never been asked
anything could be handed another identity first.  Now it never pins from a
signed request.  When the agent accepts the server's command keys -- a
document it verified under the identity IT pinned when it enrolled
(``command_guard.accept_announcement``) -- it hands that document to the
helper's ``pin_identity`` op, which pins its identity once and afterwards
only confirms it (another identity is refused: ``pinned_other``).

An existing host whose helper pinned before this change keeps its pin; one
whose helper never pinned is pinned to the agent's enrollment identity the
next time the agent fetches the command keys (each start).

The same op carries this host's server-assigned id (28.3 host binding): the
helper records it with a pin it made at enrollment (the same request, or
within a day of it, when the agent registers after first fetching the keys)
and from then on obeys only commands signed for that host.  A helper pinned
earlier is bound by root (``sysmanage-agent-helper bind-host``, run by the
package upgrade where it can); a host registered again needs root's
``sysmanage-agent-helper reset-pin``.
"""

import logging
import threading
from typing import Any, Dict, Optional, Set, Tuple

from src.sysmanage_agent.core import root_helper

logger = logging.getLogger(__name__)

PIN_TIMEOUT = 60
_settled: Set[Tuple[str, str]] = set()
_lock = threading.Lock()


def pin(
    identity: str, document: Any, request=None, host_id: Optional[str] = None
) -> Dict[str, Any]:
    """Pin ``identity`` (from ``document``) in the helper, with this host's
    id when the agent has one, once per process and host id.  Blocking: call
    it from a thread.  The helper's answer, or ``{}`` when there is nothing
    to do (no helper, a root agent, already settled)."""
    key = (identity, str(host_id or ""))
    with _lock:
        if key in _settled or not root_helper.available():
            return {}
    payload = {"op": "pin_identity", "announcement": document}
    if host_id:
        payload["host_id"] = str(host_id)
    answer = (request or root_helper.request_sync)(payload, timeout=PIN_TIMEOUT)
    code = answer.get("code")
    if answer.get("ok"):
        if answer.get("pinned"):
            logger.info("Root helper: pinned the server identity %s", identity)
    elif code == "pinned_other":
        logger.error(
            "Root helper trusts another server identity than this agent's (%s): "
            "signed root operations will be refused until an administrator "
            "corrects the helper's pin",
            identity,
        )
    elif code == "bound_other":
        logger.error(
            "Root helper is bound to another host than this agent's (%s): signed "
            "root operations will be refused until an administrator runs "
            "'sysmanage-agent-helper reset-pin' as root and restarts the agent",
            host_id,
        )
    elif code != "unknown_op":  # an older helper: it still pins on first use
        return answer  # try again next time
    if answer.get("ok") and host_id and answer.get("host_id", host_id) is None:
        logger.warning(
            "Root helper has not recorded this host's id: signed root operations "
            "will be refused until an administrator runs "
            "'sysmanage-agent-helper bind-host' as root"
        )
    with _lock:
        _settled.add(key)
    return answer


def forget() -> None:
    """Ask again at the next announcement (tests)."""
    with _lock:
        _settled.clear()
