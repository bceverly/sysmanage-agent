# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Whether to obey a message from the server: its signature (ROADMAP 28.4).

The protocol is ``src/security/signed_command.py``.  This module keeps the
agent's state for it and decides each message's fate:

* THE COMMAND KEYS arrive in a document signed by the server's ML-DSA
  identity key, alongside the sealed-poll key the agent fetches anyway
  (sealed_rest.poll_key).  They are accepted only under the identity key this
  agent already pins (pq_link.pinned_key) and kept in
  ``server_command_keys.json``.
* ONCE THE AGENT HAS COMMAND KEYS it refuses every message it would obey
  (``signed_command.SIGNED_TYPES``) unless it carries a valid signature for
  this host, inside its validity window, with a nonce not seen before.  There
  is no way back to unsigned short of deleting that file (or running the pin
  reset) and restarting the agent.
* BEFORE THAT (a server that does not sign yet, or one this agent has not
  pinned), messages are obeyed as before, with a warning -- unless
  ``security.require_signed_commands: true`` is set, which refuses them from
  the start.
* ``registration_success`` is not signed in general (an agent registering
  for the first time has no identity to sign for), but it may not CHANGE an
  identity the agent already holds unless it is signed for the new host and
  its signed data names that identity (ROADMAP 28.2) -- once the agent
  enforces signatures.  A legitimate new identity arrives in the sealed
  /api/host/register reply, so a WebSocket message that repoints it is
  refused.
* Nonces of obeyed messages are kept in ``command_nonces.db`` (SQLite) until
  their message expires, so a replay is refused across restarts too.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from src.i18n import _
from src.security import signed_command
from src.sysmanage_agent.communication import pq_link

KEYS_FILE = "server_command_keys.json"
# The signed document itself, as received: the root helper checks it again
# under its own pin before it trusts a key (installer/common/agent-helper).
DOCUMENT_FILE = "server_command_keys.signed.json"
NONCE_FILE = "command_nonces.db"
CONFIG_REQUIRE = "security.require_signed_commands"
MAX_NONCES = 50000
WARN_INTERVAL_SECONDS = 3600
REFRESH_INTERVAL_SECONDS = 60
_FILE_VERSION = 1

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_state: Dict[str, float] = {"warned": 0.0, "refresh": 0.0, "refresh_asked": 0.0}


def _reasons() -> Dict[str, str]:
    return {
        "unsigned": _("it is not signed, and this agent requires signed commands"),
        "malformed": _("its signature is not valid"),
        "unknown_key": _("it is signed by a key this agent does not know"),
        "bad_signature": _("its signature does not verify"),
        "wrong_host": _("it was signed for another host"),
        "expired": _("it has expired"),
        "not_yet_valid": _("it is dated in the future (check this host's clock)"),
        "replayed": _("it was already received once (a replay)"),
        "no_keys": _(
            "this agent requires signed commands but has no command keys "
            "from the server yet"
        ),
        "no_pq": _("this agent's crypto library cannot check ML-DSA signatures"),
        "identity_change": _(
            "it would change this host's identity, and it is not signed"
        ),
        "bad_identity": _("it names a host id that is not valid"),
        "unbound": _("its signature does not cover the host identity it carries"),
        "bad_message": _("it is not a well-formed message"),
    }


@dataclass
class Verdict:
    """The decision on one message; ``remember`` it once it was obeyed."""

    obey: bool
    code: str = ""
    nonce: Optional[str] = None
    expires_at: int = 0

    @property
    def reason(self) -> str:
        return _reasons().get(self.code, self.code)


def _path(agent, name: str) -> Optional[Path]:
    store = getattr(agent, "cert_store", None)
    directory = getattr(store, "config_dir", None)
    if not isinstance(directory, (str, os.PathLike)) or not str(directory):
        return None
    return Path(directory) / name


def keys_path(agent) -> Optional[Path]:
    return _path(agent, KEYS_FILE)


def signed_document(agent) -> Optional[Any]:
    """The last genuine command-keys document, as the server signed it."""
    path = _path(agent, DOCUMENT_FILE)
    if path is None or not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _keep_document(agent, document: Any) -> None:
    path = _path(agent, DOCUMENT_FILE)
    if path is None:
        return
    text = document if isinstance(document, str) else json.dumps(document)
    try:
        if path.exists() and path.read_text(encoding="utf-8") == text:
            return
        tmp = path.with_name(f"{path.name}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except OSError as error:
        logger.warning(_("Could not save the server's command keys: %s"), error)


def _configured(agent) -> bool:
    try:
        value = agent.config.get(CONFIG_REQUIRE)
    except Exception:  # pylint: disable=broad-except
        return False
    return value is True or str(value).strip().lower() in ("true", "yes", "1")


def required(agent) -> bool:
    """Whether this agent refuses messages that are not signed."""
    path = keys_path(agent)
    return _configured(agent) or bool(path and path.exists())


def load_keys(agent) -> Optional[Dict[str, signed_command.CommandKey]]:
    """The pinned command keys by id; None when the agent has none yet.

    A file this agent cannot read, or one received under an identity it no
    longer pins, gives no usable keys ({}): still enforcing, never None."""
    path = keys_path(agent)
    if path is None or not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        pinned = pq_link.pinned_key(agent)
        if data.get("v") != _FILE_VERSION or data.get("identity_sha256") != pinned:
            return {}
        return {
            key.kid: key
            for key in signed_command._parse_keys(  # pylint: disable=protected-access
                data.get("keys")
            )
        }
    except (OSError, ValueError, AttributeError, signed_command.Refused) as error:
        logger.exception(_("The command keys in %s are unusable: %s"), path, error)
        return {}


def accept_announcement(agent, document: Any) -> bool:
    """Keep the command keys a genuine document (from the server) lists."""
    path = keys_path(agent)
    if document is None or path is None:
        return False
    try:
        identity, keys = signed_command.verify_announcement(
            document, pq_link.pinned_key(agent)
        )
    except signed_command.Refused as error:
        if error.code not in ("no_pin", "no_pq"):
            logger.warning(_("Ignoring the server's command keys: %s"), error)
        return False
    record = {
        "v": _FILE_VERSION,
        "identity_sha256": identity,
        "keys": [
            {
                "kid": key.kid,
                "ed25519": signed_command._b64e(
                    key.ed25519
                ),  # pylint: disable=protected-access
                "mldsa87": signed_command._b64e(
                    key.mldsa
                ),  # pylint: disable=protected-access
                "active_from": key.active_from,
            }
            for key in keys
        ],
    }
    text = json.dumps(record, sort_keys=True)
    _keep_document(agent, document)
    _pin_helper(identity, document, _stored(agent, "get_stored_host_id_sync"), agent)
    try:
        if path.exists() and path.read_text(encoding="utf-8") == text:
            return True
        first = not path.exists()
        tmp = path.with_name(f"{path.name}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except OSError as error:
        logger.exception(_("Could not save the server's command keys: %s"), error)
        return False
    if first:
        logger.info(
            _(
                "Received the server's command-signing keys; from now on this "
                "agent obeys only commands signed with them"
            )
        )
    return True


def _pin_helper(
    identity: str, document: Any, host_id: Optional[str] = None, agent: Any = None
) -> None:
    """The root helper pins this identity now, at enrollment, and records
    this host's id with it (28.3); a helper still bound to this host's
    deleted id is rebound with the server's signed statement (2026-12-27)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import helper_pin, helper_rebind

    rebind = helper_rebind.fetcher(agent, host_id) if agent and host_id else None
    try:
        helper_pin.pin(identity, document, host_id=host_id, rebind=rebind)
    except Exception as error:  # pylint: disable=broad-except
        logger.warning("Root helper identity pin failed: %s", error)


def pin_helper_for_host(agent) -> None:
    """Hand the kept command-keys document to the root helper again, with
    the host id the agent was just given (it may have fetched the keys, and
    pinned the helper, before it registered).  Blocking: call it from a
    thread."""
    host_id = _stored(agent, "get_stored_host_id_sync")
    document = signed_document(agent)
    if not host_id or document is None:
        return
    try:
        identity, _keys = signed_command.verify_announcement(
            document, pq_link.pinned_key(agent)
        )
    except signed_command.Refused:
        return
    _pin_helper(identity, document, host_id, agent)


def request_refresh() -> None:
    """Ask for the command keys again at the next sealed request."""
    with _lock:
        _state["refresh_asked"] = time.monotonic()


def take_refresh() -> bool:
    """True (once a minute at most) when the keys should be fetched again."""
    with _lock:
        now = time.monotonic()
        if not _state["refresh_asked"] or now - _state["refresh"] < (
            REFRESH_INTERVAL_SECONDS
        ):
            return False
        _state["refresh"] = now
        _state["refresh_asked"] = 0.0
        return True


def _nonces(agent) -> Optional[sqlite3.Connection]:
    path = _path(agent, NONCE_FILE)
    if path is None:
        return None
    connection = sqlite3.connect(str(path), timeout=10)
    connection.execute(
        "CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires INTEGER)"
    )
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return connection


def _seen(agent, nonce: str) -> bool:
    connection = _nonces(agent)
    if connection is None:
        return False
    with connection:
        row = connection.execute(
            "SELECT 1 FROM nonces WHERE nonce = ?", (nonce,)
        ).fetchone()
    connection.close()
    return row is not None


def remember(agent, verdict: Verdict, now: Optional[int] = None) -> None:
    """Record an obeyed message's nonce until it expires."""
    if not verdict.nonce:
        return
    current = int(time.time()) if now is None else now
    connection = _nonces(agent)
    if connection is None:
        return
    with connection:
        connection.execute(
            "INSERT OR REPLACE INTO nonces (nonce, expires) VALUES (?, ?)",
            (verdict.nonce, verdict.expires_at),
        )
        connection.execute(
            "DELETE FROM nonces WHERE expires < ?",
            (current - signed_command.MAX_SKEW_SECONDS,),
        )
        connection.execute(
            "DELETE FROM nonces WHERE nonce IN (SELECT nonce FROM nonces "
            "ORDER BY expires DESC LIMIT -1 OFFSET ?)",
            (MAX_NONCES,),
        )
    connection.close()


def _warn_unsigned(message_type: Any) -> None:
    with _lock:
        now = time.monotonic()
        if _state["warned"] and now - _state["warned"] < WARN_INTERVAL_SECONDS:
            return
        _state["warned"] = now
    logger.warning(
        _(
            "Obeying a %s message that this agent cannot check: the server does "
            "not sign its messages yet, or this agent has no command keys from "
            "it.  Set security.require_signed_commands to refuse such messages."
        ),
        message_type,
    )


def _expected_host(agent, envelope: Dict[str, Any]) -> Optional[str]:
    try:
        host_id = agent.get_stored_host_id_sync()
    except Exception:  # pylint: disable=broad-except
        host_id = None
    if host_id:
        return str(host_id)
    data = envelope.get("data")
    if envelope.get("message_type") == "host_approved" and isinstance(data, dict):
        claimed = data.get("host_id")
        return str(claimed) if claimed else None
    return None


def _stored(agent, name: str) -> Optional[str]:
    try:
        value = getattr(agent, name)()
    except Exception:  # pylint: disable=broad-except
        value = None
    return str(value) if value else None


def _valid_host_id(host_id: Any) -> bool:
    if host_id is None or host_id == "":
        return True
    if not isinstance(host_id, str):
        return False
    try:
        uuid.UUID(host_id)
    except ValueError:
        return False
    return True


def _changes_identity(agent, host_id: Any, host_token: Any) -> bool:
    """Whether a registration_success would replace the identity held now."""
    stored_id = _stored(agent, "get_stored_host_id_sync")
    stored_token = _stored(agent, "get_stored_host_token_sync")
    if not stored_id and not stored_token:
        return False  # first registration: nothing to protect yet
    if host_id and str(host_id).lower() != str(stored_id or "").lower():
        return True
    return bool(host_token) and str(host_token) != str(stored_token or host_token)


def _binds_identity(envelope: Dict[str, Any], keys: tuple) -> bool:
    """The signed ``data`` names exactly the identity the message carries."""
    data = envelope.get("data")
    if not isinstance(data, dict):
        return False
    return all(data.get(key) == envelope.get(key) for key in keys)


def _verified(
    agent, envelope: Dict[str, Any], keys, host_id: Optional[str], now: int
) -> Verdict:
    try:
        meta = signed_command.verify(envelope, keys, host_id, now)
    except signed_command.Refused as error:
        if error.code == "unknown_key":
            request_refresh()
        return Verdict(False, error.code)
    if _seen(agent, meta["nonce"]):
        return Verdict(False, "replayed")
    return Verdict(True, nonce=meta["nonce"], expires_at=meta["expires_at"])


def _screen_registration(agent, envelope: Dict[str, Any], now: int) -> Verdict:
    """registration_success: obeyed unless it repoints a held identity."""
    host_id = envelope.get("host_id")
    host_token = envelope.get("host_token")
    if not _valid_host_id(host_id):
        return Verdict(False, "bad_identity")
    if not _changes_identity(agent, host_id, host_token):
        return Verdict(True)
    keys = load_keys(agent)
    if envelope.get("signature") is None or keys is None:
        if required(agent):
            return Verdict(False, "identity_change")
        if envelope.get("signature") is not None:
            request_refresh()
        _warn_unsigned(envelope.get("message_type"))
        return Verdict(True)
    # Signed for the NEW host, over data naming the same id and token.
    if not host_id or not _binds_identity(envelope, ("host_id", "host_token")):
        return Verdict(False, "unbound")
    return _verified(agent, envelope, keys, host_id, now)


def _approval_bound(envelope: Dict[str, Any]) -> bool:
    """A signed host_approved names the host it was signed for, or none."""
    data = envelope.get("data")
    claimed = data.get("host_id") if isinstance(data, dict) else None
    meta = envelope.get("signature")
    if not claimed or not isinstance(meta, dict):
        return True
    return str(claimed).lower() == str(meta.get("host_id", "")).lower()


def _message_type(envelope: Any) -> Optional[str]:
    """The envelope's message type when it is a mapping with a text type."""
    kind = envelope.get("message_type") if isinstance(envelope, dict) else None
    return kind if isinstance(kind, str) else None


def screen(agent, envelope: Dict[str, Any], now: Optional[int] = None) -> Verdict:
    """Decide whether to obey ``envelope`` (a message from the server)."""
    message_type = _message_type(envelope)
    if message_type is None:
        # Fail closed (28.2 fuzz: a list here raised TypeError).
        return Verdict(False, "bad_message")
    current = int(time.time()) if now is None else now
    if message_type == "registration_success":
        return _screen_registration(agent, envelope, current)
    if message_type not in signed_command.SIGNED_TYPES:
        return Verdict(True)
    keys = load_keys(agent)
    enforce = required(agent)
    if envelope.get("signature") is None or keys is None:
        if enforce:
            return Verdict(False, "unsigned" if keys is not None else "no_keys")
        if envelope.get("signature") is not None:
            request_refresh()
        _warn_unsigned(message_type)
        return Verdict(True)
    if message_type == "host_approved" and not _approval_bound(envelope):
        return Verdict(False, "unbound")
    return _verified(agent, envelope, keys, _expected_host(agent, envelope), current)
