# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""This agent's own ML-DSA-87 key: proof of who it is (ROADMAP 28.4 / 28.23).

The agent's host token is a classical shared secret: whoever copies it could
ask for connection tokens as this host.  So the agent also holds an ML-DSA-87
key pair, created the first time it is needed and kept in
``agent_identity_mldsa.key`` (mode 0600) in its configuration directory, and
signs ``signed_command.auth_proof_bytes`` each time it asks for a connection
token.  The server records the public key the first time it sees a valid
proof from a host that also presented its host token; from then on it refuses
that host a connection token without a proof from the same key.

Losing the key file therefore locks the host out until an administrator lets
the server forget the old key (sysmanage-docs, trust and keys).  The pin
reset does not touch it: it is this host's identity, not the server's.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from pathlib import Path
from typing import Dict, Optional

from src.i18n import _
from src.security import pq_channel, signed_command

KEY_FILE = "agent_identity_mldsa.key"
HEADER_KEY = "x-agent-pq-key"
HEADER_PROOF = "x-agent-pq-proof"
HEADER_TIME = "x-agent-pq-time"
_SEED_BYTES = 32

logger = logging.getLogger(__name__)


def key_path(config_dir) -> Optional[Path]:
    if not isinstance(config_dir, (str, os.PathLike)) or not str(config_dir):
        return None
    return Path(config_dir) / KEY_FILE


def load_or_create(config_dir):
    """This agent's ML-DSA-87 private key; None where there is no ML-DSA."""
    found = pq_channel.modules()
    path = key_path(config_dir)
    if found is None or path is None:
        return None
    key_class = found[1].MLDSA87PrivateKey
    if path.exists():
        seed = base64.b64decode(path.read_text(encoding="ascii").strip())
        if len(seed) != _SEED_BYTES:
            raise ValueError(f"{path} does not hold an ML-DSA-87 seed")
        return key_class.from_seed_bytes(seed)
    key = key_class.generate()
    try:
        # O_EXCL: two processes starting together must not each write a key.
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return load_or_create(config_dir)
    with os.fdopen(fd, "w", encoding="ascii") as handle:
        handle.write(base64.b64encode(key.private_bytes_raw()).decode("ascii"))
    logger.info(_("Created this agent's post-quantum identity key at %s"), path)
    return key


def proof_headers(config_dir, host_id, now: Optional[int] = None) -> Dict[str, str]:
    """The headers proving this agent holds its key ({} when it cannot)."""
    if not host_id:
        return {}
    try:
        key = load_or_create(config_dir)
    except (OSError, ValueError) as error:
        logger.exception(
            _("Could not use this agent's post-quantum identity key: %s"), error
        )
        return {}
    if key is None:
        return {}
    timestamp = int(time.time()) if now is None else now
    signature = key.sign(signed_command.auth_proof_bytes(host_id, timestamp))
    return {
        HEADER_KEY: base64.b64encode(key.public_key().public_bytes_raw()).decode(),
        HEADER_PROOF: base64.b64encode(signature).decode(),
        HEADER_TIME: str(timestamp),
    }
