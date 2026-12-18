# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's OpenPGP key rules, for the paths that do not go through
it (root agents: Alpine, OpenBSD, macOS; Windows) (ROADMAP 28.2).

* a fingerprint is 40 or 64 hex digits (so it can never read as a gpg
  option);
* an import is one ASCII-armored PUBLIC key block of at most 256 KiB: no
  secret key material, and exactly one primary key, whose fingerprint is the
  one the command names (checked from ``gpg --import-options show-only``);
* a named user's keyring belongs to an ordinary user: never root, never a
  system account (uid below 1000, 500 on macOS), as the helper's
  ``gpg.min_uid`` / ``gpg.deny_users`` defaults say.
"""

import re
from typing import Any, Optional

from src.i18n import _

FINGERPRINT = re.compile(r"^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\Z")
MAX_KEY_BYTES = 262144
MIN_UID = 1000
MACOS_MIN_UID = 500
DENY_USERS = frozenset({"root", "toor"})


def fingerprint(value: Any) -> Optional[str]:
    """The fingerprint in upper case, or None when it is not one."""
    if not isinstance(value, str) or not FINGERPRINT.match(value):
        return None
    return value.upper()


def public_key_refusal(armored: Any) -> Optional[str]:
    """Why ``armored`` is not accepted as a public key block, or None."""
    if not isinstance(armored, str) or len(armored.encode("utf-8")) > MAX_KEY_BYTES:
        return _("no key, or larger than 256 KiB")
    if "-----BEGIN PGP PUBLIC KEY BLOCK-----" not in armored or (
        "PRIVATE KEY" in armored
    ):
        return _("only an armored OpenPGP public key is accepted")
    return None


def shown_key_refusal(listing: str, wanted: str) -> Optional[str]:
    """Why the ``--with-colons --import-options show-only`` listing of a block
    is refused, or None: secret material, not exactly one primary key, or
    not the fingerprint the command names."""
    records = [line.split(":") for line in listing.splitlines()]
    if any(record[0] in ("sec", "ssb") for record in records):
        return _("the block carries secret key material")
    primaries = [i for i, record in enumerate(records) if record[0] == "pub"]
    if len(primaries) != 1:
        return _("the block must hold exactly one key")
    found = {
        record[9].upper()
        for record in records
        if record[0] == "fpr" and len(record) > 9
    }
    if wanted not in found:
        return _("the key's fingerprint is not the one named")
    return None


def target_user_refusal(username: str, system: str) -> Optional[str]:
    """Why ``username``'s keyring may not be written, or None."""
    if username in DENY_USERS:
        return _("%s is not a user whose keyring the agent writes") % username
    try:
        import pwd  # pylint: disable=import-outside-toplevel

        uid = pwd.getpwnam(username).pw_uid
    except (ImportError, KeyError):
        return None  # Windows, or no such user (reported later)
    lowest = MACOS_MIN_UID if system == "Darwin" else MIN_UID
    if uid < lowest:
        return _("%s is not a user whose keyring the agent writes") % username
    return None
