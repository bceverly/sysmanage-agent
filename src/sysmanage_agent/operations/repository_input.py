# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""What a third-party repository identifier from the server may be (28.2).

The values reach ``add-apt-repository``, ``dnf copr`` / ``config-manager``
and ``zypper`` as root.  Two ways in, both refused here:

* an OPTION: a value starting with ``-`` (``--no-gpgcheck`` as a zypper URL
  or alias) is read as a flag;
* a source that switches signature checks off: ``deb [trusted=yes]
  http://host/ ./`` (also ``allow-insecure=``, ``allow-weak=``,
  ``allow-downgrade-to-insecure=``), or a zypper URL whose query sets
  ``ssl_verify`` or any other option.

Each check returns None when the value is acceptable, else a fixed English
reason for the log; the handler answers the server with its own fixed,
translated message.
"""

import re
from typing import Any, Optional
from urllib.parse import urlparse

# ppa:owner/name (Launchpad: lowercase letters, digits, ``. + -``; names
# also ``_``).
_PPA = re.compile(r"\Appa:[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9._+-]*\Z", re.I)
# deb / deb-src, an optional [options] block, an http(s) URL, then the
# suite and components (plain words).
_DEB = re.compile(
    r"\Adeb(?:-src)?[ \t]+(?:\[(?P<opts>[^\]\n]*)\][ \t]+)?"
    r"(?P<url>https?://[^\s\[\]]+)(?P<rest>(?:[ \t]+[A-Za-z0-9._/~+-]+)*)\Z"
)
_UNSAFE_DEB_OPTIONS = (
    "trusted",
    "allow-insecure",
    "allow-weak",
    "allow-downgrade-to-insecure",
)
# A dnf / zypper repository id or alias.
# re.ASCII: \w is A-Za-z0-9_ only (Unicode letters and digits otherwise).
_REPO_ID = re.compile(r"\A\w[A-Za-z0-9_.:@+-]{0,254}\Z", re.ASCII)
# COPR: [hub/]owner/project, owner may be @group.
_COPR = re.compile(
    r"\A(?:[A-Za-z0-9][A-Za-z0-9.-]*/)?@?[A-Za-z0-9_][A-Za-z0-9_.-]*"
    r"/[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z"
)


def _text(value: Any) -> Optional[str]:
    """``value`` when it is one line of text, else None."""
    if not isinstance(value, str) or not value or len(value) > 1024:
        return None
    if any(ord(char) < 32 and char != "\t" for char in value):
        return None
    return value


def apt_repository_problem(identifier: Any) -> Optional[str]:
    """``ppa:owner/name`` or a ``deb`` line with an http(s) URL and no
    option that turns off signature checks."""
    text = _text(identifier)
    if text is None:
        return "repository is empty, too long or more than one line"
    text = text.strip()
    if _PPA.match(text):
        return None
    match = _DEB.match(text)
    if not match:
        return "repository is neither ppa:owner/name nor a deb line with an http(s) URL"
    for option in (match.group("opts") or "").split():
        key = option.split("=", 1)[0].rstrip("+-").lower()
        if key in _UNSAFE_DEB_OPTIONS:
            return f"repository option {key} turns off signature checks"
    return None


def copr_problem(identifier: Any) -> Optional[str]:
    """``owner/project`` (or ``@group/project``, ``hub/owner/project``)."""
    text = _text(identifier)
    if text is None or not _COPR.match(text) or ".." in text:
        return "COPR repository is not owner/project"
    return None


def repo_id_problem(name: Any) -> Optional[str]:
    """A dnf repository id / zypper alias: a plain name, never an option."""
    text = _text(name)
    if text is None or not _REPO_ID.match(text):
        return "repository name is not a plain name"
    return None


def zypper_url_problem(url: Any) -> Optional[str]:
    """An http(s) URL with a host and no query (zypper reads options such
    as ``ssl_verify=no`` from the query) or fragment."""
    text = _text(url)
    if text is None or any(char.isspace() for char in text):
        return "repository URL is empty or has spaces"
    try:
        parsed = urlparse(text)
    except ValueError:  # an unclosed IPv6 bracket ("http://[x"), 28.2 fuzz
        return "repository URL is not a URL"
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "repository URL is not http(s)"
    if parsed.query or parsed.fragment or "?" in text or "#" in text:
        return "repository URL has a query or fragment"
    return None


# A Homebrew tap: ``user/repo`` (GitHub's account and repository name
# characters), never an option and never a path.
# re.ASCII: \w is A-Za-z0-9_ only (Unicode letters and digits otherwise).
_TAP = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,38}/\w[A-Za-z0-9_.-]{0,99}\Z", re.ASCII
)


def tap_problem(tap: Any) -> Optional[str]:
    """``user/repo``: exactly one ``/``, no leading ``-``, no ``..``."""
    if not isinstance(tap, str) or not _TAP.match(tap) or ".." in tap:
        return "Homebrew tap is not user/repo"
    return None
