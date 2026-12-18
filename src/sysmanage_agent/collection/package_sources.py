# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every enabled package source this host installs from (server 27.2).

The third-party repository report names PPAs, COPRs and the like; a restore
drill needs ALL of them -- the main archive and any mirror too -- because a
sandbox copy of this host may reach only the package sources the host itself
uses.  Read from the package manager's own files, nothing run:

* apt: ``/etc/apt/sources.list`` and ``sources.list.d/*.list`` (one-line
  ``deb`` / ``deb-src`` entries) and ``*.sources`` (deb822 ``URIs:``,
  skipped when ``Enabled: no``);
* dnf / yum: ``/etc/yum.repos.d/*.repo`` ``baseurl``, ``mirrorlist`` and
  ``metalink``, skipped when ``enabled=0``;
* zypper: ``/etc/zypp/repos.d/*.repo`` ``baseurl``, skipped when
  ``enabled=0``;
* apk (Alpine, 28.16 A27): ``/etc/apk/repositories``, one URL a line (a
  ``@tag`` prefix dropped);
* pacman (Arch): every uncommented ``Server =`` in ``/etc/pacman.conf`` and
  the mirror lists it ``Include``s (``$repo`` / ``$arch`` left as written:
  the host name is what a drill allows).

Each source is ``{"url": ..., "kind": "apt" | "dnf" | "zypper" | "apk" |
"pacman"}``, once.
"""

import configparser
import glob
import posixpath
import re
from typing import Callable, Dict, Iterable, List, Optional

APT_LIST = "/etc/apt/sources.list"
APT_DIR = "/etc/apt/sources.list.d"
YUM_DIR = "/etc/yum.repos.d"
ZYPP_DIR = "/etc/zypp/repos.d"
APK_REPOSITORIES = "/etc/apk/repositories"
PACMAN_CONF = "/etc/pacman.conf"
MAX_SOURCES = 200

Reader = Callable[[str], Optional[str]]


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(1 << 20)
    except OSError:
        return None


def _one_line(text: str) -> List[str]:
    """``deb [options] URI suite...`` lines: their URIs."""
    urls = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if not words or words[0] not in ("deb", "deb-src"):
            continue
        rest = words[1:]
        if rest and rest[0].startswith("["):
            # ``[arch=amd64 signed-by=...]``: up to the word that closes it.
            end = next(
                (i for i, word in enumerate(rest) if word.endswith("]")), len(rest)
            )
            rest = rest[end + 1 :]
        if rest:
            urls.append(rest[0])
    return urls


def _deb822(text: str) -> List[str]:
    """deb822 stanzas: the URIs of every stanza not ``Enabled: no``."""
    urls = []
    for stanza in re.split(r"\n\s*\n", text):
        fields: Dict[str, str] = {}
        for line in stanza.splitlines():
            if line.startswith("#") or ":" not in line or line[:1].isspace():
                continue
            key, value = line.split(":", 1)
            fields[key.strip().lower()] = value.strip()
        if fields.get("enabled", "yes").lower() in ("no", "false", "0"):
            continue
        urls += fields.get("uris", "").split()
    return urls


def _ini(text: str, keys: Iterable[str]) -> List[str]:
    """``.repo`` files: the URLs of every enabled section."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    urls = []
    for section in parser.sections():
        if parser.get(section, "enabled", fallback="1").strip() in ("0", "no", "false"):
            continue
        for key in keys:
            urls += parser.get(section, key, fallback="").split()
    return urls


def _apk(text: str) -> List[str]:
    urls = []
    for line in text.splitlines():
        words = line.split("#", 1)[0].split()
        if words and words[0].startswith("@"):
            words = words[1:]
        if words:
            urls.append(words[0])
    return urls


def _pacman_values(text: str, key: str) -> List[str]:
    values = []
    for line in text.splitlines():
        name, sep, value = line.split("#", 1)[0].partition("=")
        if sep and name.strip() == key and value.strip():
            values.append(value.strip())
    return values


def _pacman(read: Reader) -> List[str]:
    """Servers of pacman.conf and of each mirror list it includes."""
    conf = read(PACMAN_CONF) or ""
    urls = _pacman_values(conf, "Server")
    for include in dict.fromkeys(_pacman_values(conf, "Include")):
        urls += _pacman_values(read(include) or "", "Server")
    return urls


# (directory, file pattern, parser, kind), read in this order.
_SOURCE_DIRS = (
    (APT_DIR, "*.list", _one_line, "apt"),
    (APT_DIR, "*.sources", _deb822, "apt"),
    (
        YUM_DIR,
        "*.repo",
        lambda text: _ini(text, ("baseurl", "mirrorlist", "metalink")),
        "dnf",
    ),
    (ZYPP_DIR, "*.repo", lambda text: _ini(text, ("baseurl",)), "zypper"),
)


def _add(found: List[Dict[str, str]], urls: Iterable[str], kind: str) -> None:
    """Append each new source, up to MAX_SOURCES."""
    for url in urls:
        entry = {"url": url, "kind": kind}
        if entry not in found and len(found) < MAX_SOURCES:
            found.append(entry)


def collect(read: Reader = _read, listing: Callable[[str], List[str]] = glob.glob) -> List[
    Dict[str, str]
]:  # fmt: skip
    """This host's enabled package sources."""
    found: List[Dict[str, str]] = []
    _add(found, _one_line(read(APT_LIST) or ""), "apt")
    for directory, pattern, parse, kind in _SOURCE_DIRS:
        for path in sorted(listing(posixpath.join(directory, pattern))):
            _add(found, parse(read(path) or ""), kind)
    _add(found, _apk(read(APK_REPOSITORIES) or ""), "apk")
    _add(found, _pacman(read), "pacman")
    return found
