# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Downloads over HTTPS only, redirects included (ROADMAP 28.6).

The agent's download paths (its own upgrade, the Homebrew and package
manager installers, restate for a storage host) checked that the URL they
start from is https://.  ``urllib.request.urlopen`` then follows any
redirect, https to plain http included, so a server or CDN answering with a
``Location: http://...`` (or anyone who could make it) moved the rest of the
download onto plain HTTP.  Here a redirect away from https is refused.
"""

import contextlib
import urllib.error
import urllib.parse
import urllib.request
from typing import Union

HTTPS = "https"


def _scheme(url: str) -> str:
    return urllib.parse.urlsplit(url).scheme.lower()


class HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to another https:// URL."""

    def redirect_request(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self, req, fp, code, msg, headers, newurl
    ):
        # A relative Location is resolved against the https URL it came from.
        target = urllib.parse.urljoin(req.full_url, newurl)
        if _scheme(target) != HTTPS:
            with contextlib.suppress(Exception):
                fp.close()
            raise urllib.error.URLError(
                f"refused a redirect away from https ({code} to {target})"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener() -> urllib.request.OpenerDirector:
    """urllib's default opener, its redirect handler replaced."""
    return urllib.request.build_opener(HttpsOnlyRedirects)


def urlopen(request: Union[str, urllib.request.Request], timeout: float):
    """``urllib.request.urlopen`` for an https:// URL, never leaving https."""
    url = request.full_url if isinstance(request, urllib.request.Request) else request
    if _scheme(url) != HTTPS:
        raise urllib.error.URLError(f"{url} is not an https:// URL")
    # The URL is https:// (checked above) and so is every redirect.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    return opener().open(request, timeout=timeout)  # nosec B310
