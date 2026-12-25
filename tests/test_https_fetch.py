# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent's downloads never leave HTTPS, redirects included (28.6).

``urllib.request.urlopen`` follows a redirect from https to plain http;
``core/https_fetch`` refuses it, and every agent download path uses it.
"""

import email.message
import inspect
import io
import urllib.error
import urllib.request
from unittest.mock import patch

import pytest

from src.sysmanage_agent.backup import equip_release
from src.sysmanage_agent.core import https_fetch
from src.sysmanage_agent.operations import (
    agent_self_upgrade,
    homebrew_install,
    package_manager_operations,
)


def _redirect(start, location, code=302):
    handler = https_fetch.HttpsOnlyRedirects()
    request = urllib.request.Request(start)
    return handler.redirect_request(
        request, io.BytesIO(b""), code, "Found", email.message.Message(), location
    )


@pytest.mark.parametrize(
    "location",
    [
        "http://repo.example.com/agent/latest.txt",
        "HTTP://repo.example.com/x",
        "ftp://repo.example.com/x",
        "file:///etc/passwd",
    ],
)
def test_a_redirect_away_from_https_is_refused(location):
    with pytest.raises(urllib.error.URLError) as caught:
        _redirect("https://repo.example.com/agent/latest.txt", location)
    assert "away from https" in str(caught.value)


@pytest.mark.parametrize(
    "location,expected",
    [
        ("https://cdn.example.com/pkg", "https://cdn.example.com/pkg"),
        ("https://repo.example.com/other/path", "https://repo.example.com/other/path"),
    ],
)
def test_an_https_redirect_is_followed(location, expected):
    followed = _redirect("https://repo.example.com/agent/latest.txt", location)
    assert followed is not None
    assert followed.full_url == expected


@pytest.mark.parametrize("url", ["http://repo.example.com/x", "file:///etc/passwd"])
def test_only_an_https_url_is_opened(url):
    with patch.object(https_fetch, "opener") as opener:
        with pytest.raises(urllib.error.URLError):
            https_fetch.urlopen(url, timeout=5)
        with pytest.raises(urllib.error.URLError):
            https_fetch.urlopen(urllib.request.Request(url), timeout=5)
    opener.assert_not_called()


def test_an_https_url_goes_through_the_guarded_opener():
    with patch.object(https_fetch, "opener") as opener:
        https_fetch.urlopen("https://repo.example.com/x", timeout=7)
    opener.return_value.open.assert_called_once_with(
        "https://repo.example.com/x", timeout=7
    )


def test_the_opener_uses_the_guarded_redirect_handler():
    handlers = https_fetch.opener().handlers
    redirects = [
        h for h in handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
    ]
    assert len(redirects) == 1
    assert isinstance(redirects[0], https_fetch.HttpsOnlyRedirects)


@pytest.mark.parametrize(
    "function",
    [
        agent_self_upgrade._fetch,  # pylint: disable=protected-access
        homebrew_install._fetch,  # pylint: disable=protected-access
        package_manager_operations.PackageManagerOperations._download_installer,  # pylint: disable=protected-access
        equip_release.fetch,
    ],
)
def test_every_download_path_uses_it(function):
    source = inspect.getsource(function)
    assert "https_fetch.urlopen(" in source
    assert "urllib.request.urlopen(" not in source


def test_the_self_upgrade_reports_a_refused_redirect_as_an_upgrade_error():
    refused = urllib.error.URLError("refused a redirect away from https")
    with patch.object(https_fetch, "urlopen", side_effect=refused):
        with pytest.raises(agent_self_upgrade.UpgradeError):
            agent_self_upgrade._fetch(  # pylint: disable=protected-access
                "https://repo.sysmanage.org/agent/x", 10
            )
