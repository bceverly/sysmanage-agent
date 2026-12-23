# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The self-upgrade checks every checksum the repository publishes beside
the package: SHA-512 since 28.28, SHA-256 for the transition releases."""

import hashlib

import pytest

from src.sysmanage_agent.operations import agent_self_upgrade as up

BASE = "https://repo.sysmanage.org/agent"
VERSION = "3.16.1.40"
ASSET = "sysmanage-agent-3.16.1.40.tgz"
BODY = b"the agent package"
URL = f"{BASE}/netbsd/packages/{VERSION}/{ASSET}"


def _fetch(sha512=None, sha256=None, body=BODY):
    files = {URL: body}
    if sha512 is not None:
        files[URL + ".sha512"] = f"{sha512}  {ASSET}\n".encode()
    if sha256 is not None:
        files[URL + ".sha256"] = f"{sha256}  {ASSET}\n".encode()

    def fetch(url, _limit):
        if url not in files:
            raise up.UpgradeError(f"404 {url}")
        return files[url]

    return fetch


GOOD512 = hashlib.sha512(BODY).hexdigest()
GOOD256 = hashlib.sha256(BODY).hexdigest()
BAD512 = "0" * 128
BAD256 = "0" * 64


@pytest.mark.parametrize(
    "sha512, sha256",
    [(GOOD512, GOOD256), (GOOD512, None), (None, GOOD256)],
    ids=["both", "sha512-only", "sha256-only (older release)"],
)
def test_a_package_matching_what_is_published_is_taken(tmp_path, sha512, sha256):
    path = up.download(BASE, "netbsd", ASSET, VERSION, str(tmp_path),
                       fetch=_fetch(sha512, sha256))  # fmt: skip
    with open(path, "rb") as handle:
        assert handle.read() == BODY


@pytest.mark.parametrize(
    "sha512, sha256",
    [(BAD512, GOOD256), (GOOD512, BAD256), (BAD512, None)],
    ids=["sha512-wrong", "sha256-wrong", "sha512-only-wrong"],
)
def test_any_published_checksum_that_differs_refuses_it(tmp_path, sha512, sha256):
    with pytest.raises(up.UpgradeError, match="does not match"):
        up.download(BASE, "netbsd", ASSET, VERSION, str(tmp_path),
                    fetch=_fetch(sha512, sha256))  # fmt: skip
    assert not list(tmp_path.iterdir())


def test_no_checksum_published_refuses_it(tmp_path):
    with pytest.raises(up.UpgradeError, match="no checksum published"):
        up.download(BASE, "netbsd", ASSET, VERSION, str(tmp_path), fetch=_fetch())


def test_a_checksum_file_that_is_not_one_refuses_it(tmp_path):
    with pytest.raises(up.UpgradeError, match="is not a sha512 checksum"):
        up.download(BASE, "netbsd", ASSET, VERSION, str(tmp_path),
                    fetch=_fetch("not-a-digest", GOOD256))  # fmt: skip
