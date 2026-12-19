# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Equip's release package through the root helper (ROADMAP 28.3, Bryan's
decision 2026-12-18): an agent that is not root installs restate's release
file only with the server's signed SHA-256 for it -- the helper's
package_install -- never a sudo / doas rule that installs any file."""

# pylint: disable=redefined-outer-name

import asyncio
import sys

import pytest

from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release
from tests.test_backup_equip_platforms import SUMS, V, _body

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")


@pytest.fixture
def vouched(monkeypatch):
    calls, ran = [], []

    async def install(tool, files, option):
        calls.append((tool, list(files), option))
        return 0, "installed"

    async def run(argv):
        ran.append(argv)
        return 0, "ok"

    monkeypatch.setattr(equip.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(equip.host_mount, "systemd_running", lambda: True)
    monkeypatch.setattr(release, "_through_helper", lambda: True)
    monkeypatch.setattr(release, "_vouched_by_server", install)

    def fetch(url, _limit):
        if url.endswith("/latest"):
            return f"{release.RELEASES_URL}/tag/v{V}", b""
        if url.endswith("SHA256SUMS"):
            return url, SUMS.encode()
        return url, _body(url.rsplit("/", 1)[1])

    def go(tmp_path, system, info=None, machine="x86_64", release_text=None, **flags):
        if info is not None:
            monkeypatch.setattr(equip, "_os_release", lambda path="": info)
        monkeypatch.setattr(equip.platform, "machine", lambda: machine)
        return asyncio.run(equip.equip(str(tmp_path), run=run, fetch=fetch, system=system,
                                       release_text=release_text, **flags))  # fmt: skip

    return calls, ran, go


@pytest.mark.parametrize("system,info,machine,release_text,tool,name", [
    ("Linux", {"ID": "almalinux", "VERSION_ID": "10.0"}, "x86_64", None, "dnf",
     f"restate-{V}-1.el10.x86_64.rpm"),
    ("Linux", {"ID": "debian", "VERSION_ID": "13"}, "aarch64", None, "apt-get",
     f"restate-{V}-debian13-arm64.deb"),
    ("Linux", {"ID": "opensuse-leap", "VERSION_ID": "16.0"}, "x86_64", None, "zypper",
     f"restate-{V}-1.opensuseleap16.0.x86_64.rpm"),
    ("FreeBSD", None, "amd64", "15.1-RELEASE", "pkg-add",
     f"restate-{V}-freebsd-15.1-amd64.pkg"),
    ("OpenBSD", None, "amd64", "8.0", "pkg_add", f"restate-{V}-openbsd-8.0-amd64.tgz"),
    ("NetBSD", None, "amd64", "11.0", "pkg_add-netbsd",
     f"restate-{V}-netbsd-11.0-amd64.tgz"),
])  # fmt: skip
def test_the_release_file_goes_to_the_helper_with_its_published_name(
    vouched, tmp_path, system, info, machine, release_text, tool, name
):
    calls, ran, go = vouched
    result = go(tmp_path, system, info, machine, release_text)
    assert result["success"], result
    assert len(calls) == 1 and calls[0][0] == tool
    files = calls[0][1]
    assert name in [published for _path, published in files]
    # No sudo / doas install of the file itself.
    for argv in ran:
        assert not any(str(tmp_path / "equip") in word for word in argv), argv
    assert not list((tmp_path / "equip").iterdir())  # removed afterwards


def test_netbsd_tells_pkg_add_to_update_only_on_an_upgrade(vouched, tmp_path):
    calls, _ran, go = vouched
    go(tmp_path, "NetBSD", None, "amd64", "11.0")
    go(tmp_path, "NetBSD", None, "amd64", "11.0", upgrade=True)
    assert [option for _tool, _files, option in calls] == [None, "-U"]


def test_a_refused_install_is_the_failure(vouched, tmp_path, monkeypatch):
    _calls, _ran, go = vouched

    async def refuse(_tool, _files, _option):
        return 1, "The server did not vouch for the package: HTTP 404, unknown file"

    monkeypatch.setattr(release, "_vouched_by_server", refuse)
    result = go(tmp_path, "FreeBSD", None, "amd64", "15.1-RELEASE")
    assert result["reason"] == "install_failed" and "vouch" in result["detail"]
    assert not list((tmp_path / "equip").iterdir())


def test_without_the_helper_it_installs_as_before(vouched, tmp_path, monkeypatch):
    """A root agent (or one with no helper) runs the package tool itself."""
    calls, ran, go = vouched
    monkeypatch.setattr(release, "_through_helper", lambda: False)
    assert go(tmp_path, "FreeBSD", None, "amd64", "15.1-RELEASE")["success"]
    assert not calls
    assert any(argv[-3:-1] == ["add", "-f"] for argv in ran), ran
