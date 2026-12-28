# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The self-upgrade of an agent that is not root goes through the root
helper's package_install (ROADMAP 28.3, Bryan's decision 2026-12-18): the
package is installed only with the server's signed SHA-256 for it, never by
a sudo / doas rule that installs any file."""

import hashlib
import io
import json
import subprocess
from unittest.mock import Mock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges, package_vouch, root_helper
from src.sysmanage_agent.operations import agent_self_upgrade as up
from src.sysmanage_agent.operations import agent_upgrade_runner as runner

BASE = "https://repo.sysmanage.org/agent"
VERSION = "3.15.0.40"
BODY = b"the agent package"
HELPER = "/usr/local/sbin/sysmanage-agent-helper"
ENVELOPE = {"message_type": "command", "data": {"command_type": "package_hashes"}}


def _fetch(chan, asset):
    digest = hashlib.sha256(BODY).hexdigest()
    files = {
        f"{BASE}/{chan}/latest.txt": (VERSION + "\n").encode(),
        f"{BASE}/{chan}/packages/{VERSION}/{asset}": BODY,
        f"{BASE}/{chan}/packages/{VERSION}/{asset}.sha256": f"{digest}  {asset}\n".encode(),
    }

    def fetch(url, _limit):
        if url not in files:
            raise up.UpgradeError(f"404 {url}")
        return files[url]

    return fetch


@pytest.fixture
def not_root():
    """An agent that is not root, with the helper installed (NetBSD; FreeBSD
    installs from its signed repository, test_agent_self_upgrade_freebsd)."""
    with patch.object(package_vouch, "is_root", return_value=False), patch.object(
        root_helper, "find_helper", return_value=HELPER
    ), patch.object(agent_privileges, "is_root", return_value=False), patch.object(
        agent_privileges, "privilege_mode", return_value=agent_privileges.PRIV_SUDO
    ), patch.object(
        agent_privileges, "_sudo_installed", return_value=True
    ), patch.object(
        up.platform, "machine", return_value="amd64"
    ), patch.object(
        up.platform, "processor", return_value="amd64"
    ), patch.object(
        up.platform, "release", return_value="14.3-RELEASE"
    ):
        yield


def _upgrade(tmp_path, vouch, system="NetBSD"):
    chan, template = up.channel(system.lower(), "amd64", "14.3-RELEASE")
    asset = template.format(v=VERSION)
    popen = Mock()
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up, "as_declared", side_effect=lambda package: package
    ):
        out = up.upgrade(None, "3.15.0.30", fetch=_fetch(chan, asset), popen=popen,
                         system=system, vouch=vouch)  # fmt: skip
    return out, asset, chan


@pytest.mark.usefixtures("not_root")
def test_netbsd_installs_through_the_helper_with_the_servers_checksum(tmp_path):
    asked = []

    def vouch(kind, names, chan):
        asked.append((kind, names, chan))
        return ENVELOPE, {"keys": "the server's"}

    out, asset, chan = _upgrade(tmp_path, vouch)
    assert out["started"]
    assert asked == [(package_vouch.KIND_AGENT, [asset], chan)]
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    install, restart = plan["steps"]
    assert install == [
        "stdin:" + package_vouch.REQUEST_FILE,
        "sudo",
        "-n",
        HELPER,
        "request",
    ]
    assert restart[-2:] == ["/etc/rc.d/sysmanage_agent", "restart"]
    request = json.loads(
        (tmp_path / package_vouch.REQUEST_FILE).read_text(encoding="utf-8")
    )
    assert request == {
        "op": "package_install", "tool": "pkg_add-netbsd", "option": "-u",
        "files": [{"path": str(tmp_path / asset), "name": asset}],
        "envelope": ENVELOPE, "announcement": {"keys": "the server's"},
    }  # fmt: skip
    assert (tmp_path / package_vouch.REQUEST_FILE).stat().st_mode & 0o777 == 0o600


@pytest.mark.usefixtures("not_root")
def test_without_the_servers_checksum_nothing_is_installed(tmp_path):
    def refuse(_kind, _names, _chan):
        raise package_vouch.VouchError("The server did not vouch for the package")

    with pytest.raises(up.UpgradeError, match="did not vouch"):
        _upgrade(tmp_path, refuse)
    other = tmp_path / "x"
    other.mkdir()
    with pytest.raises(up.UpgradeError, match="not asked"):
        _upgrade(other, None)
    assert not (tmp_path / "plan.json").exists()


def test_root_installs_as_before(tmp_path):
    with patch.object(package_vouch, "is_root", return_value=True):
        steps = up._steps("netbsd", "/w/p.tgz", "p.tgz", "c", str(tmp_path),
                          None)  # fmt: skip  # pylint: disable=protected-access
    assert steps == up.install_steps("netbsd", "/w/p.tgz")


@pytest.mark.parametrize("system,tool,option", [
    ("openbsd", "pkg_add", "-r"),
    ("netbsd", "pkg_add-netbsd", "-u"),
    ("alpine", "apk", None),
])  # fmt: skip
def test_each_bsd_and_alpine_names_its_helper_tool(tmp_path, system, tool, option):
    with patch.object(root_helper, "find_helper", return_value=HELPER):
        steps = up.helper_steps(system, str(tmp_path / "p"), "published.tgz", "c",
                                str(tmp_path), lambda *a: (ENVELOPE, None))  # fmt: skip
    request = json.loads(
        (tmp_path / package_vouch.REQUEST_FILE).read_text(encoding="utf-8")
    )
    assert (request["tool"], request["option"]) == (tool, option)
    assert request["files"] == [{"path": str(tmp_path / "p"), "name": "published.tgz"}]
    assert steps[0][0] == "stdin:" + package_vouch.REQUEST_FILE


def test_the_runner_feeds_the_request_to_the_helper(tmp_path):
    """The detached runner gives the saved request to the step's standard
    input: the helper reads its request there (``request`` verb)."""
    (tmp_path / "install-request.json").write_text('{"op": "package_install"}',
                                                   encoding="utf-8")  # fmt: skip
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs.get("input")))
        return subprocess.CompletedProcess(argv, 0, "", "")

    steps = [["stdin:install-request.json", "sudo", "-n", HELPER, "request"],
             ["sudo", "-n", "/usr/sbin/service", "sysmanage_agent", "restart"]]  # fmt: skip
    assert runner.run_steps(steps, run, io.StringIO(), cwd=str(tmp_path)) == 0
    assert calls == [
        (["sudo", "-n", HELPER, "request"], '{"op": "package_install"}'),
        (["sudo", "-n", "/usr/sbin/service", "sysmanage_agent", "restart"], None),
    ]


@pytest.mark.parametrize(
    "word", ["stdin:../x.json", "stdin:/etc/shadow", "stdin:missing"]
)
def test_the_runner_reads_only_a_file_in_its_folder(tmp_path, word):
    out = io.StringIO()
    run = Mock(side_effect=AssertionError("must not run"))
    assert runner.run_steps([[word, "x"]], run, out, cwd=str(tmp_path)) == 1
    assert runner.run_steps([[word, "x"]], run, out, cwd=None) == 1


def _vouch_run(status, answer):
    # pylint: disable=import-outside-toplevel
    import asyncio

    from src.sysmanage_agent.communication import sealed_rest
    from src.sysmanage_agent.core import server_endpoint

    agent = Mock()
    agent.registration_manager.get_host_approval_from_db.return_value = Mock(
        host_id="h1"
    )
    seen = []

    async def post(_agent, _session, _endpoint, path, body):
        seen.append((path, body))
        return status, answer

    endpoint = Mock()
    endpoint.session_kwargs.return_value = {}
    with patch.object(sealed_rest, "post", post), patch.object(
        server_endpoint, "ServerEndpoint", return_value=endpoint
    ):
        result = asyncio.run(
            package_vouch.signed_hashes(agent, package_vouch.KIND_AGENT, ["a.pkg"], "c")
        )
    return result, seen


def test_the_vouch_client_asks_the_sealed_route_and_returns_the_envelope():
    envelope, seen = _vouch_run(200, {"envelope": ENVELOPE})
    assert envelope == ENVELOPE
    assert seen == [(package_vouch.ROUTE,
                     {"host_id": "h1", "kind": "agent", "names": ["a.pkg"], "channel": "c"})]  # fmt: skip


@pytest.mark.parametrize("status,answer", [
    (503, {"detail": "unsigned"}), (200, {}), (200, None), (404, "x"),
])  # fmt: skip
def test_a_server_that_does_not_vouch_is_an_error(status, answer):
    with pytest.raises(package_vouch.VouchError):
        _vouch_run(status, answer)


def test_an_unapproved_host_asks_nothing():
    agent = Mock()
    agent.registration_manager.get_host_approval_from_db.return_value = None
    with pytest.raises(package_vouch.VouchError):
        package_vouch._host_id(agent)  # pylint: disable=protected-access


def test_openbsd_asks_for_the_asset_under_its_channel(tmp_path):
    """The server reads ``packages/<v>/8.0/arm64/<file>.sha256``; the helper
    checks the file's own name."""
    asked = []

    def vouch(kind, names, chan):
        asked.append(names)
        return ENVELOPE, None

    with patch.object(root_helper, "find_helper", return_value=HELPER):
        up.helper_steps("openbsd", str(tmp_path / "sysmanage-agent-3.15.0.40p0.tgz"),
                        "8.0/arm64/sysmanage-agent-3.15.0.40p0.tgz", "openbsd",
                        str(tmp_path), vouch)  # fmt: skip
    request = json.loads(
        (tmp_path / package_vouch.REQUEST_FILE).read_text(encoding="utf-8")
    )
    assert asked == [["8.0/arm64/sysmanage-agent-3.15.0.40p0.tgz"]]
    assert request["files"][0]["name"] == "sysmanage-agent-3.15.0.40p0.tgz"


def test_the_asset_used_is_the_legacy_one_when_that_was_downloaded():
    # pylint: disable=protected-access
    asset = "sysmanage-agent-3.15.0.40-freebsd14.pkg"
    assert up._asset_used(asset, "/w/" + asset) == asset
    assert up._asset_used(asset, "/w/sysmanage-agent-3.15.0.40.pkg") == up.legacy_asset(
        asset
    )
