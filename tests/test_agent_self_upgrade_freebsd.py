# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""FreeBSD self-upgrade from the signed pkg repository (ROADMAP 28.6,
2026-12-27): no package file is ever downloaded or installed; the project's
pinned key and repository configuration are written (by the agent as root,
or its root helper's ``agent_pkg_repo``) and pkg upgrades by name."""

# pylint: disable=redefined-outer-name,unused-import,protected-access

import json
import os
from unittest.mock import patch

import pytest

from src.security import pq_channel
from src.sysmanage_agent.operations import agent_self_upgrade as up
from src.sysmanage_agent.operations import agent_self_upgrade_freebsd as fb
from tests.agent_helper_files_support import server  # noqa: F401
from tests.agent_helper_host_ops_support import env, read, write  # noqa: F401
from tests.agent_helper_support import _helper  # noqa: F401

BASE = "https://repo.example.org/agent"
ABI = "FreeBSD:14:amd64"
OTHER_KEY = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"


class Done:  # pylint: disable=too-few-public-methods
    def __init__(self, returncode=0, stdout=""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, ""


def _run(abi=ABI, code=0):
    calls = []

    def run(argv, **_kwargs):
        calls.append(list(argv))
        return Done(code, abi + "\n")

    run.calls = calls
    return run


def _fetch(published=True, latest="9.9.9.9"):
    asked = []

    def fetch(url, _limit):
        asked.append(url)
        if url.endswith("/latest.txt"):
            return latest.encode()
        if url.endswith("/meta.conf") and published:
            return b"version = 2;\n"
        raise up.UpgradeError(f"{url}: HTTP Error 404")

    fetch.asked = asked
    return fetch


def test_the_pinned_key_is_the_published_release_key_shape():
    lines = fb.PUBKEY_PEM.splitlines()
    assert lines[0] == "-----BEGIN PUBLIC KEY-----"
    assert lines[-1] == "-----END PUBLIC KEY-----"
    assert all(len(line) <= 64 for line in lines[1:-1])


def test_the_repository_configuration_is_the_install_docs_one():
    assert fb.repo_config(BASE) == (
        "sysmanage-agent: {\n"
        '  url: "https://repo.example.org/agent/freebsd/repo/${ABI}",\n'
        '  signature_type: "pubkey",\n'
        '  pubkey: "/usr/local/etc/ssl/sysmanage-freebsd.pub",\n'
        "  enabled: yes\n"
        "}\n"
    )


def test_the_abi_comes_from_pkg_and_must_look_like_one():
    run = _run()
    assert fb.pkg_abi(run) == ABI
    assert run.calls == [["/usr/local/sbin/pkg", "config", "ABI"]]
    with pytest.raises(up.UpgradeError, match="no usable ABI"):
        fb.pkg_abi(_run(abi="FreeBSD:14:amd64; rm -rf /"))
    with pytest.raises(up.UpgradeError, match="no usable ABI"):
        fb.pkg_abi(_run(code=1))

    def missing(*_a, **_k):
        raise FileNotFoundError("pkg")

    with pytest.raises(up.UpgradeError, match="cannot ask pkg"):
        fb.pkg_abi(missing)


def test_a_mirror_without_the_signed_repository_is_refused():
    fetch = _fetch(published=False)
    with pytest.raises(up.UpgradeError, match="only from a signed repository"):
        fb.check_published(BASE, ABI, fetch)
    assert fetch.asked == [f"{BASE}/freebsd/repo/{ABI}/meta.conf"]


def test_root_writes_the_key_and_the_repository(tmp_path):
    key, conf = tmp_path / "ssl" / "k.pub", tmp_path / "repos" / "sysmanage-agent.conf"
    fb.trust_as_root(BASE, str(key), str(conf))
    assert key.read_text() == fb.PUBKEY_PEM
    assert conf.read_text() == fb.repo_config(BASE)
    assert oct(key.stat().st_mode & 0o777) == "0o644"
    # The same key again (as the install docs leave it, any line width): kept.
    body = "".join(fb.PUBKEY_PEM.split("\n")[1:-2])
    key.write_text(
        "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----\n"
    )
    fb.trust_as_root(BASE + "/", str(key), str(conf))
    assert "BEGIN" in key.read_text() and len(key.read_text().splitlines()) == 3


def test_root_refuses_to_replace_another_key(tmp_path):
    key, conf = tmp_path / "k.pub", tmp_path / "r.conf"
    key.write_text(OTHER_KEY)
    with pytest.raises(up.UpgradeError, match="different key"):
        fb.trust_as_root(BASE, str(key), str(conf))
    assert key.read_text() == OTHER_KEY
    assert not conf.exists()


def test_the_runner_installs_by_name_only():
    with patch.object(fb, "elevate", side_effect=lambda argv, _system: argv):
        steps = fb.runner_steps()
    assert steps == [
        ["/usr/local/sbin/pkg", "update"],
        ["/usr/local/sbin/pkg", "upgrade", "-y", "sysmanage-agent"],
        ["/usr/sbin/service", "sysmanage_agent", "restart"],
    ]
    assert not any(word.endswith(".pkg") for step in steps for word in step)


def test_not_root_asks_the_helper_with_the_hosts_own_repository():
    asked = []

    def helper(payload):
        asked.append(payload)
        return {"ok": True}

    with patch.object(fb, "_is_root", return_value=False):
        steps = fb.prepare(BASE, _fetch(), _run(), helper)
    assert asked == [{"op": "agent_pkg_repo", "url": BASE}]
    assert steps[-1][-2:] == ["sysmanage_agent", "restart"]


def test_not_root_stops_when_the_helper_says_no_or_is_missing():
    with patch.object(fb, "_is_root", return_value=False):
        with pytest.raises(up.UpgradeError, match="key_mismatch"):
            fb.prepare(BASE, _fetch(), _run(),
                       lambda _p: {"ok": False, "code": "key_mismatch"})  # fmt: skip
        with patch("src.sysmanage_agent.core.root_helper.available",
                   return_value=False):  # fmt: skip
            with pytest.raises(up.UpgradeError, match="root helper"):
                fb.prepare(BASE, _fetch(), _run())


def test_root_prepare_writes_files_and_reports_write_errors(tmp_path):
    key, conf = tmp_path / "k.pub", tmp_path / "repos" / "a.conf"
    with patch.object(fb, "_is_root", return_value=True), patch.object(
        fb, "PUBKEY_PATH", str(key)
    ), patch.object(fb, "REPO_CONF", str(conf)):
        fb.prepare(BASE, _fetch(), _run())
        assert conf.read_text() == fb.repo_config(BASE)
        with patch.object(fb, "_replace", side_effect=PermissionError("denied")):
            conf.unlink()
            key.unlink()
            with pytest.raises(up.UpgradeError, match="cannot write"):
                fb.prepare(BASE, _fetch(), _run())


def test_upgrade_on_freebsd_never_fetches_a_package_file(tmp_path):
    fetch, started = _fetch(), []

    def popen(argv, **_kwargs):
        started.append(argv)

    with patch.object(fb, "_is_root", return_value=False), patch.object(
        up, "_workdir", return_value=str(tmp_path)
    ), patch.object(up, "host_machine", return_value="amd64"), patch.object(
        up.platform, "release", return_value="14.4-RELEASE"
    ), patch(
        "src.sysmanage_agent.core.root_helper.available", return_value=True
    ), patch(
        "src.sysmanage_agent.core.root_helper.request_sync",
        return_value={"ok": True},
    ):
        answer = up.upgrade(None, "3.16.1.1", fetch=fetch, run=_run(),
                            popen=popen, system="freebsd")  # fmt: skip
    assert answer["started"] and answer["version"] == "9.9.9.9"
    assert not any(url.endswith(".pkg") or ".sha" in url for url in fetch.asked)
    with open(tmp_path / "plan.json", encoding="utf-8") as handle:
        plan = json.load(handle)
    assert any(
        "upgrade" in step and "sysmanage-agent" in step for step in plan["steps"]
    )
    assert not any(w.endswith(".pkg") for step in plan["steps"] for w in step)
    assert started


def test_upgrade_on_freebsd_is_refused_without_the_signed_repository(tmp_path):
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up, "host_machine", return_value="amd64"
    ), patch.object(up.platform, "release", return_value="15.0-RELEASE"):
        with pytest.raises(up.UpgradeError, match="signed"):
            up.upgrade(None, "3.16.1.1", fetch=_fetch(published=False),
                       run=_run(), popen=None, system="freebsd")  # fmt: skip
    assert not (tmp_path / "plan.json").exists()


def test_no_freebsd_file_install_is_left():
    assert "freebsd" not in up.HELPER_INSTALL
    with pytest.raises(up.UpgradeError):
        up.install_steps("freebsd", "/w/p.pkg")


# ------------------------------------------- the root helper's agent_pkg_repo


posix_only = pytest.mark.skipif(
    os.name == "nt" or not pq_channel.supported(),
    reason="the helper is POSIX only and signs with ML-DSA",
)


@pytest.fixture
def freebsd(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "freebsd14")
    key = str(env.base) + "/usr/local/etc/ssl/sysmanage-freebsd.pub"
    env.part["FREEBSD_PKG_KEY_PATH"] = key
    env.key = key
    env.conf = env.part["FREEBSD_REPOS"] + "/sysmanage-agent.conf"
    return env


@posix_only
def test_the_helper_holds_the_same_key_as_the_agent(helper):
    part = helper.load_part("ops")
    assert part["FREEBSD_PKG_PUBKEY"] == fb.PUBKEY_PEM
    assert part["FREEBSD_PKG_KEY_PATH"] == fb.PUBKEY_PATH


@posix_only
def test_the_helper_writes_the_key_and_the_repository(freebsd):
    assert freebsd.call({"op": "agent_pkg_repo", "url": BASE + "/"})["ok"]
    assert read(freebsd.key) == fb.PUBKEY_PEM
    assert read(freebsd.conf) == fb.repo_config(BASE).replace(
        fb.PUBKEY_PATH, freebsd.key
    )
    # Again, with the key in place: kept, the repository rewritten.
    assert freebsd.call({"op": "agent_pkg_repo", "url": BASE})["ok"]


@posix_only
def test_the_helper_never_replaces_another_key(freebsd):
    write(freebsd.key, OTHER_KEY)
    assert freebsd.refused({"op": "agent_pkg_repo", "url": BASE}) == "key_mismatch"
    assert read(freebsd.key) == OTHER_KEY
    assert not os.path.exists(freebsd.conf)


@posix_only
@pytest.mark.parametrize("url", [
    "http://repo.example.org/agent", "https://repo.example.org/a\"b",
    "https://repo.example.org/a}\n", "file:///tmp/agent", 7,
])  # fmt: skip
def test_the_helper_refuses_anything_but_an_https_repository(freebsd, url):
    assert freebsd.refused({"op": "agent_pkg_repo", "url": url}) == "bad_field"


@posix_only
def test_the_helper_does_this_on_freebsd_only(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "linux")
    assert env.refused({"op": "agent_pkg_repo", "url": BASE}) == "wrong_family"
