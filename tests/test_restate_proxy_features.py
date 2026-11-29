# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The grant keys a storage host may write are the ones ITS restate-proxy
reads (``restate-proxy --features``, restate 3.5.0.3), not the ones
``restate features`` lists for restate's own release: a FreeBSD lab host ran
restate 3.5.0.2 over a 3.2.1.9 proxy (2026-11-29).  A proxy too old to say
is taken to read the old keys only (not ``snapshot`` or ``once``)."""

import subprocess
from types import SimpleNamespace

from src.sysmanage_agent.backup import restate_contract as contract
from src.sysmanage_agent.backup import restate_probe as probe

RESTATE = {
    "version": "3.5.0.2",
    "job_keys": ["action"],
    "job_commands": ["buildsheet", "autoinstall"],
    "image_from": True,
    "grant_keys": ["bandwidth", "snapshot", "once", "expires", "max_sessions"],
}
PROXY = {"version": "3.5.0.3", "protocol": 1, "restore_grant": True,
         "grant_keys": ["bandwidth", "snapshot", "once", "expires", "max_sessions",
                        "label"]}  # fmt: skip


def test_the_proxys_own_keys_decide():
    merged = contract.with_proxy(RESTATE, PROXY)
    assert merged["grant_keys"] == PROXY["grant_keys"] and merged["restore_grant"]
    assert contract.clone_ready(merged)
    assert "clone_vm" in contract.storage_abilities(merged)
    assert RESTATE["grant_keys"][-1] == "max_sessions"  # restate's own untouched


def test_a_proxy_that_cannot_say_reads_no_restore_grant():
    merged = contract.with_proxy(RESTATE, None)
    assert merged["grant_keys"] == ["bandwidth", "expires", "max_sessions"]
    assert merged["restore_grant"] is False
    assert not contract.clone_ready(merged)
    assert "clone_vm" not in contract.storage_abilities(merged)
    # Bandwidth limits predate the proxy's --features and stay.
    assert "proxy_bandwidth" in contract.storage_abilities(merged)


def test_a_proxy_without_restore_grants_cannot_clone():
    merged = contract.with_proxy(RESTATE, dict(PROXY, restore_grant=False))
    assert not contract.clone_ready(merged)


def test_no_restate_is_no_features():
    assert contract.with_proxy(None, PROXY) is None


def _run(stdout, code=0):
    return lambda *a, **k: SimpleNamespace(returncode=code, stdout=stdout)


def test_the_probe_asks_the_proxy_and_caches(monkeypatch, tmp_path):
    proxy = tmp_path / "restate-proxy"
    proxy.write_text("#!/bin/sh\n")
    probe.forget()
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        return SimpleNamespace(
            returncode=0, stdout='{"protocol": 1, "grant_keys": ["once"]}'
        )

    monkeypatch.setattr(subprocess, "run", run)

    def lookup(_name):
        return str(proxy)

    assert probe.proxy_features(lookup)["grant_keys"] == ["once"]
    assert probe.proxy_features(lookup)["grant_keys"] == ["once"]
    assert calls == [[str(proxy), "--features"]]
    probe.forget()


def test_an_older_proxy_has_no_features(monkeypatch, tmp_path):
    proxy = tmp_path / "restate-proxy"
    proxy.write_text("#!/bin/sh\n")
    probe.forget()
    monkeypatch.setattr(subprocess, "run", _run("usage: restate-proxy ...", code=64))
    assert probe.proxy_features(lambda name: str(proxy)) is None
    probe.forget()
    monkeypatch.setattr(subprocess, "run", _run('{"protocol": 1}'))
    assert probe.proxy_features(lambda name: str(proxy)) is None
    probe.forget()


def test_no_proxy_installed():
    assert probe.proxy_features(lambda name: None, exists=lambda path: False) is None
