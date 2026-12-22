# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""A root agent's self-upgrade on Alpine and OpenBSD checks the release's
signature when the host trusts the project's key (ROADMAP 28.6, 2026-12-22),
and keeps today's sha256-only install where it does not: an older host has no
key, and pkg_add -D unsigned / apk --allow-untrusted still take the newly
signed packages (proven on OpenBSD 7.9 and Alpine 3.22-3.25)."""

from unittest.mock import patch

import pytest

from src.sysmanage_agent.operations import agent_self_upgrade as up


@pytest.fixture(name="as_root", autouse=True)
def _as_root():
    with patch.object(up.os, "geteuid", return_value=0, create=True):
        yield


def _with_keys(*present):
    return patch.object(up.os.path, "isfile", side_effect=lambda path: path in present)


def test_alpine_checks_the_signature_when_the_key_is_installed():
    with _with_keys(up.APK_KEY):
        assert up.install_steps("alpine", "/w/a.apk")[0] == [
            "/sbin/apk",
            "add",
            "/w/a.apk",
        ]
    with _with_keys():
        assert up.install_steps("alpine", "/w/a.apk")[0] == [
            "/sbin/apk", "add", "--allow-untrusted", "/w/a.apk"]  # fmt: skip


def test_openbsd_checks_the_signature_when_the_key_is_installed():
    with _with_keys(up.SIGNIFY_KEY):
        assert up.install_steps("openbsd", "/w/p.tgz")[0] == [
            "/usr/sbin/pkg_add", "-r", "/w/p.tgz"]  # fmt: skip
    with _with_keys():
        assert up.install_steps("openbsd", "/w/p.tgz")[0] == [
            "/usr/sbin/pkg_add", "-D", "unsigned", "-r", "/w/p.tgz"]  # fmt: skip


def test_the_keys_are_the_ones_the_release_publishes():
    # scripts/sign-release-packages.sh: apk looks the key up by the name in
    # the signature, pkg_add only trusts /etc/signify/*-pkg.pub
    assert up.APK_KEY == "/etc/apk/keys/sysmanage-release.rsa.pub"
    assert up.SIGNIFY_KEY == "/etc/signify/sysmanage-pkg.pub"
