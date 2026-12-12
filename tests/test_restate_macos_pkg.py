# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate installed on macOS from its release package (2026-12-12).

macbookair had restate 4.1.0.7 from the release's .pkg, and Homebrew with no
restate: the host counted as a Homebrew one, Homebrew never listed a newer
restate, and the release check skipped it, so nothing was ever reported.
"""

from src.sysmanage_agent.backup import equip
from src.sysmanage_agent.backup import equip_release as release
from src.sysmanage_agent.collection import restate_release_updates as updates

BREW = "/opt/homebrew/bin/brew"


def _exists(*present):
    return lambda path: path in present


def test_the_receipt_wins_over_homebrew():
    found = equip.target(
        "Darwin", machine="arm64", exists=_exists(release.PKG_RECEIPT, BREW)
    )
    assert found.kind == release.MACOS_PKG


def test_homebrew_alone_stays_homebrew():
    found = equip.target("Darwin", machine="arm64", exists=_exists(BREW))
    assert found.kind == equip.MACOS


def test_the_universal_package_is_the_asset():
    name = "restate-5.5.0.1-macos-universal.pkg"
    assert release.asset_names(
        release.MACOS_PKG, "5.5.0.1", "", "arm64", {name: "x"}
    ) == [name]
    assert release.asset_names(release.MACOS_PKG, "5.5.0.1", "", "arm64", {}) is None


def test_installed_with_installer():
    steps = release.install_steps(
        release.MACOS_PKG, ["/var/lib/a/equip/r.pkg"], upgrade=True
    )
    assert steps == [
        ["/usr/sbin/installer", "-pkg", "/var/lib/a/equip/r.pkg", "-target", "/"]
    ]


def test_a_package_install_is_listed_when_behind():
    found = updates.available(
        "Darwin",
        versions=lambda: {"restate": "4.1.0.7", "restate_proxy": "4.1.0.7"},
        latest=lambda: "5.5.0.1",
        from_release=lambda _s: True,
    )
    assert [(u["package_name"], u["available_version"]) for u in found] == [
        ("restate", "5.5.0.1"),
        ("restate-proxy", "5.5.0.1"),
    ]
    assert release.MACOS_PKG in release.KINDS
