# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent sets HOME for itself: launchd gives none, and brew refuses to run
without it (macbookair's ClamAV deployment, production, 2026-11-30)."""

from pathlib import Path

from src.sysmanage_agent.core.process_env import ensure_home

REPO = Path(__file__).resolve().parents[1]


def test_missing_home_is_taken_from_the_account():
    env = {"PATH": "/usr/bin:/bin"}
    assert ensure_home(env, home=lambda: "/var/root") == "/var/root"
    assert env["HOME"] == "/var/root"


def test_empty_home_counts_as_missing():
    env = {"HOME": ""}
    ensure_home(env, home=lambda: "/var/root")
    assert env["HOME"] == "/var/root"


def test_an_existing_home_is_never_replaced():
    env = {"HOME": "/Users/someone"}
    assert ensure_home(env, home=lambda: "/var/root") is None
    assert env["HOME"] == "/Users/someone"


def test_no_account_home_leaves_the_environment_alone():
    env = {}
    assert ensure_home(env, home=lambda: None) is None
    assert "HOME" not in env


def test_the_agent_sets_home_before_it_starts():
    main = (REPO / "main.py").read_text(encoding="utf-8")
    entry = main[main.index('if __name__ == "__main__":') :]
    assert entry.index("ensure_home()") < entry.index("SysManageAgent(")


def test_the_launchd_plist_gives_home_and_homebrew_on_the_path():
    makefile = (REPO / "Makefile").read_text(encoding="utf-8")
    plist = makefile[makefile.index("<string>com.sysmanage.agent</string>") :]
    plist = plist[: plist.index("</plist>")]
    assert "<key>HOME</key>" in plist
    assert ":/opt/homebrew/bin" in plist and ":/usr/local/sbin" in plist
