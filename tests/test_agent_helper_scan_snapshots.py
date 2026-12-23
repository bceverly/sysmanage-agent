# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper removes the malware scan's older ZFS snapshot
(installer/common/agent-helper-files ``scan_snapshot_remove``): one of the
scan's own ``<dataset>@sysmanage-scan-<time>`` names, never the newest (the
next scan's diff base), and only while the rules' ``malware_scan`` section
allows it.  An unprivileged agent took one of these on every pass and had no
way to remove the last one (2026-12-22).  zfs is a recording stub."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os

import pytest

from src.security import pq_channel
from src.sysmanage_agent.collection import malware_scan_changes as changes
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import env, server  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)

SNAPS = ["sysmanage-scan-1766300000", "sysmanage-scan-1766400000"]


def _remove(env, snapshot, dataset="tank/share"):
    env.rules["malware_scan"] = {"enabled": True}
    env.stub.listing["snapshot"] = "".join(f"tank/share@{s}\n" for s in SNAPS) + (
        "tank/share@sysmanage-scan-9999999999-keep\ntank/other@sysmanage-scan-1\n"
    )
    return {"op": "scan_snapshot_remove", "dataset": dataset, "snapshot": snapshot}


def test_the_older_scan_snapshot_goes(env):
    assert env.call(_remove(env, SNAPS[0]))["removed"]
    assert env.stub.calls[-1] == ["/fake/zfs", "destroy", f"tank/share@{SNAPS[0]}"]


def test_the_newest_scan_snapshot_stays(env):
    assert env.refused(_remove(env, SNAPS[1])) == "newest"
    assert not [c for c in env.stub.calls if "destroy" in c]


@pytest.mark.parametrize("snapshot, dataset", [
    ("sysmanage-offsite-20261201T000000Z", "tank/share"),
    ("keep-forever", "tank/share"),
    (f"{SNAPS[0]} -r", "tank/share"),
    (SNAPS[0], "tank/share -r"),
    (SNAPS[0], "-r"),
    (None, "tank/share"),
])  # fmt: skip
def test_anything_but_a_scan_snapshot_is_refused(env, snapshot, dataset):
    assert env.refused(_remove(env, snapshot, dataset)) == "bad_name"
    assert not env.stub.calls


def test_a_scan_snapshot_that_is_gone_is_done(env):
    assert env.call(_remove(env, "sysmanage-scan-1")) == {"ok": True, "removed": False}


def test_off_in_the_rules_removes_nothing(env):
    request = _remove(env, SNAPS[0])
    env.rules["malware_scan"] = {"enabled": False}
    assert env.refused(request) == "op_disabled"
    del env.rules["malware_scan"]
    assert env.refused(request) == "rules_section_missing"


def test_the_shipped_rules_allow_it():
    path = os.path.join(os.path.dirname(__file__), "..", "installer", "common",
                        "agent-helper.json")  # fmt: skip
    with open(path, encoding="utf-8") as handle:
        assert json.load(handle)["malware_scan"]["enabled"] is True


@pytest.mark.parametrize("rules, allowed", [
    ({"malware_scan": {"enabled": True}}, True),
    ({"malware_scan": {"enabled": False}}, False),
    ({"swap": {"enabled": True}}, False),
    ([], False),
])  # fmt: skip
def test_the_agent_uses_zfs_only_when_the_helper_may_remove(
    tmp_path, monkeypatch, rules, allowed
):
    """An edited rules file keeps its sections on upgrade: without this one
    every pass would leave one more snapshot behind, so the agent walks."""
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    monkeypatch.setitem(changes._HELPER_RULES, changes.platform.system(), str(path))
    # pylint: disable-next=protected-access
    assert changes._helper_removes_snapshots() is allowed


def test_an_unreadable_rules_file_means_the_walk(tmp_path, monkeypatch):
    monkeypatch.setitem(changes._HELPER_RULES, changes.platform.system(),
                        str(tmp_path / "missing.json"))  # fmt: skip
    assert changes._helper_removes_snapshots() is False  # pylint: disable=W0212
