# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Disabled snap revisions in a package cleanup (server ROADMAP 27.8 S2/S3):
planned with their image sizes, held by a never-remove pattern, removed one
by one only after the packages went, and never the revision in use."""

# pylint: disable=protected-access

import asyncio

import pytest

from src.sysmanage_agent.operations import package_cleanup_snaps as snaps
from src.sysmanage_agent.operations.package_cleanup_policy import Policy

LISTING = """Name    Version          Rev    Tracking         Publisher   Notes
core22  20250923         2133   latest/stable    canonical** base,disabled
core22  20251010         2139   latest/stable    canonical** base
lxd     5.21.3-c5ae129   33110  5.21/stable/...  canonical** disabled
lxd     5.21.4-7e2b0b4   36971  5.21/stable/...  canonical** -
odd     1.0              x1     -                -           disabled
"""


class FakeRun:
    def __init__(self, listing=LISTING, fail=()):
        self.listing, self.fail, self.calls = listing, set(fail), []

    async def __call__(self, argv):
        self.calls.append(argv)
        if argv[-2:] == ["list", "--all"]:
            return (0, self.listing) if self.listing is not None else (1, "no snapd")
        name = argv[argv.index("remove") + 1]
        return (1, "cannot remove") if name in self.fail else (0, "")


@pytest.fixture(autouse=True)
def _snap_on_path(monkeypatch, tmp_path):
    monkeypatch.setattr(snaps, "has_snapd", lambda: True)
    monkeypatch.setattr(snaps, "SNAPS_DIR", str(tmp_path))
    (tmp_path / "core22_2133.snap").write_bytes(b"x" * 4096)


def test_only_disabled_numbered_revisions_are_found():
    assert snaps.disabled_revisions(LISTING) == [("core22", "2133"), ("lxd", "33110")]


def test_a_plan_names_each_revision_with_its_size():
    remove, kept = asyncio.run(snaps.plan(FakeRun()))
    assert [(i["name"], i.get("bytes"), i["reason"]) for i in remove] == [
        ("snap:core22@2133", 4096, "snap_revision"),
        ("snap:lxd@33110", None, "snap_revision"),
    ]
    assert kept == []


def test_never_remove_holds_a_snap_by_name_and_orphans_off_does_not():
    remove, kept = asyncio.run(snaps.plan(FakeRun(), Policy(["lxd"], orphans=False)))
    assert [i["name"] for i in remove] == ["snap:core22@2133"]
    assert [(i["name"], i["reason"]) for i in kept] == [
        ("snap:lxd@33110", "never_remove")
    ]


def test_no_snapd_no_revisions(monkeypatch):
    assert asyncio.run(snaps.plan(FakeRun(listing=None))) == ([], [])
    monkeypatch.setattr(snaps, "has_snapd", lambda: False)
    assert asyncio.run(snaps.plan(FakeRun())) == ([], [])


def test_names_that_are_not_snap_revisions_are_refused():
    assert snaps.parse("snap:lxd@33110") == ("lxd", "33110")
    for bad in ("snap:lxd", "snap:lxd@x1", "snap:Lxd@1", "snap:lxd;rm@1", "lxd@1"):
        assert snaps.parse(bad) is None


def _apply(run, approved, mode="apply", status="done", approve_plan=False):
    result = {"status": status, "packages": [{"name": "libfoo1"}], "kept": []}
    parameters = {"mode": mode, "approve_plan": approve_plan}
    asyncio.run(snaps.step(run, parameters, None, result, approved))
    return result


def test_apply_removes_only_what_was_approved_and_is_still_disabled():
    run = FakeRun()
    result = _apply(run, ["snap:lxd@33110", "snap:lxd@36971"])
    assert [p["name"] for p in result["packages"]] == ["libfoo1", "snap:lxd@33110"]
    removes = [c for c in run.calls if "remove" in c]
    assert len(removes) == 1 and removes[0][-3:] == [
        "remove",
        "lxd",
        "--revision=33110",
    ]
    assert result["status"] == "done"


def test_an_automatic_run_removes_the_fresh_plan():
    result = _apply(FakeRun(), [], approve_plan=True)
    assert [p["name"] for p in result["packages"]][1:] == [
        "snap:core22@2133",
        "snap:lxd@33110",
    ]


def test_nothing_is_removed_when_the_packages_did_not_go():
    run = FakeRun()
    result = _apply(run, ["snap:lxd@33110"], status="refused")
    assert not [c for c in run.calls if "remove" in c] and result["status"] == "refused"


def test_one_failed_revision_fails_the_run_and_the_rest_still_go():
    result = _apply(FakeRun(fail={"core22"}), ["snap:core22@2133", "snap:lxd@33110"])
    assert result["status"] == "failed" and "snap:core22@2133" in result["error"]
    assert [p["name"] for p in result["packages"]] == ["libfoo1", "snap:lxd@33110"]


def test_a_plan_lists_them_after_the_packages():
    result = _apply(FakeRun(), [], mode="plan", status="planned")
    assert [p["name"] for p in result["packages"]] == [
        "libfoo1",
        "snap:core22@2133",
        "snap:lxd@33110",
    ]
