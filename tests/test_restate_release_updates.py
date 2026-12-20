# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""restate and restate-proxy updates where no package manager reports them
(2026-12-04): listed from restate's newest release, applied by Equip."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.sysmanage_agent.collection import restate_release_updates as rru

URL = rru.release.RELEASES_URL


@pytest.fixture(autouse=True)
def _fresh_cache():
    rru._latest.update(version=None, at=0.0)  # pylint: disable=protected-access
    rru._sums.clear()  # pylint: disable=protected-access
    yield
    rru._latest.update(version=None, at=0.0)  # pylint: disable=protected-access
    rru._sums.clear()  # pylint: disable=protected-access


def test_versions_compare_by_number_ignoring_suffixes():
    assert rru.newer("4.1.0.5", "4.1.0.4")
    assert rru.newer("4.1.0.10", "4.1.0.9")
    assert rru.newer("4.1.0.5", "3.5.0.3")
    assert not rru.newer("4.1.0.5", "4.1.0.5~noble1")
    assert not rru.newer("4.1.0.4", "4.1.0.5")
    assert not rru.newer(None, "4.1.0.4")
    assert not rru.newer("4.1.0.5", None)


def test_the_newest_release_is_looked_up_then_cached():
    def fetch(_url, _limit):
        return f"{URL}/tag/v4.1.0.5", b""

    clock = iter([1000.0, 1000.0, 2000.0])
    with patch.object(rru.release, "fetch", side_effect=fetch) as fetched:
        assert rru.latest_version(fetched, lambda: next(clock)) == "4.1.0.5"
        assert rru.latest_version(fetched, lambda: next(clock)) == "4.1.0.5"
    assert fetched.call_count == 1


def test_a_failed_lookup_keeps_what_was_known():
    def down(_url, _limit):
        raise OSError("offline")

    assert rru.latest_version(down) is None
    rru._latest.update(version="4.1.0.4", at=0.0)  # pylint: disable=protected-access
    assert rru.latest_version(down) == "4.1.0.4"


def _available(installed, from_release=True, newest="4.1.0.5", installable=True):
    return rru.available(
        versions=lambda: installed,
        latest=lambda: newest,
        from_release=lambda _system: from_release,
        installable=lambda _version, _proxy, _system: installable,
    )


def test_behind_tools_are_listed_as_restate_release_updates():
    found = _available({"restate": "4.1.0.4", "restate_proxy": "3.5.0.3"})
    assert [(u["package_name"], u["current_version"], u["available_version"])
            for u in found] == [("restate", "4.1.0.4", "4.1.0.5"),
                                ("restate-proxy", "3.5.0.3", "4.1.0.5")]  # fmt: skip
    assert {u["package_manager"] for u in found} == {"restate-release"}


def test_nothing_where_current_absent_or_a_package_manager_reports_it():
    assert _available({"restate": "4.1.0.5", "restate_proxy": None}) == []
    assert _available({"restate": None, "restate_proxy": None}) == []
    assert _available({"restate": "4.1.0.4"}, from_release=False) == []
    assert _available({"restate": "4.1.0.4"}, newest=None) == []


def test_a_release_without_this_hosts_package_is_not_offered():
    # netbsd on NetBSD 10.1 (production, 2026-12-20): restate 5.6.0.10 was
    # built for 10.2 and 11.1 only, and "Update" could only fail.
    assert _available({"restate": "4.1.0.4"}, installable=False) == []


SUMS = ("0" * 64 + "  restate-5.6.0.10-netbsd-10.2-amd64.tgz\n"
        + "1" * 64 + "  restate-5.6.0.10-netbsd-11.1-amd64.tgz\n")  # fmt: skip


@pytest.mark.parametrize("release,proxy,expected", [
    ("10.1", False, False),   # no 10.1 package in the release
    ("10.2", False, True),
    ("11.1", True, True),     # NetBSD gets no restate-proxy package to need
])  # fmt: skip
def test_has_package_reads_the_releases_checksum_list(release, proxy, expected):
    fetched = []

    def sums(version):
        fetched.append(version)
        return rru.release.parse_sums(SUMS)

    with patch("platform.release", return_value=release), \
            patch("platform.machine", return_value="amd64"):  # fmt: skip
        assert rru.has_package("5.6.0.10", proxy, "NetBSD", sums=sums) is expected
    assert fetched == ["5.6.0.10"]


def test_has_package_lists_the_update_when_the_release_cannot_be_read():
    def down(_version):
        raise OSError("network is unreachable")

    with patch("platform.machine", return_value="amd64"):
        assert rru.has_package("5.6.0.10", False, "NetBSD", sums=down) is True


def test_the_checksum_list_is_fetched_once_per_version():
    calls = []

    def fetch(url, _limit):
        calls.append(url)
        return url, SUMS.encode()

    first = rru._release_sums("5.6.0.10", fetch)  # pylint: disable=protected-access
    again = rru._release_sums("5.6.0.10", fetch)  # pylint: disable=protected-access
    assert first == again and len(first) == 2
    assert calls == [f"{URL}/download/v5.6.0.10/SHA256SUMS"]


def test_a_failing_check_lists_nothing():
    def boom():
        raise RuntimeError("probe")

    assert rru.available(versions=boom, from_release=lambda _s: True) == []


@pytest.mark.parametrize("system,expected", [
    ("Windows", True), ("FreeBSD", True), ("NetBSD", True), ("Darwin", False),
])  # fmt: skip
def test_release_installed_platforms(system, expected):
    kind = {"Windows": "windows", "FreeBSD": "freebsd", "NetBSD": "netbsd",
            "Darwin": "macos"}[system]  # fmt: skip
    found = SimpleNamespace(kind=kind, release="", arch="amd64")
    with patch("src.sysmanage_agent.backup.equip.target", return_value=found):
        assert rru._from_release(system) is expected  # pylint: disable=protected-access


def test_no_target_is_not_release_installed():
    with patch("src.sysmanage_agent.backup.equip.target", return_value=None):
        assert rru._from_release("Linux") is False  # pylint: disable=protected-access


def test_split_takes_only_restate_release_packages():
    others, ours = rru.split(
        [
            {"name": "curl", "package_manager": "pkg"},
            {"name": "restate", "package_manager": "restate-release"},
        ]
    )
    assert others == [{"name": "curl", "package_manager": "pkg"}]
    assert ours == [{"name": "restate", "package_manager": "restate-release"}]


@pytest.mark.asyncio
async def test_apply_runs_equips_upgrade_with_the_proxy_where_installed():
    run = AsyncMock(return_value={"success": True, "installed": "4.1.0.5"})
    answers = iter([{"restate": "4.1.0.4", "restate_proxy": "4.1.0.4"},
                    {"restate": "4.1.0.5", "restate_proxy": "4.1.0.5"}])  # fmt: skip
    with patch.object(
        rru.restate_probe, "tool_versions", side_effect=lambda: next(answers)
    ):
        done, failed = await rru.apply(
            [{"name": "restate", "package_manager": "restate-release"},
             {"package_name": "restate-proxy", "package_manager": "restate-release"}],
            run_equip=run,
        )  # fmt: skip
    run.assert_awaited_once_with(True)
    assert failed == []
    assert [(d["package_name"], d["old_version"], d["new_version"]) for d in done] == [
        ("restate", "4.1.0.4", "4.1.0.5"),
        ("restate-proxy", "4.1.0.4", "4.1.0.5"),
    ]


@pytest.mark.asyncio
async def test_a_failed_upgrade_fails_each_package_with_the_reason():
    run = AsyncMock(return_value={"success": False, "reason": "checksum_mismatch",
                                  "detail": "restate.msi"})  # fmt: skip
    with patch.object(rru.restate_probe, "tool_versions",
                      return_value={"restate": "4.1.0.4", "restate_proxy": None}):  # fmt: skip
        done, failed = await rru.apply(
            [{"name": "restate", "package_manager": "restate-release"}], run_equip=run
        )
    run.assert_awaited_once_with(False)
    assert done == []
    assert failed == [{"package_name": "restate", "package_manager": "restate-release",
                       "error": "checksum_mismatch: restate.msi"}]  # fmt: skip


@pytest.mark.asyncio
async def test_an_upgrade_that_changed_nothing_is_a_failure():
    """OpenBSD's pkg_add -u FILE printed "Problem finding" and exited 0, so
    every t480 upgrade reported success on 3.5.0.3 (2026-12-06)."""
    run = AsyncMock(return_value={"success": True, "installed": "4.1.0.7"})
    with patch.object(rru.restate_probe, "tool_versions",
                      return_value={"restate": "3.5.0.3", "restate_proxy": None}):  # fmt: skip
        done, failed = await rru.apply(
            [{"name": "restate", "package_manager": "restate-release"}], run_equip=run
        )
    assert done == []
    assert failed == [{"package_name": "restate", "package_manager": "restate-release",
                       "error": "still 3.5.0.3 after the upgrade"}]  # fmt: skip


@pytest.mark.asyncio
async def test_nothing_to_apply_does_nothing():
    assert await rru.apply([]) == ([], [])
