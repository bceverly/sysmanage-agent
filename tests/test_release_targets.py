# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Release-upgrade targets for Fedora, Alpine, FreeBSD and NetBSD (ROADMAP
28.16): read from each vendor's index by the update scan, saved, and handed
to the server through update rows and the capability report."""

import io
import json
import subprocess
from unittest.mock import patch

from src.sysmanage_agent.collection import release_targets as rt
from src.sysmanage_agent.operations import release_upgrade_probe as probe

FEDORA_JSON = json.dumps(
    [
        {"version": "41", "arch": "x86_64", "variant": "Workstation"},
        {"version": "42", "arch": "x86_64", "variant": "Server"},
        {"version": "43", "arch": "aarch64", "variant": "Server"},
        {"version": "44 Beta", "arch": "x86_64", "variant": "Server"},
    ]
)
ALPINE_YAML = """---
-
  title: "Standard"
  branch: v3.23
  version: 3.23.1
  flavor: alpine-standard
"""
FREEBSD_HTML = (
    '<a href="13.5-RELEASE/">13.5-RELEASE/</a> <a href="14.2-RELEASE/">x</a>'
    '<a href="14.3-RELEASE/">x</a> <a href="15.0-RELEASE/">x</a> <a href="ISO-IMAGES/">'
)
NETBSD_HTML = (
    '<a href="NetBSD-9.4/">a</a><a href="NetBSD-10.1/">b</a><a href="NetBSD-11.0_RC2/">'
)


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _opener(text, seen=None):
    def opener(request, timeout):
        if seen is not None:
            seen.append((request.full_url, timeout))
        return _Response(text.encode())

    return opener


def _fedora(version="41"):
    return {"system": "Linux", "id": "fedora", "version": version}


def test_newer_compares_numbers_not_strings():
    assert rt.newer(["9.4", "10.1", "10.0"], "9.3") == ["9.4", "10.0", "10.1"]
    assert rt.newer(["3.22", "3.23"], "3.22.4") == ["3.23"]
    assert rt.newer(["43"], "", 1) == []


def test_each_index_is_parsed():
    assert rt.fedora_versions(FEDORA_JSON) == ["41", "42", "43"]
    assert rt.fedora_versions("not json") == []
    assert rt.alpine_versions(ALPINE_YAML) == ["3.23"]
    assert rt.freebsd_versions(FREEBSD_HTML) == ["13.5", "14.2", "14.3", "15.0"]
    assert rt.netbsd_versions(NETBSD_HTML) == ["9.4", "10.1"]


def test_alpine_asks_the_mirror_the_host_already_uses():
    local = "http://mirror.lan/alpine/v3.22/main\nhttp://mirror.lan/alpine/v3.22/community\n"
    assert rt.alpine_mirror(local) == "http://mirror.lan/alpine"
    assert rt.alpine_mirror("") == rt.ALPINE_MIRROR


def test_fedora_discovery_and_its_row():
    seen = []
    found = rt.discover("Linux", _fedora(), _opener(FEDORA_JSON, seen))
    assert seen == [(rt.FEDORA_INDEX, rt.TIMEOUT)]
    assert found["method"] == rt.FEDORA and found["targets"] == ["42", "43"]
    row = rt.row(found)
    assert row["package_manager"] == "fedora-release"
    assert row["available_version"] == "Fedora 43"
    assert rt.target_of(row["available_version"]) == "43"


def test_freebsd_row_names_the_newest_release_of_its_own_branch():
    with patch.object(
        rt.platform, "release", return_value="14.2-RELEASE-p3"
    ), patch.object(rt.platform, "machine", return_value="arm64"):
        seen = []
        found = rt.discover("FreeBSD", {}, _opener(FREEBSD_HTML, seen))
    assert seen[0][0] == "https://download.freebsd.org/releases/arm64/aarch64/"
    assert found["current"] == "14.2" and found["targets"] == ["14.3", "15.0"]
    assert rt.row(found)["package_manager"] == "freebsd-upgrade"
    # 14.3 supersedes 14.2; 15.0 stays in the target picker.
    assert rt.row(found)["available_version"] == "14.3"


def test_alpine_and_netbsd_rows(tmp_path):
    alpine = rt.discover(
        "Linux", {"id": "alpine", "version": "3.22.2"}, _opener(ALPINE_YAML)
    )
    assert alpine["targets"] == ["3.23"]
    assert rt.row(alpine)["package_manager"] == "alpine-release"
    assert rt.row(alpine)["available_version"] == "3.23"
    with patch.object(rt.platform, "release", return_value="9.4"):
        rows = rt.refresh("NetBSD", {}, _opener(NETBSD_HTML), str(tmp_path))
    assert [r["package_manager"] for r in rows] == ["netbsd-upgrade"]
    assert rows[0]["available_version"] == "10.1"
    assert rt.cached(rt.NETBSD, "9.4", str(tmp_path)) == ["10.1"]


def test_a_netbsd_row_names_its_branchs_point_release_first():
    # netbsd on 10.1 (production, 2026-12-20): 10.2 supersedes it, so the
    # row names 10.2, not 11.1; with no newer 10.x it names the newest.
    found = {
        "method": rt.NETBSD,
        "current": "10.1",
        "targets": ["10.2", "11.0", "11.1"],
    }
    assert rt.row(found)["available_version"] == "10.2"
    found = {"method": rt.NETBSD, "current": "10.2", "targets": ["11.0", "11.1"]}
    assert rt.row(found)["available_version"] == "11.1"
    fedora = {"method": rt.FEDORA, "current": "42", "targets": ["43", "44"]}
    assert rt.target_of(rt.row(fedora)["available_version"]) == "44"


def test_an_unreachable_index_keeps_the_last_answer(tmp_path):
    rt.save({"method": rt.FEDORA, "current": "41", "targets": ["42"]}, str(tmp_path))

    def broken(_request, timeout):
        raise OSError("network is unreachable")

    assert rt.refresh("Linux", _fedora(), broken, str(tmp_path)) == []
    assert rt.cached(rt.FEDORA, "41", str(tmp_path)) == ["42"]


def test_cached_targets_go_stale_after_the_upgrade(tmp_path):
    rt.save({"method": rt.FEDORA, "current": "41", "targets": ["42"]}, str(tmp_path))
    assert rt.cached(rt.FEDORA, "42", str(tmp_path)) == []
    assert rt.cached(rt.ALPINE, "41", str(tmp_path)) == []


def test_other_hosts_are_not_asked():
    assert rt.plan("Linux", {"id": "ubuntu", "version": "24.04"}) is None
    assert rt.plan("OpenBSD", {}) is None
    assert rt.refresh("Darwin", {}, _opener("")) == []


def test_the_probe_offers_the_saved_targets(tmp_path):
    state = str(tmp_path)
    rt.save({"method": rt.FEDORA, "current": "41", "targets": ["42", "43"]}, state)
    block = probe.report(system="Linux", ident={"system": "Linux", "family": "rhel",
                         "id": "fedora", "id_like": "", "codename": "", "version": "41"},
                         lookup=lambda _n: None, state_dir=state)  # fmt: skip
    assert block["targets"] == ["42", "43"] and block["needs_target"]
    rt.save({"method": rt.ALPINE, "current": "3.22.2", "targets": ["3.23"]}, state)
    block = probe.report(system="Linux", ident={"system": "Linux", "family": "alpine",
                         "id": "alpine", "id_like": "", "codename": "", "version": "3.22.2"},
                         lookup=lambda _n: None, state_dir=state)  # fmt: skip
    assert block["targets"] == ["3.23"]
    rt.save({"method": rt.NETBSD, "current": "10.0", "targets": ["10.1"]}, state)
    block = probe.report(system="NetBSD", release="10.0", lookup=lambda _n: "/x",
                         state_dir=state)  # fmt: skip
    assert block["targets"] == ["10.1"]
    rt.save({"method": rt.FREEBSD, "current": "14.2", "targets": ["14.3"]}, state)
    block = probe.report(system="FreeBSD", release="14.2-RELEASE-p1",
                         lookup=lambda _n: "/x", state_dir=state)  # fmt: skip
    assert block["targets"] == ["14.3"]


def test_a_freebsd_row_is_applied_with_the_release_upgrade_command(tmp_path):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector

    detector = BSDUpdateDetector.__new__(BSDUpdateDetector)
    results = {"updated_packages": [], "failed_packages": []}
    seen = []

    def fake_run(command, **kwargs):
        seen.append((command, kwargs.get("shell")))
        return subprocess.CompletedProcess(command, 0, "", "")

    with patch("subprocess.run", fake_run), patch.dict(
        "os.environ", {"SYSMANAGE_BACKUP_STATE_DIR": str(tmp_path)}
    ):
        detector._apply_freebsd_upgrade_updates(  # pylint: disable=protected-access
            [{"package_name": "FreeBSD Release Upgrade", "available_version": "14.3"}],
            results,
        )
    command, shell = seen[0]
    assert shell is True and "-r 14.3-RELEASE upgrade" in command
    assert "RELEASE upgrade" in command and " -r RELEASE " not in command
    assert results["requires_reboot"] is True
    assert (tmp_path / "release-upgrade-pending.json").exists()


def test_a_freebsd_row_without_a_version_fails_plainly(tmp_path):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection.update_detection_bsd import BSDUpdateDetector

    detector = BSDUpdateDetector.__new__(BSDUpdateDetector)
    results = {"updated_packages": [], "failed_packages": []}
    with patch("subprocess.run") as run:
        detector._apply_freebsd_upgrade_updates(  # pylint: disable=protected-access
            [{"package_name": "FreeBSD Release Upgrade"}], results
        )
    run.assert_not_called()
    assert "target version" in results["failed_packages"][0]["error"]


def test_alpine_branches_are_read_line_by_line():
    text = (
        "- branch: v3.21\n"
        "  branch: v3.20  \r\n"
        "-branch:v3.19\n"
        "  - branch : v3.1\n"  # a space before the colon: not the key
        "branch: v3.2x\n"
        "--branch: v1.1\n"
        "\tbranch:\tv9.9\t\n"
    )
    assert rt.alpine_versions(text) == ["3.21", "3.20", "3.19", "9.9"]
    assert not rt.alpine_versions(" " * 100_000 + "x")


def test_freebsd_releases_keep_the_leftmost_match():
    text = "14.3-RELEASE/ 12.34.5-RELEASE/ x99.1-RELEASE/ 14.3-RELEASE/"
    assert rt.freebsd_versions(text) == ["14.3", "34.5", "99.1"]
    assert not rt.freebsd_versions("1" * 100_000)


def test_freebsd_releases_are_linear_on_long_digit_runs():
    run = "1" * 200_000
    assert rt.freebsd_versions(run + "-RELEASE/") == []
    assert rt.freebsd_versions(run + ".2-RELEASE/") == [run + ".2"]
    assert rt.freebsd_versions(("12." * 50_000) + "3-RELEASE/") == ["12.3"]
    assert not rt.freebsd_versions("-RELEASE/" * 50_000)
