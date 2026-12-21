# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The release-upgrade section of the capability report (ROADMAP 28.16,
GAP-A8 / A9 / A20 / A22), and the method vocabulary the server shares."""

# pylint: disable=missing-function-docstring,protected-access

import ast
from pathlib import Path
from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import capability_probes
from src.sysmanage_agent.core.capabilities import build_capability_report
from src.sysmanage_agent.operations import release_upgrade as ru
from src.sysmanage_agent.operations import release_upgrade_probe as probe

# The vocabulary, pinned.  The server pins the same tuple
# (backend/services/release_upgrade_methods.py); change both together.
EXPECTED_METHODS = (
    "do-release-upgrade",
    "debian-full-upgrade",
    "dnf-system-upgrade",
    "leapp",
    "dnf-releasever",
    "zypper-dup",
    "zypper-dup-releasever",
    "zypper-migration",
    "apk-branch",
    "freebsd-update",
    "openbsd-sysupgrade",
    "netbsd-sysupgrade",
    "macos-startosinstall",
    "windows-feature-update",
)
EXPECTED_REASONS = (
    "rolling_release",
    "no_in_place_upgrade",
    "needs_volume_owner",
    "windows_server",
    "missing_tool",
    "unsupported_os",
)
SERVER_METHODS = (
    Path(__file__).resolve().parents[2]
    / "sysmanage"
    / "backend"
    / "services"
    / "release_upgrade_methods.py"
)


def _ident(family="", distro_id="", id_like="", version="", codename=""):
    return {
        "system": "Linux",
        "family": family,
        "id": distro_id,
        "id_like": id_like,
        "codename": codename,
        "version": version,
    }


def _has(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


def _linux(ident, lookup=_has(), read=lambda _p: ""):
    return probe.report(system="Linux", ident=ident, lookup=lookup, read=read)


def test_vocabulary_is_pinned():
    assert ru.METHODS == EXPECTED_METHODS
    assert len(set(ru.METHODS)) == len(ru.METHODS)
    reasons = (
        probe.REASON_ROLLING,
        probe.REASON_NO_IN_PLACE,
        probe.REASON_VOLUME_OWNER,
        probe.REASON_WINDOWS_SERVER,
        probe.REASON_MISSING_TOOL,
        probe.REASON_UNSUPPORTED_OS,
    )
    assert reasons == EXPECTED_REASONS


def _server_tuple(name):
    tree = ast.parse(SERVER_METHODS.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            getattr(target, "id", None) == name for target in node.targets
        ):
            return tuple(ast.literal_eval(node.value))
    raise AssertionError(f"{name} not found in {SERVER_METHODS}")


@pytest.mark.skipif(
    not SERVER_METHODS.exists(), reason="the server checkout is not beside this one"
)
def test_vocabulary_matches_the_server_checkout():
    """When both repositories sit side by side, they must agree."""
    assert _server_tuple("METHODS") == ru.METHODS
    assert _server_tuple("REASONS") == EXPECTED_REASONS


def test_ubuntu_reads_the_upgrader_announcement():
    block = _linux(
        _ident("debian", "ubuntu", "debian", "24.04"),
        _has("do-release-upgrade"),
        lambda _p: "New release '26.04 LTS' available.\n",
    )
    assert block["method"] == ru.UBUNTU and block["supported"]
    assert block["targets"] == ["26.04"] and block["current"] == "24.04"
    assert block["needs_target"] is False


def _ubuntu_files(announced, prompt_line):
    files = {
        probe.UBUNTU_ANNOUNCEMENT: f"New release '{announced}' available.\n",
        "/etc/update-manager/release-upgrades": f"[DEFAULT]\n{prompt_line}\n",
    }
    return lambda path: files.get(path, "")


@pytest.mark.parametrize("current, announced, prompt_line, expected", [
    ("26.04", "26.10", "Prompt=lts", []),         # LTS only: no interim release
    ("26.04", "26.10", "Prompt=normal", ["26.10"]),
    ("24.04", "26.04", "Prompt=lts", ["26.04"]),  # LTS to LTS
    ("26.04", "26.04", "Prompt=normal", []),      # never the running release
    ("26.04", "24.04", "Prompt=normal", []),      # never a downgrade
    ("24.04", "26.04", "Prompt=never", []),
])  # fmt: skip
def test_ubuntu_targets_follow_the_hosts_upgrade_policy(
    current, announced, prompt_line, expected
):
    block = _linux(
        _ident("debian", "ubuntu", "debian", current),
        _has("do-release-upgrade"),
        _ubuntu_files(announced, prompt_line),
    )
    assert block["targets"] == expected


def test_ubuntu_without_the_upgrader_names_the_package():
    block = _linux(_ident("debian", "ubuntu", "debian", "24.04"))
    assert block["reason"] == "missing_tool"
    assert block["tool"] == "ubuntu-release-upgrader-core"


def test_debian_next_release():
    block = _linux(_ident("debian", "debian", "", "12", "bookworm"))
    assert block["method"] == ru.DEBIAN and block["targets"] == ["13"]
    assert block["needs_target"] is True
    assert _linux(_ident("debian", "debian", "", "15"))["targets"] == []


def test_fedora_target_is_typed_or_detected():
    block = _linux(_ident("rhel", "fedora", "", "42"))
    assert block["method"] == ru.FEDORA and block["supported"]
    assert block["needs_target"] is True


@pytest.mark.parametrize("distro", ["rocky", "almalinux", "ol"])
def test_el_without_elevate_is_a_missing_tool(distro, tmp_path):
    with patch.object(probe.platforms, "YUM_REPOS", str(tmp_path)):
        block = _linux(_ident("rhel", distro, "rhel", "9.5"), _has("dnf"))
    assert block["method"] == ru.LEAPP
    assert block["reason"] == "missing_tool" and block["tool"] == "leapp (ELevate)"


def test_el_with_elevate_repository(tmp_path):
    (tmp_path / "elevate.repo").write_text("[elevate]\nbaseurl=https://x/elevate\n")
    with patch.object(probe.platforms, "YUM_REPOS", str(tmp_path)):
        block = _linux(_ident("rhel", "rocky", "rhel", "9.5"), _has("dnf"))
    assert block["supported"] and block["targets"] == ["10"]


def test_rhel_installs_leapp_from_its_own_repositories():
    block = _linux(_ident("rhel", "rhel", "fedora", "9.4"), _has("dnf"))
    assert block["supported"] and block["targets"] == ["10"]


def test_el10_and_amazon_2_have_no_in_place_upgrade():
    block = _linux(_ident("rhel", "rhel", "", "10.0"), _has("dnf", "leapp"))
    assert block["reason"] == "no_in_place_upgrade"
    assert _linux(_ident("rhel", "amzn", "fedora", "2"))["reason"] == (
        "no_in_place_upgrade"
    )
    amazon = _linux(_ident("rhel", "amzn", "fedora", "2023"))
    assert amazon["supported"] and amazon["targets"] == ["latest"]


def test_suse_paths():
    assert _linux(_ident("suse", "opensuse-tumbleweed"))["method"] == ru.TUMBLEWEED
    leap = _linux(_ident("suse", "opensuse-leap", "suse", "15.6"))
    assert leap["method"] == ru.LEAP and leap["targets"] == ["16.0"]
    sles = _linux(_ident("suse", "sles", "suse", "15.6"))
    assert sles["reason"] == "missing_tool" and sles["tool"] == "SUSEConnect"
    assert _linux(_ident("suse", "sles"), _has("SUSEConnect"))["supported"]


def test_alpine_arch_and_unknown():
    alpine = _linux(_ident("alpine", "alpine", "", "3.21.2"))
    assert alpine["method"] == ru.ALPINE and alpine["needs_target"]
    arch = _linux(_ident("arch", "arch"))
    assert arch["method"] is None and arch["reason"] == "rolling_release"
    gentoo = _linux(_ident("", "gentoo"))
    assert gentoo["reason"] == "unsupported_os" and not gentoo["supported"]


def test_openbsd_targets_are_what_the_update_scan_found(tmp_path):
    # Never guessed from the version: 8.0 + 1 named an 8.1 that did not
    # exist yet (t480, 2026-12-20).
    from src.sysmanage_agent.collection import release_targets as rt  # noqa: PLC0415

    block = probe.report(
        system="OpenBSD", release="8.0", lookup=_has(), state_dir=str(tmp_path)
    )
    assert block["method"] == ru.OPENBSD and block["targets"] == []
    rt.save({"method": rt.OPENBSD, "current": "7.9", "targets": ["8.0"]}, str(tmp_path))
    block = probe.report(
        system="OpenBSD", release="7.9", lookup=_has(), state_dir=str(tmp_path)
    )
    assert block["targets"] == ["8.0"]
    # After the upgrade the saved answer is stale.
    block = probe.report(
        system="OpenBSD", release="8.0", lookup=_has(), state_dir=str(tmp_path)
    )
    assert block["targets"] == []


def test_netbsd_needs_pkgsrc_sysupgrade():
    with patch.object(probe.os.path, "exists", return_value=False):
        missing = probe.report(system="NetBSD", release="10.1", lookup=_has())
    assert missing["reason"] == "missing_tool"
    assert "sysupgrade" in missing["tool"]
    present = probe.report(system="NetBSD", release="10.1", lookup=_has("sysupgrade"))
    assert present["supported"] and present["needs_target"]


def test_netbsd_without_sysupgrade_still_names_every_target(tmp_path):
    # The targets come from cdn.netbsd.org (the update scan), not from the
    # tool: a host without pkgsrc sysupgrade names them too, so the server
    # can offer installing it beside 10.2 and 11.1 (production 2026-12-20).
    from src.sysmanage_agent.collection import release_targets as rt  # noqa: PLC0415

    rt.save({"method": rt.NETBSD, "current": "10.1", "targets": ["10.2", "11.1"]},
            str(tmp_path))  # fmt: skip
    with patch.object(probe.os.path, "exists", return_value=False):
        missing = probe.report(
            system="NetBSD", release="10.1", lookup=_has(), state_dir=str(tmp_path)
        )
    assert missing["reason"] == "missing_tool" and not missing["supported"]
    assert missing["tool"] == "sysupgrade (pkgsrc sysutils/sysupgrade)"
    assert missing["targets"] == ["10.2", "11.1"]
    present = probe.report(
        system="NetBSD", release="10.1", lookup=_has("sysupgrade"),
        state_dir=str(tmp_path),
    )  # fmt: skip
    assert present["supported"] and present["targets"] == ["10.2", "11.1"]


def test_freebsd_without_freebsd_update_still_names_its_targets(tmp_path):
    from src.sysmanage_agent.collection import release_targets as rt  # noqa: PLC0415

    rt.save({"method": rt.FREEBSD, "current": "14.2", "targets": ["14.3", "15.0"]},
            str(tmp_path))  # fmt: skip
    with patch.object(probe.os.path, "exists", return_value=False):
        block = probe.report(
            system="FreeBSD", release="14.2-RELEASE-p1", lookup=_has(),
            state_dir=str(tmp_path),
        )  # fmt: skip
    assert block["reason"] == "missing_tool" and block["tool"] == "freebsd-update"
    assert block["targets"] == ["14.3", "15.0"]


def test_linux_missing_tools_keep_the_targets_they_know(tmp_path):
    with patch.object(probe.platforms, "YUM_REPOS", str(tmp_path)):
        rocky = _linux(_ident("rhel", "rocky", "rhel", "9.5"), _has("dnf"))
    assert rocky["reason"] == "missing_tool" and rocky["targets"] == ["10"]
    files = _ubuntu_files("24.04", "Prompt=lts")
    ubuntu = _linux(_ident("debian", "ubuntu", "debian", "22.04"), _has(), files)
    assert ubuntu["reason"] == "missing_tool" and ubuntu["targets"] == ["24.04"]


def test_freebsd_carries_the_last_resumed_result(tmp_path):
    (tmp_path / "release-upgrade-result.json").write_text(
        '{"job_id": "j1", "status": "succeeded"}'
    )
    block = probe.report(
        system="FreeBSD",
        release="14.3-RELEASE-p2",
        lookup=_has("freebsd-update"),
        state_dir=str(tmp_path),
    )
    assert block["current"] == "14.3-RELEASE" and block["supported"]
    assert block["last_result"]["status"] == "succeeded"


def test_macos_and_windows():
    arm = probe.report(system="Darwin", machine="arm64")
    assert arm["method"] == ru.MACOS and arm["reason"] == "needs_volume_owner"
    assert probe.report(system="Darwin", machine="x86_64")["supported"]
    server = probe.report(system="Windows", edition="ServerStandard")
    assert server["reason"] == "windows_server"
    assert probe.report(system="Windows", edition="Professional")["supported"]


def test_inapplicable_reasons_are_not_limitations():
    for reason in ("rolling_release", "no_in_place_upgrade", "needs_volume_owner",
                   "windows_server"):  # fmt: skip
        assert reason in capability_probes.INAPPLICABLE_REASONS
    assert "missing_tool" not in capability_probes.INAPPLICABLE_REASONS


def test_suppression_and_report_section():
    with patch.object(
        probe, "report", return_value={"supported": False, "reason": "rolling_release"}
    ):
        suppressed = capability_probes.detect_suppressed(
            ["os_release_upgrade", "get_system_info"],
            system="Linux",
            which=_has(),
            distro_ids=["arch"],
        )
    assert suppressed == {"os_release_upgrade": "rolling_release"}
    report = build_capability_report(
        {"os_release_upgrade": object(), "get_system_info": object()},
        suppressed,
        release_upgrade={"method": None, "reason": "rolling_release"},
    )
    assert report["not_applicable"]["os_upgrade"] == "rolling_release"
    assert report["release_upgrade"]["reason"] == "rolling_release"
    assert "os_upgrade" not in report["unavailable"]


def test_unavailable_reason_none_when_supported():
    with patch.object(
        probe, "report", return_value={"supported": True, "reason": None}
    ):
        assert probe.unavailable_reason(_has(), "Linux") is None


def test_report_runs_on_this_machine():
    block = probe.report()
    assert set(block) >= {"method", "supported", "reason", "current", "targets"}
    assert block["method"] in ru.METHODS or block["method"] is None
