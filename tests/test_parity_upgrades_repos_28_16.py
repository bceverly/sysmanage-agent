# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.16 area A: release upgrades, self-upgrade honesty, and
third-party repositories on Alpine, Arch, the BSDs, macOS and Windows."""

# pylint: disable=protected-access

import hashlib
import os
import posixpath
import subprocess  # nosec B404
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.collection.linux_update_applicators import (
    LinuxUpdateApplicator,
    _fedora_target,
)
from src.sysmanage_agent.collection.update_detection_linux import LinuxUpdateDetector
from src.sysmanage_agent.core import capability_probes
from src.sysmanage_agent.operations import (
    agent_self_upgrade as up,
    agent_update_source as source,
    apk_pacman_repository_operations as apm,
    bsd_repository_changes as bsd,
    package_applicability,
    release_upgrade as ru,
    repository_files,
)
from src.sysmanage_agent.operations.repository_operations import (
    ThirdPartyRepositoryOperations,
)
from src.sysmanage_agent.operations.system_control import SystemControl
from src.sysmanage_agent.operations.windows_repository_operations import (
    WindowsRepositoryOperations,
)


def _ident(system="Linux", family="", distro_id="", id_like="", codename=""):
    return {
        "system": system,
        "family": family,
        "id": distro_id,
        "id_like": id_like,
        "codename": codename,
        "version": "",
    }


# ----------------------------------------------------------- release upgrade


def test_detected_release_upgrades_dispatch_with_either_spelling():
    """GAP-A7: detection says ubuntu-release, the dispatch knew ubuntu_release."""
    detector = LinuxUpdateDetector()
    for name, method in (
        ("ubuntu-release", "_apply_ubuntu_release_updates"),
        ("fedora-release", "_apply_fedora_release_updates"),
        ("opensuse-release", "_apply_opensuse_release_updates"),
    ):
        with patch.object(detector, method) as called:
            detector._process_linux_manager_updates(name, [{"package_name": "x"}], {})
        called.assert_called_once()


def test_release_apply_reports_in_the_server_shape():
    results = {}
    done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
    with patch("subprocess.run", return_value=done):
        LinuxUpdateApplicator.apply_ubuntu_release_updates(
            [
                {
                    "package_name": "Ubuntu Release Upgrade",
                    "package_manager": "ubuntu-release",
                }
            ],
            results,
        )
    assert results["updated_packages"][0]["package_manager"] == "ubuntu-release"
    failed = subprocess.CompletedProcess([], 1, stdout="", stderr="no")
    results = {}
    with patch("subprocess.run", return_value=failed):
        LinuxUpdateApplicator.apply_opensuse_release_updates(
            [{"package_name": "openSUSE", "package_manager": "opensuse-release"}],
            results,
        )
    assert results["failed_packages"][0]["error"] == "no"


def test_fedora_target_without_a_version_is_the_next_release():
    assert _fedora_target({"available_version": "Fedora 43"}) == "43"
    with patch(
        "src.sysmanage_agent.collection.distro_family.read_os_release",
        return_value={"VERSION_ID": "42"},
    ):
        assert _fedora_target({}) == "43"


@pytest.mark.parametrize(
    "ident, requested, method",
    [
        (_ident(family="debian", distro_id="debian"), "do-release-upgrade", ru.DEBIAN),
        (
            _ident(family="debian", distro_id="pop", id_like="ubuntu debian"),
            None,
            ru.UBUNTU,
        ),
        (
            _ident(family="rhel", distro_id="ol", id_like="fedora"),
            "dnf-system-upgrade",
            ru.LEAPP,
        ),
        (_ident(family="alpine", distro_id="alpine"), None, ru.ALPINE),
        (_ident(system="OpenBSD"), None, ru.OPENBSD),
        (_ident(system="NetBSD"), None, ru.NETBSD),
        (_ident(family="", distro_id="gentoo"), "zypper-dup", "zypper-dup"),
        (_ident(system="Windows"), "x", ru.WINDOWS),
        (_ident(system="Darwin"), None, ru.MACOS),
        (_ident(system="Plan9"), "x", "x"),
    ],
)
def test_host_method(ident, requested, method):
    assert ru.host_method(requested, ident) == method


def test_debian_rewrites_sources_then_full_upgrade(tmp_path):
    (tmp_path / "sources.list.d").mkdir()
    (tmp_path / "sources.list").write_text(
        "deb http://deb.debian.org/debian bookworm main\n"
    )
    (tmp_path / "sources.list.d" / "debian.sources").write_text("Suites: bookworm\n")
    with patch(
        "src.sysmanage_agent.operations.release_upgrade.elevate_shell",
        side_effect=lambda c: "sudo -n " + c,
    ):
        command, error = ru._debian("13", "bookworm", str(tmp_path))
    assert error is None
    assert "s/\\bbookworm\\b/trixie/g" in command
    assert "debian.sources" in command
    assert "DEBIAN_FRONTEND=noninteractive " in command
    assert "NEEDRESTART_MODE=a sudo -n apt-get -y" in command
    assert command.endswith("full-upgrade")
    assert ru._debian("12", "bookworm", str(tmp_path))[1]  # same release
    assert ru._debian("13", "bookworm", str(tmp_path / "none"))[1]  # no sources


def test_versioned_methods_and_validation():
    _m, command, _e = ru.command_for(
        None, "3.21", _ident(family="alpine", distro_id="alpine")
    )
    assert "/v3.21/" in command and "apk upgrade --available" in command
    _m, command, _e = ru.command_for(None, "10.1", _ident(system="NetBSD"))
    assert "sysupgrade -o ETCUPDATE=no -o POSTINSTALL_AUTOFIX=yes auto " in command
    assert "https://cdn.netbsd.org/pub/NetBSD/NetBSD-10.1/" in command
    assert "PAGER=cat EDITOR=true" in command and "shutdown -r +1" in command
    _m, command, _e = ru.command_for(None, None, _ident(system="OpenBSD"))
    assert command.endswith("sysupgrade")
    with patch.object(ru.platforms, "freebsd_conf_path", return_value="/tmp/nm"):
        _m, command, _e = ru.command_for(None, "14.3", _ident(system="FreeBSD"))
    assert "-r 14.3-RELEASE upgrade" in command and "shutdown -r +1" in command
    _m, command, error = ru.command_for(None, "1; rm -rf /", _ident(system="NetBSD"))
    assert command is None and "Invalid" in error
    _m, command, error = ru.command_for(
        None, None, _ident(family="alpine", distro_id="alpine")
    )
    assert command is None and error
    _m, command, error = ru.command_for(
        None, "x y", _ident(family="rhel", distro_id="amzn")
    )
    assert command is None and error
    _m, command, error = ru.command_for(
        None, "$(id)", _ident(family="rhel", distro_id="rhel")
    )
    assert command is None and error


def test_host_identity_reads_os_release():
    with (
        patch("platform.system", return_value="Linux"),
        patch(
            "src.sysmanage_agent.collection.distro_family.read_os_release",
            return_value={"ID": "debian", "VERSION_CODENAME": "Bookworm"},
        ),
    ):
        assert ru.host_identity() == _ident(
            family="debian", distro_id="debian", codename="bookworm"
        )
    with patch("platform.system", return_value="FreeBSD"):
        assert ru.host_identity()["system"] == "FreeBSD"


# --------------------------------------------------------------- self-upgrade


@pytest.mark.parametrize(
    "release, asset", [("14.2-RELEASE", "freebsd14"), ("15.0-RELEASE-p1", "freebsd15")]
)
def test_freebsd_picks_its_major(release, asset):
    assert up.channel("FreeBSD", "amd64", release) == (
        "freebsd",
        "sysmanage-agent-{v}-" + asset + ".pkg",
    )


def _fetcher(files):
    def fetch(url, _limit):
        if url not in files:
            raise up.UpgradeError(f"404 {url}")
        return files[url]

    return fetch


def test_freebsd14_falls_back_to_the_legacy_name_and_15_never_does(tmp_path):
    base, body = "https://r/agent", b"pkg"
    digest = hashlib.sha256(body).hexdigest().encode()
    legacy = f"{base}/freebsd/packages/1.0/sysmanage-agent-1.0.pkg"
    fetch = _fetcher({legacy: body, legacy + ".sha256": digest})
    path = up._download_with_legacy(
        base,
        "freebsd",
        "sysmanage-agent-1.0-freebsd14.pkg",
        "1.0",
        str(tmp_path),
        fetch,
    )
    assert path.endswith("sysmanage-agent-1.0.pkg")
    with pytest.raises(up.UpgradeError):
        up._download_with_legacy(
            base,
            "freebsd",
            "sysmanage-agent-1.0-freebsd15.pkg",
            "1.0",
            str(tmp_path),
            fetch,
        )


def test_apt_state():
    policy = (
        "sysmanage-agent:\n  Installed: 1.0\n  Candidate: {c}\n  Version table:\n"
        " *** 1.0 500\n{src}"
    )
    repo = "        500 https://ppa.launchpadcontent.net/x noble/main amd64 Packages\n"
    status = "        100 /var/lib/dpkg/status\n"
    assert source.apt_state(policy.format(c="1.1", src=repo + status)) == source.UPGRADE
    assert source.apt_state(policy.format(c="1.0", src=repo + status)) == source.CURRENT
    assert source.apt_state(policy.format(c="1.0", src=status)) == source.NO_REPOSITORY
    assert source.apt_state("") is None


def test_zypper_state():
    head = "S  | Name            | Type    | Version | Arch   | Repository\n---+---\n"
    assert (
        source.zypper_state(
            head + "v  | sysmanage-agent | package | 2.0 | x86_64 | sysmanage\n"
            "i+ | sysmanage-agent | package | 1.0 | x86_64 | (System Packages)\n"
        )
        == source.UPGRADE
    )
    assert (
        source.zypper_state(
            head + "i+ | sysmanage-agent | package | 1.0 | x86_64 | sysmanage\n"
        )
        == source.CURRENT
    )
    assert (
        source.zypper_state(
            head + "i+ | sysmanage-agent | package | 1.0 | x86_64 | (System Packages)\n"
        )
        == source.NO_REPOSITORY
    )
    assert source.zypper_state("nothing") is None


def test_dnf_probe():
    def run_with(upgrades, query):
        answers = iter([upgrades, query])
        return lambda _argv: next(answers)

    ok = subprocess.CompletedProcess
    assert (
        source.repository_state(
            "rhel", run_with(ok([], 0, "sysmanage-agent.x86_64 2.0 repo", ""), None)
        )
        == source.UPGRADE
    )
    assert (
        source.repository_state(
            "rhel",
            run_with(ok([], 1, "", ""), ok([], 0, "sysmanage-agent-0:1.0-1", "")),
        )
        == source.CURRENT
    )
    assert (
        source.repository_state("rhel", run_with(ok([], 1, "", ""), ok([], 0, "", "")))
        == source.NO_REPOSITORY
    )
    assert source.repository_state("arch") is None


@pytest.fixture
def control():
    agent = Mock()
    agent.config.get.return_value = None
    return SystemControl(agent)


@pytest.mark.asyncio
async def test_strict_snap_never_runs_snap_refresh(control):
    with (
        patch.dict("os.environ", {"SNAP_NAME": "sysmanage-agent-strict"}, clear=False),
        patch.object(control, "execute_shell_command", new=AsyncMock()) as run,
    ):
        result = await control._update_agent_linux()
    assert result["success"] is True
    run.assert_not_awaited()


@pytest.mark.asyncio
async def test_file_installed_deb_reports_honestly(control):
    with (
        patch.dict("os.environ", {}, clear=False),
        patch.object(control, "_detect_linux_distro", return_value=("debian", "")),
        patch(
            "src.sysmanage_agent.operations.agent_update_source.repository_state",
            return_value=source.NO_REPOSITORY,
        ),
        patch.object(control, "execute_shell_command", new=AsyncMock()) as run,
    ):
        os.environ.pop("SNAP_NAME", None)
        os.environ.pop("FLATPAK_ID", None)
        result = await control._update_agent_linux()
    assert result["success"] is False
    assert "downloaded package" in result["error"]
    run.assert_not_awaited()


@pytest.mark.asyncio
async def test_repository_agent_current_and_upgrade(control):
    with patch(
        "src.sysmanage_agent.operations.agent_update_source.repository_state",
        return_value=source.CURRENT,
    ):
        assert (await control._no_newer_agent("rhel"))["success"] is True
    with patch(
        "src.sysmanage_agent.operations.agent_update_source.repository_state",
        return_value=source.UPGRADE,
    ):
        assert await control._no_newer_agent("rhel") is None


def test_capabilities_strict_snap_and_repositories():
    with patch.dict("os.environ", {"SNAP_NAME": "sysmanage-agent-strict"}):
        assert capability_probes.detect_suppressed(
            ["update_agent"], system="Linux", which=lambda _n: None, distro_ids=[]
        ) == {"update_agent": "sandboxed"}
    assert "sandboxed" in capability_probes.INAPPLICABLE_REASONS
    assert package_applicability.agent_update_reason(None, "Linux", environ={}) is None
    # The Flatpak: only under the unit that updates it (installer/flatpak).
    flatpak = {"FLATPAK_ID": "org.sysmanage.Agent"}
    assert (
        package_applicability.agent_update_reason(None, "Linux", environ=flatpak)
        == "sandboxed"
    )
    flatpak["SYSMANAGE_FLATPAK_UPDATER"] = "1"
    assert (
        package_applicability.agent_update_reason(None, "Linux", environ=flatpak)
        is None
    )
    darwin = capability_probes.detect_suppressed(
        ["enable_third_party_repositories", "delete_third_party_repositories"],
        system="Darwin",
        which=lambda _n: None,
        distro_ids=[],
    )
    assert darwin == {"enable_third_party_repositories": "wrong_platform"}


# ------------------------------------------------------------- repositories

APK = (
    "https://dl-cdn.alpinelinux.org/alpine/v3.21/main\n"
    "#https://dl-cdn.alpinelinux.org/alpine/v3.21/community\n"
    "@mine https://apk.example.com/repo\n"
    "#https://old.example.com/repo\n"
)


def test_apk_parse_and_edit():
    repos = apm.parse_apk(APK)
    assert [(r["name"], r["enabled"]) for r in repos] == [
        ("@mine", True),
        ("https://old.example.com/repo", False),
    ]
    disabled = apm.apk_edit(APK, "@mine", "disable")
    assert "#@mine https://apk.example.com/repo" in disabled
    enabled = apm.apk_edit(APK, "https://old.example.com/repo", "enable")
    assert "\nhttps://old.example.com/repo\n" in enabled
    deleted = apm.apk_edit(APK, "@mine", "delete")
    assert "apk.example.com" not in deleted
    assert apm.apk_edit(APK, "nope", "delete") is None
    assert apm.apk_add(APK, "https://apk.example.com/repo") is None
    assert apm.apk_add("", "https://x/y", "@t") == "@t https://x/y\n"


PACMAN = """[options]
HoldPkg = pacman glibc

[core]
Include = /etc/pacman.d/mirrorlist

#[core-testing]
#Include = /etc/pacman.d/mirrorlist

[chaotic-aur]
Include = /etc/pacman.d/chaotic-mirrorlist

#[old]
#Server = https://old.example.com/$arch
"""


def test_pacman_parse_and_edit():
    repos = apm.parse_pacman(PACMAN)
    assert [(r["name"], r["enabled"]) for r in repos] == [
        ("chaotic-aur", True),
        ("old", False),
    ]
    disabled = apm.pacman_edit(PACMAN, "chaotic-aur", "disable")
    assert "#[chaotic-aur]\n#Include = /etc/pacman.d/chaotic-mirrorlist" in disabled
    enabled = apm.pacman_edit(PACMAN, "old", "enable")
    assert "[old]\nServer = https://old.example.com/$arch" in enabled
    assert "[old]" not in apm.pacman_edit(PACMAN, "old", "delete")
    assert apm.pacman_edit(PACMAN, "core", "delete") is None  # official
    assert apm.pacman_add(PACMAN, "core", "https://x") is None
    assert apm.pacman_add("", "mine", "https://x/$arch").endswith(
        "[mine]\nServer = https://x/$arch\n"
    )


@pytest.mark.asyncio
async def test_apk_pacman_operations_write_through_install():
    ops = apm.ApkPacmanRepositoryOperations(Mock())
    with (
        patch.object(repository_files, "read_text", return_value=APK),
        patch.object(repository_files, "write_root_file", return_value=None) as write,
    ):
        assert len(await ops.list_repositories("apk")) == 2
        result = await ops.change("apk", "@mine", "disable")
        assert result["success"] is True
        result = await ops.add("apk", "https://new.example.com/r", "")
        assert result["success"] is True
        assert write.call_args[0][0] == apm.APK_REPOSITORIES
        bad = await ops.add("apk", "x", "https://a b")
        assert bad["success"] is False
        bad = await ops.add("pacman", "bad name", "https://x")
        assert bad["success"] is False
    with (
        patch.object(repository_files, "read_text", return_value=PACMAN),
        patch.object(repository_files, "write_root_file", return_value="denied"),
    ):
        assert (await ops.change("pacman", "old", "enable"))["error"] == "denied"


def test_freebsd_toggle():
    conf = bsd.freebsd_config("mine", "https://x")
    assert "enabled: no" in bsd.freebsd_toggle(conf, False)
    assert bsd.freebsd_toggle('a: {\n  url: "u"\n}\n', False).endswith(
        "  enabled: no\n}\n"
    )


@pytest.mark.asyncio
async def test_freebsd_change(tmp_path):
    conf = tmp_path / "mine.conf"
    conf.write_text(bsd.freebsd_config("mine", "https://x"))
    with (
        patch.object(bsd, "FREEBSD_REPOS_DIR", str(tmp_path)),
        patch.object(repository_files, "write_root_file", return_value=None) as write,
        patch.object(repository_files, "remove_root_file", return_value=None) as remove,
    ):
        assert (await bsd.freebsd_change("mine", "disable"))["success"] is True
        assert "enabled: no" in write.call_args[0][1]
        assert (await bsd.freebsd_change("mine", "delete"))["success"] is True
        # A FreeBSD path: "/" on every runner, Windows' included.
        remove.assert_called_once_with(
            posixpath.join(str(tmp_path), "mine.conf"), "FreeBSD"
        )
        assert (await bsd.freebsd_change("absent", "enable"))["success"] is False
        assert (await bsd.freebsd_change("../x", "enable"))["success"] is False


@pytest.mark.asyncio
async def test_netbsd_change_and_untap():
    with (
        patch.object(
            repository_files, "read_text", return_value="https://pkg.example.com/All\n"
        ),
        patch.object(repository_files, "write_root_file", return_value=None),
    ):
        assert (await bsd.netbsd_change("https://pkg.example.com/All", "disable"))[
            "success"
        ]
        assert not (await bsd.netbsd_change("nope", "delete"))["success"]
    agent = Mock()
    agent.system_ops.execute_shell_command = AsyncMock(return_value={"success": True})
    with patch(
        "src.sysmanage_agent.operations.bsd_macos_repository_operations.brew_command",
        return_value="/opt/homebrew/bin/brew",
    ):
        assert (await bsd.homebrew_untap(agent, "user/tap"))["success"] is True
        assert not (await bsd.homebrew_untap(agent, "bad"))["success"]
    command = agent.system_ops.execute_shell_command.call_args[0][0]["command"]
    assert command == "/opt/homebrew/bin/brew untap user/tap"


@pytest.mark.asyncio
async def test_windows_source_changes():
    agent = Mock()
    agent.system_ops.execute_shell_command = AsyncMock(return_value={"success": True})
    ops = WindowsRepositoryOperations(agent)
    assert (
        await ops.change_windows_repository(
            {"name": "internal", "type": "Chocolatey"}, "disable"
        )
    )["success"]
    assert agent.system_ops.execute_shell_command.call_args[0][0]["command"] == (
        'choco source disable --name="internal"'
    )
    assert (
        await ops.change_windows_repository(
            {"name": "corp", "type": "winget"}, "delete"
        )
    )["success"]
    assert not (
        await ops.change_windows_repository(
            {"name": "corp", "type": "winget"}, "enable"
        )
    )["success"]
    assert not (
        await ops.change_windows_repository(
            {"name": 'x" & calc', "type": "Chocolatey"}, "delete"
        )
    )["success"]
    assert not (await ops.add_windows_repository("ok", 'http://x" & y', "winget"))[
        "success"
    ]


@pytest.mark.asyncio
async def test_repository_operations_family_dispatch():
    ops = ThirdPartyRepositoryOperations(Mock())
    for info, kind in (
        ({"distro": "alpine", "family": "alpine"}, "apk"),
        ({"distro": "arch", "family": "arch"}, "pacman"),
    ):
        with (
            patch.object(ops, "_detect_linux_distro", new=AsyncMock(return_value=info)),
            patch.object(
                ops.apk_pacman_ops,
                "list_repositories",
                new=AsyncMock(return_value=[{"name": "r"}]),
            ) as listing,
        ):
            assert await ops._list_linux_repositories() == [{"name": "r"}]
        listing.assert_awaited_once_with(kind)
    amzn = {"distro": "amzn", "id_like": "fedora", "family": "rhel"}
    with (
        patch.object(ops, "_detect_linux_distro", new=AsyncMock(return_value=amzn)),
        patch.object(
            ops.linux_ops,
            "enable_yum_repository",
            new=AsyncMock(return_value={"success": True}),
        ) as enable,
    ):
        await ops._enable_linux_repository("epel", None)
    enable.assert_awaited_once_with("epel")
    assert ops._get_package_update_command("sles").endswith("zypper refresh")
    assert ops._get_package_update_command("alpine").endswith("apk update")


def test_write_root_file_installs_as_root(tmp_path):
    # Only a repository file the agent owns may be written (28.2 round 2);
    # a path anywhere else is refused before anything runs.
    done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
    target = "/usr/local/etc/pkg/repos/sysmanage-test.conf"
    # The directory test is pinned, not read from this machine: a FreeBSD CI
    # VM already has /usr/local/etc/pkg/repos (scripts/vm-wait-network.sh
    # writes its pkg mirror there), so the real one made this test depend on
    # where it ran (3.16.1.40, 2026-12-24).
    real_isdir = os.path.isdir

    def isdir(missing):
        return lambda p: False if p == missing else real_isdir(p)

    with (
        patch("subprocess.run", return_value=done) as run,
        patch("os.path.isdir", isdir("/usr/local/etc/pkg/repos")),
    ):
        assert repository_files.write_root_file(target, "x\n", "FreeBSD") is None
    argvs = [call[0][0] for call in run.call_args_list]
    assert (
        argvs[0][-4:]
        == ["install", "-d", "-m", "0755", "/usr/local/etc/pkg/repos"][-4:]
    )
    assert argvs[-1][-2:][-1] == target
    # The directory is there already: only the file is installed.
    with (
        patch("subprocess.run", return_value=done) as run,
        patch("os.path.isdir", lambda p: True),
    ):
        assert repository_files.write_root_file(target, "x\n", "FreeBSD") is None
    argvs = [call[0][0] for call in run.call_args_list]
    assert len(argvs) == 1 and argvs[0][-1] == target and "-d" not in argvs[0]
    failed = subprocess.CompletedProcess([], 1, stdout="", stderr="denied")
    with patch("subprocess.run", return_value=failed):
        assert repository_files.write_root_file(target, "x") == "denied"
        assert repository_files.remove_root_file(target) == "denied"
    with patch("subprocess.run", return_value=done) as run:
        refused = repository_files.write_root_file(str(tmp_path / "etc" / "x"), "x")
    assert refused is not None and run.call_count == 0
    assert repository_files.read_text(str(tmp_path / "absent")) == ""
