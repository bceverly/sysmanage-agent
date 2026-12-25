# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.2 handler review, round 2: packages, repositories, updates,
services, hostname and release upgrades.  Each test fails on the code
before the fix it names."""

# pylint: disable=protected-access

import asyncio
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.collection import update_detection
from src.sysmanage_agent.core import service_manager
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.core.async_utils import AsyncProcessResult
from src.sysmanage_agent.operations import (
    apk_pacman_repository_operations as apk_pacman,
    bsd_repository_changes as bsd_changes,
    package_operations,
    release_upgrade,
    repository_files,
    repository_input,
    repository_operations,
    update_scan_check,
)
from src.sysmanage_agent.operations.bsd_macos_repository_operations import (
    BSDMacOSRepositoryOperations,
)
from src.sysmanage_agent.operations.hostname_operations import HostnameOperations
from src.sysmanage_agent.operations.package_name_guard import (
    MAX_PACKAGES,
    package_list_problem,
    package_name_problem,
)
from src.sysmanage_agent.operations.package_removal_guard import protected_package
from src.sysmanage_agent.operations.update_operations import UpdateOperations
from src.sysmanage_agent.operations.windows_repository_operations import (
    WindowsRepositoryOperations,
)

# ------------------------------------------------------------ repositories


@pytest.mark.parametrize(
    "tap", ["-x/y", "user/tap;rm -rf x", "user", "a/b/c", "user/..", "user/tap\n"]
)
def test_a_tap_that_is_not_user_repo_is_refused(tap):
    assert repository_input.tap_problem(tap)


@pytest.mark.parametrize("tap", ["user/tap", "homebrew/cask-fonts", "My-Org/tools.x"])
def test_a_real_tap_passes(tap):
    assert repository_input.tap_problem(tap) is None


@pytest.mark.asyncio
async def test_a_hostile_tap_never_reaches_brew():
    agent = Mock()
    agent.system_ops.execute_shell_command = AsyncMock()
    ops = BSDMacOSRepositoryOperations(agent)
    result = await ops.add_homebrew_tap("--force/x")
    assert result["success"] is False
    agent.system_ops.execute_shell_command.assert_not_called()
    result = await bsd_changes.homebrew_untap(agent, "-x/y")
    assert result["success"] is False
    agent.system_ops.execute_shell_command.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,url",
    [
        ("mine", "file:///home/agent/repo"),
        ("FreeBSD", "https://pkg.example.com/${ABI}"),
        ("freebsd-kmods", "https://pkg.example.com/${ABI}"),
        ("mine", "https://pkg.example.com/x\n"),
        ("mine\n", "https://pkg.example.com/x"),
        # 28.2: a final backslash escaped the UCL string's closing quote.
        ("mine", "https://pkg.example.com/x\\"),
        # 28.6: no signature check on these repositories, so no plain
        # transport either.
        ("mine", "http://pkg.example.com/x"),
        ("mine", "pkg+http://pkg.example.com/x"),
        ("mine", "ftp://pkg.example.com/x"),
    ],
)
async def test_freebsd_refuses_local_official_and_multiline(name, url):
    with patch.object(repository_files, "write_root_file") as write:
        result = await bsd_changes.freebsd_add(name, url)
    assert result["success"] is False
    write.assert_not_called()


@pytest.mark.asyncio
async def test_netbsd_refuses_a_plain_http_repository():
    with patch.object(repository_files, "read_text", return_value=""), patch.object(
        repository_files, "write_root_file"
    ) as write:
        result = await bsd_changes.netbsd_change("x", "add", "http://pkg.example.com/x")
    assert result["success"] is False
    write.assert_not_called()


_PUBKEY = {"signature_type": "pubkey", "signature_path": "/usr/local/etc/ssl/mine.pub"}


@pytest.mark.asyncio
async def test_freebsd_still_adds_a_network_repository():
    with patch.object(repository_files, "write_root_file", return_value=None) as write:
        result = await bsd_changes.freebsd_add(
            "mine", "https://pkg.example.com/x", _PUBKEY
        )
    assert result["success"] is True
    assert write.call_args.args[0].endswith("/mine.conf")
    content = write.call_args.args[1]
    assert 'signature_type: "pubkey"' in content
    assert 'pubkey: "/usr/local/etc/ssl/mine.pub"' in content


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "parameters",
    [
        None,
        {},
        # 28.6: pkg's default is no signature check; asking for one is not
        # optional any more, and an opt-out must be an explicit true.
        {"allow_unsigned": "true"},
        {"allow_unsigned": 1},
        {"signature_type": "none"},
        {"signature_type": "pubkey"},
        {"signature_type": "pubkey", "signature_path": "relative.pub"},
        {"signature_type": "pubkey", "signature_path": "/home/agent/k.pub"},
        {"signature_type": "pubkey", "signature_path": "/tmp/k.pub"},
        {"signature_type": "pubkey", "signature_path": "/etc/../tmp/k.pub"},
        {"signature_type": "pubkey", "signature_path": '/etc/k.pub",x'},
        {"signature_type": "fingerprints", "signature_path": "/etc/fp\n"},
    ],
)
async def test_freebsd_refuses_a_repository_without_a_usable_signature(parameters):
    with patch.object(repository_files, "write_root_file") as write:
        result = await bsd_changes.freebsd_add(
            "mine", "https://pkg.example.com/x", parameters
        )
    assert result["success"] is False
    write.assert_not_called()


@pytest.mark.asyncio
async def test_freebsd_writes_fingerprints_and_explicit_unsigned():
    fingerprints = {
        "signature_type": "fingerprints",
        "signature_path": "/usr/share/keys/mine",
    }
    with patch.object(repository_files, "write_root_file", return_value=None) as write:
        signed = await bsd_changes.freebsd_add(
            "mine", "pkg+https://pkg.example.com/x", fingerprints
        )
        content = write.call_args.args[1]
        unsigned = await bsd_changes.freebsd_add(
            "internal", "https://pkg.example.com/y", {"allow_unsigned": True}
        )
    assert signed["success"] is True and unsigned["success"] is True
    assert 'fingerprints: "/usr/share/keys/mine"' in content
    assert 'signature_type: "none"' in write.call_args.args[1]


@pytest.mark.asyncio
async def test_the_signature_fields_reach_freebsd_add():
    ops = repository_operations.ThirdPartyRepositoryOperations.__new__(
        repository_operations.ThirdPartyRepositoryOperations
    )
    ops.bsd_macos_ops = Mock()
    ops.bsd_macos_ops.add_freebsd_repository = AsyncMock(return_value={})
    parameters = {"repository": "mine", "url": "https://x", **_PUBKEY}
    await ops._add_non_linux_repository("FreeBSD", "mine", parameters)
    ops.bsd_macos_ops.add_freebsd_repository.assert_awaited_once_with(
        "mine", "https://x", parameters
    )


@pytest.mark.asyncio
async def test_netbsd_refuses_a_file_url():
    with patch.object(repository_files, "read_text", return_value=""), patch.object(
        repository_files, "write_root_file"
    ) as write:
        result = await bsd_changes.netbsd_change("", "add", "file:///tmp/pkgs")
    assert result["success"] is False
    write.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["apk", "pacman"])
async def test_a_url_with_a_quote_brace_or_backslash_is_refused(kind):
    # 28.2: one URL is one word to the root helper; these are not.
    ops = apk_pacman.ApkPacmanRepositoryOperations(Mock())
    with patch.object(repository_files, "read_text", return_value=""), patch.object(
        repository_files, "write_root_file", return_value=None
    ) as write:
        for url in ('https://a.example.com/"x', "https://a.example.com/{x}",
                    "https://a.example.com/x\\"):  # fmt: skip
            assert (await ops.add(kind, "x", url))["success"] is False
    write.assert_not_called()


@pytest.mark.asyncio
async def test_pacman_include_only_from_pacman_d():
    ops = apk_pacman.ApkPacmanRepositoryOperations(Mock())
    with patch.object(repository_files, "read_text", return_value=""), patch.object(
        repository_files, "write_root_file", return_value=None
    ) as write:
        refused = await ops.add("pacman", "evil", "/home/agent/never.conf")
        allowed = await ops.add("pacman", "chaotic", "/etc/pacman.d/chaotic-mirrorlist")
        two_lines = await ops.add("pacman", "x", "https://a.example.com/\nSigLevel")
    assert refused["success"] is False
    assert two_lines["success"] is False
    assert allowed["success"] is True
    assert "Include = /etc/pacman.d/chaotic-mirrorlist" in write.call_args.args[1]
    assert write.call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,url",
    [
        ("src", "https://x.example.com/%PATH%"),
        ("src", "https://x.example.com/a!b"),
        ("src\n", "https://x.example.com/"),
        ("-src", "https://x.example.com/"),
        ("src", "ftp://x.example.com/"),
        # 28.6: choco and winget check no signature, so never plain http.
        ("src", "http://x.example.com/"),
        ("src", "HTTP://x.example.com/"),
    ],
)
async def test_windows_sources_are_allow_listed(name, url):
    agent = Mock()
    agent.system_ops.execute_shell_command = AsyncMock()
    ops = WindowsRepositoryOperations(agent)
    result = await ops.add_windows_repository(name, url, "chocolatey")
    assert result["success"] is False
    agent.system_ops.execute_shell_command.assert_not_called()


@pytest.mark.asyncio
async def test_windows_still_adds_a_plain_source():
    agent = Mock()
    agent.system_ops.execute_shell_command = AsyncMock(
        return_value={"success": True, "result": {"stdout": "", "stderr": ""}}
    )
    ops = WindowsRepositoryOperations(agent)
    result = await ops.add_windows_repository(
        "internal", r"\\fileserver\choco", "chocolatey"
    )
    assert result["success"] is True


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/etc/apt/sources.list.d/../../shadow",
        "/etc/apt/sources.list.d/x.sh",
        "/etc/apt/sources.list.d/sub/x.list",
        "/var/tmp/x.list",
    ],
)
def test_a_root_agent_touches_only_repository_files(path):
    with patch.object(
        repository_files.root_files, "use_helper", return_value=False
    ), patch.object(repository_files.subprocess, "run") as run:
        assert repository_files.write_root_file(path, "x\n")
        assert repository_files.remove_root_file(path)
    run.assert_not_called()


def test_a_root_agent_still_writes_a_repository_file():
    done = Mock(returncode=0, stdout="", stderr="")
    with patch.object(
        repository_files.root_files, "use_helper", return_value=False
    ), patch.object(repository_files.subprocess, "run", return_value=done) as run:
        assert repository_files.remove_root_file("/etc/yum.repos.d/x.repo") is None
        assert repository_files.write_root_file("/etc/pacman.conf", "x\n") is None
    assert run.call_count >= 2


@pytest.mark.parametrize(
    "parameters",
    [
        {"repositories": ["not-an-object"]},
        {
            "repositories": [{"name": "x"}]
            * (repository_operations.MAX_REPOSITORIES + 1)
        },
        {"repositories": {"name": "x"}},
    ],
)
def test_a_malformed_repository_list_is_refused(parameters):
    assert repository_operations.repository_entries(parameters) == []


def test_a_repository_list_passes():
    entries = [{"name": "x"}]
    assert repository_operations.repository_entries({"repositories": entries}) == (
        entries
    )


# ---------------------------------------------------------------- packages


def test_install_package_picks_only_a_listed_manager():
    detector = Mock()
    detector._install_with_evil = Mock(return_value={"success": True})
    updater = update_detection.UpdateDetector.__new__(update_detection.UpdateDetector)
    updater.detector = detector
    updater.platform = "linux"
    result = updater.install_package("hello", "evil")
    assert result["success"] is False
    detector._install_with_evil.assert_not_called()


def test_a_name_with_a_trailing_newline_is_refused():
    assert package_name_problem("hello\n", "apt")
    assert package_name_problem("hello", "apt") is None


@pytest.mark.parametrize(
    "name",
    ["sudo", "SUDO", "sudo:amd64", "sudo=1.9", "sudo-1.9.15p5", "openssh-server",
     "linux-image-generic", "linux-generic-hwe-24.04", "kernel", "sysmanage-agent",
     "python3", "python3.12", "user/tap/sudo"],
)  # fmt: skip
def test_protected_packages(name):
    assert protected_package(name)


@pytest.mark.parametrize(
    "name",
    ["clamav", "curl", "nginx", "python3-yaml", "kernel-core-5.14.0-503.el9.x86_64",
     "linux-image-6.8.0-31-generic", "restate"],
)  # fmt: skip
def test_ordinary_packages_may_be_removed(name):
    assert protected_package(name) is None


def test_uninstall_refuses_a_protected_package():
    valid, failed = package_operations._validate_uninstall_packages(
        [{"package_name": "sudo"}, {"package_name": "clamav"}], Mock()
    )
    assert [p["package_name"] for p in valid] == ["clamav"]
    assert failed[0]["package"]["package_name"] == "sudo"


@pytest.mark.parametrize(
    "packages", [{"package_name": "x"}, ["x"], [{}] * (MAX_PACKAGES + 1)]
)
def test_a_malformed_package_list_is_refused(packages):
    assert package_list_problem(packages)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["install_packages", "uninstall_packages"])
async def test_install_and_uninstall_refuse_a_malformed_list(method):
    ops = package_operations.PackageOperations.__new__(
        package_operations.PackageOperations
    )
    ops.logger = Mock()
    result = await getattr(ops, method)({"request_id": "r", "packages": ["x"]})
    assert result["success"] is False


# ----------------------------------------------------------------- updates


@pytest.fixture
def fresh_scan():
    update_scan_check.forget()
    yield
    update_scan_check.forget()


def _scan(*pairs):
    return {
        "available_updates": [
            {"package_name": name, "package_manager": manager}
            for name, manager in pairs
        ]
    }


@pytest.mark.asyncio
async def test_an_update_not_in_the_scan_is_refused(fresh_scan):
    scan = Mock(return_value=_scan(("vim", "pacman")))
    listed, refused = await update_scan_check.split(
        [{"name": "vim", "package_manager": "pacman"},
         {"name": "netcat", "package_manager": "pacman"}],
        scan,
    )  # fmt: skip
    assert [p["name"] for p in listed] == ["vim"]
    assert refused[0]["package_name"] == "netcat"
    scan.assert_called_once()


@pytest.mark.asyncio
async def test_a_remembered_scan_needs_no_new_one(fresh_scan):
    update_scan_check.remember(_scan(("vim", "apt")))
    scan = Mock()
    listed, refused = await update_scan_check.split(
        [{"name": "vim", "package_manager": "apt"}], scan
    )
    assert len(listed) == 1 and not refused
    scan.assert_not_called()


@pytest.mark.asyncio
async def test_syspatch_and_a_failed_scan(fresh_scan):
    update_scan_check.remember({"error": "boom", "available_updates": []})
    listed, refused = await update_scan_check.split(
        [{"name": "001_x", "package_manager": "syspatch"}],
        Mock(side_effect=RuntimeError("down")),
    )
    assert len(listed) == 1 and not refused


@pytest.mark.asyncio
async def test_apply_updates_refuses_what_the_scan_does_not_list(fresh_scan):
    agent = Mock()
    agent.registration.get_system_info.return_value = {"hostname": "h"}
    agent.create_message = Mock(side_effect=lambda kind, data: data)
    ops = UpdateOperations(agent)
    ops._send_update_results_with_retry = AsyncMock(return_value=False)
    detector = Mock()
    detector.get_available_updates.return_value = _scan(("vim", "pacman"))
    with patch(
        "src.sysmanage_agent.operations.update_operations.UpdateDetector",
        return_value=detector,
    ):
        await ops._apply_updates_background(
            ["netcat"], None, [{"package_name": "netcat", "package_manager": "pacman"}]
        )
    detector.apply_updates.assert_not_called()
    sent = agent.create_message.call_args.args[1]
    assert sent["failed_packages"][0]["package_name"] == "netcat"


def test_winget_is_checked_by_the_id_it_runs():
    ops = UpdateOperations(Mock())
    kept, refused = ops._drop_unsafe_names(
        [{"name": "Git", "package_manager": "winget", "bundle_id": "--source=evil"}]
    )
    assert not kept and refused


@pytest.mark.asyncio
async def test_update_batches_do_not_overlap():
    ops = UpdateOperations(Mock())
    events = []

    async def batch(*_args):
        events.append("start")
        await asyncio.sleep(0.01)
        events.append("end")

    ops._apply_updates_batch = batch
    await asyncio.gather(
        ops._apply_updates_background(["a"], None),
        ops._apply_updates_background(["b"], None),
    )
    assert events == ["start", "end", "start", "end"]


@pytest.mark.asyncio
async def test_apply_updates_refuses_a_malformed_list():
    ops = UpdateOperations(Mock())
    result = await ops.apply_updates({"packages": ["x"]})
    assert result["success"] is False


# ------------------------------------------------- services, hostname, release


@pytest.mark.parametrize(
    "services", [[{"x": 1}], ["s"] * (service_manager.MAX_SERVICES + 1), "sshd"]
)
def test_service_lists_are_checked(services):
    assert service_manager.service_list_ok(services) is False


@pytest.mark.asyncio
async def test_service_control_refuses_a_malformed_list():
    agent = Mock()
    agent.collect_roles = AsyncMock()
    processor = MessageProcessor(agent, Mock())
    with patch(
        "src.sysmanage_agent.core.agent_utils.is_running_privileged",
        return_value=True,
    ), patch.object(processor, "_process_service_control_action") as action:
        result = await processor._handle_service_control(
            {"action": "restart", "services": [{"name": "sshd"}]}
        )
    assert result["success"] is False
    action.assert_not_called()


@pytest.mark.asyncio
async def test_windows_hostname_is_passed_as_a_variable():
    ops = HostnameOperations(Mock())
    done = AsyncProcessResult(returncode=0, stdout="", stderr="")
    with patch(
        "src.sysmanage_agent.operations.hostname_operations.run_command_async",
        new_callable=AsyncMock,
        return_value=done,
    ) as run:
        await ops._change_windows_hostname("new-host")
    argv = run.call_args.args[0]
    assert "new-host" not in " ".join(argv)
    assert run.call_args.kwargs["env"]["SYSMANAGE_NEW_HOSTNAME"] == "new-host"


def test_a_hostname_with_a_newline_is_invalid():
    assert HostnameOperations(Mock())._validate_hostname("host\n") is False


@pytest.mark.parametrize("version", ["-x", "24.04\n", "x" * 40, "1;2"])
def test_release_upgrade_refuses_an_odd_target_version(version):
    ident = {"system": "Linux", "family": "rhel", "id": "fedora", "id_like": "",
             "codename": "", "version": "40"}  # fmt: skip
    _method, command, error = release_upgrade.command_for(
        "dnf-system-upgrade", version, ident
    )
    assert command is None and error


@pytest.mark.parametrize(
    "line, name",
    [
        ("[core]", "core"),
        ("  # [extra] ", "extra"),
        ("#[ custom ]", " custom "),
        ("[[odd]", "[odd"),
        ("[]", None),
        ("##[x]", None),
        ("[a]b]", None),
        ("[core", None),
        ("Server = https://x/$repo", None),
    ],
)
def test_pacman_section_headers(line, name):
    # pylint: disable-next=protected-access
    assert apk_pacman._section_name(line) == name


def test_pacman_section_header_stays_linear_on_blanks():
    # pylint: disable-next=protected-access
    assert apk_pacman._section_name(" " * 100_000 + "#" + " " * 100_000) is None
