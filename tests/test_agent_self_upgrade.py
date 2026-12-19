# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Every agent upgrades itself: Windows, macOS, OpenBSD and NetBSD refused
"Update agent" outright until 2026-12-01 (netbsd, t480, x13s in production)."""

import asyncio
import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.sysmanage_agent.core import agent_privileges
from src.sysmanage_agent.operations import agent_self_upgrade as up
from src.sysmanage_agent.operations import agent_upgrade_runner as runner

BASE = "https://repo.sysmanage.org/agent"


@pytest.fixture(autouse=True)
def _sudo_is_installed():
    """Every packaged Linux / NetBSD agent this module simulates has sudo; the
    runner checks for it on PATH, which a Windows CI host does not have."""
    with patch.object(agent_privileges, "_sudo_installed", return_value=True):
        yield


@pytest.fixture
def amd64_host():
    """An amd64 BSD host, whatever processor runs the suite (Windows CI's
    ``platform.processor()`` is "Intel64 Family 6 ...", which no BSD package
    is published for)."""
    with patch.object(up.platform, "processor", return_value="amd64"), patch.object(
        up.platform, "machine", return_value="amd64"
    ):
        yield


def _bsd_package(name):
    """A package tarball whose +CONTENTS declares ``@name name``."""
    contents = f"@name {name}\n@cwd /usr/pkg\n".encode()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo("+CONTENTS")
        info.size = len(contents)
        tar.addfile(info, io.BytesIO(contents))
    return buffer.getvalue()


PACKAGE = _bsd_package("sysmanage-agent-3.15.0.28")


def _repo(chan, asset, version="3.15.0.28", body=PACKAGE, checksum=None):
    """fetch() serving one channel of the agent repository."""
    digest = checksum or hashlib.sha256(body).hexdigest()
    files = {
        f"{BASE}/{chan}/latest.txt": (version + "\n").encode(),
        f"{BASE}/{chan}/packages/{version}/{asset}": body,
        f"{BASE}/{chan}/packages/{version}/{asset}.sha256":
            f"{digest}  {asset}\n".encode(),
    }  # fmt: skip
    seen = []

    def fetch(url, _limit):
        seen.append(url)
        if url not in files:
            raise up.UpgradeError(f"404 {url}")
        return files[url]

    fetch.seen = seen
    return fetch


@pytest.mark.parametrize(
    "system, machine, release, chan, asset",
    [
        ("Windows", "ARM64", "11", "windows", "sysmanage-agent-{v}-windows-arm64.msi"),
        ("Windows", "AMD64", "11", "windows", "sysmanage-agent-{v}-windows-x64.msi"),
        ("Darwin", "arm64", "25.0", "mac", "sysmanage-agent-{v}-macos.pkg"),
        ("OpenBSD", "amd64", "8.0", "openbsd", "8.0/sysmanage-agent-{v}p0.tgz"),
        ("OpenBSD", "amd64", "7.9", "openbsd", "7.9/sysmanage-agent-{v}p0.tgz"),
        ("NetBSD", "amd64", "10.1", "netbsd", "sysmanage-agent-{v}.tgz"),
        ("NetBSD", "amd64", "11.0", "netbsd", "sysmanage-agent-{v}-netbsd11.tgz"),
        # 28.25: the other processors carry release and processor.
        ("NetBSD", "x86_64", "10.1", "netbsd", "sysmanage-agent-{v}.tgz"),
        (
            "NetBSD",
            "aarch64",
            "10.1",
            "netbsd",
            "sysmanage-agent-{v}-netbsd10-aarch64.tgz",
        ),
        (
            "NetBSD",
            "aarch64",
            "11.0",
            "netbsd",
            "sysmanage-agent-{v}-netbsd11-aarch64.tgz",
        ),
        (
            "NetBSD",
            "riscv64",
            "11.0",
            "netbsd",
            "sysmanage-agent-{v}-netbsd11-riscv64.tgz",
        ),
        ("OpenBSD", "arm64", "8.0", "openbsd", "8.0/arm64/sysmanage-agent-{v}p0.tgz"),
        ("OpenBSD", "aarch64", "7.9", "openbsd", "7.9/arm64/sysmanage-agent-{v}p0.tgz"),
        (
            "OpenBSD",
            "riscv64",
            "8.0",
            "openbsd",
            "8.0/riscv64/sysmanage-agent-{v}p0.tgz",
        ),
        (
            "OpenBSD",
            "powerpc64",
            "8.0",
            "openbsd",
            "8.0/powerpc64/sysmanage-agent-{v}p0.tgz",
        ),
        (
            "FreeBSD",
            "amd64",
            "15.1-RELEASE",
            "freebsd",
            "sysmanage-agent-{v}-freebsd15.pkg",
        ),
        (
            "alpine",
            "ppc64le",
            "3.22.1",
            "alpine",
            "sysmanage-agent-{v}-alpine322-ppc64le.apk",
        ),
        (
            "alpine",
            "s390x",
            "3.23.0",
            "alpine",
            "sysmanage-agent-{v}-alpine323-s390x.apk",
        ),
        (
            "alpine",
            "riscv64",
            "3.25.0",
            "alpine",
            "sysmanage-agent-{v}-alpine325-riscv64.apk",
        ),
        (
            "FreeBSD",
            "aarch64",
            "14.5-RELEASE",
            "freebsd",
            "sysmanage-agent-{v}-freebsd14-aarch64.pkg",
        ),
        (
            "FreeBSD",
            "arm64",
            "15.1-RELEASE",
            "freebsd",
            "sysmanage-agent-{v}-freebsd15-aarch64.pkg",
        ),
        (
            "FreeBSD",
            "riscv64",
            "15.1-RELEASE",
            "freebsd",
            "sysmanage-agent-{v}-freebsd15-riscv64.pkg",
        ),
        (
            "FreeBSD",
            "powerpc64le",
            "14.5-RELEASE",
            "freebsd",
            "sysmanage-agent-{v}-freebsd14-powerpc64le.pkg",
        ),
        ("alpine", "x86_64", "3.20.3", "alpine", "sysmanage-agent-{v}-alpine320.apk"),
        (
            "alpine",
            "aarch64",
            "3.21.0",
            "alpine",
            "sysmanage-agent-{v}-alpine321-aarch64.apk",
        ),
    ],
)
def test_each_platform_finds_the_package_the_release_publishes(
    system, machine, release, chan, asset
):
    assert up.channel(system, machine, release) == (chan, asset)


def test_a_platform_with_no_package_says_so():
    with pytest.raises(up.UpgradeError):
        up.channel("Plan9", "x", "4")


@pytest.mark.parametrize(
    "system, machine",
    [
        ("NetBSD", "evbarm"),
        ("NetBSD", "powerpc"),
        ("FreeBSD", "powerpc"),
        ("FreeBSD", "riscv"),
        ("OpenBSD", "sparc64"),
        ("FreeBSD", "powerpc64"),
    ],
)
def test_a_bsd_processor_with_no_package_is_refused_not_given_amd64(system, machine):
    """28.25: an unknown processor (or a board name) never falls back to the
    amd64 package, which could not start there."""
    with pytest.raises(up.UpgradeError, match="no .* agent package"):
        up.channel(system, machine, "11.0")


def test_a_bsd_host_names_its_processor_not_its_board(monkeypatch):
    monkeypatch.setattr(up.platform, "machine", lambda: "evbarm")
    monkeypatch.setattr(up.platform, "processor", lambda: "aarch64")
    assert up.host_machine("netbsd") == "aarch64"
    assert up.host_machine("Linux") == "evbarm"
    monkeypatch.setattr(up.platform, "processor", lambda: "")
    assert up.host_machine("netbsd") == "evbarm"


def test_versions_compare_as_numbers_and_unknown_upgrades():
    assert up.is_newer("3.15.0.28", "3.15.0.23p0")  # OpenBSD's p0
    assert up.is_newer("3.15.0.28", "3.15.0.9")
    assert not up.is_newer("3.15.0.28", "3.15.0.28")
    assert not up.is_newer("3.15.0.27", "3.15.0.28+ppa1~noble1")
    assert up.is_newer("3.15.0.28", "unknown")


def test_only_a_plain_mirror_url_is_used():
    assert up.repository(None) == BASE
    assert up.repository({"repository_url": "https://mirror.lan/agent/"}) == (
        "https://mirror.lan/agent"
    )
    for bad in ("file:///etc", "https://x/$(id)", 'https://x/" & calc', "ftp://x"):
        with pytest.raises(up.UpgradeError):
            up.repository({"repository_url": bad})


def test_a_package_that_does_not_match_its_checksum_is_refused(tmp_path):
    fetch = _repo("netbsd", "sysmanage-agent-3.15.0.28.tgz", checksum="0" * 64)
    with pytest.raises(up.UpgradeError, match="checksum"):
        up.download(BASE, "netbsd", "sysmanage-agent-3.15.0.28.tgz", "3.15.0.28",
                    str(tmp_path), fetch)  # fmt: skip
    assert not os.listdir(tmp_path)


@pytest.mark.usefixtures("amd64_host")
def test_netbsd_installs_through_its_own_grants(tmp_path):
    popen = Mock()
    fetch = _repo("netbsd", "sysmanage-agent-3.15.0.28.tgz")
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.platform, "release", return_value="10.1"
    ), patch.object(up.os, "geteuid", return_value=1001, create=True):
        out = up.upgrade(None, "3.15.0.23", fetch=fetch, popen=popen, system="NetBSD")
    assert out["started"] and out["version"] == "3.15.0.28"
    package = str(tmp_path / "sysmanage-agent-3.15.0.28.tgz")
    assert (tmp_path / "sysmanage-agent-3.15.0.28.tgz").read_bytes() == PACKAGE
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))["steps"]
    # The sudoers file grants pkg_add * and /etc/rc.d/* restart -- never sh.
    assert plan == [
        ["sudo", "-n", "/usr/sbin/pkg_add", "-u", package],
        ["sudo", "-n", "/etc/rc.d/sysmanage_agent", "restart"],
    ]
    kwargs = popen.call_args.kwargs
    assert kwargs["start_new_session"] is True  # outlives the agent rc.d stops


def test_a_bsd_package_is_renamed_to_the_name_it_declares(tmp_path):
    # t480, 2026-12-01: "Package name is not consistent" until renamed.
    published = tmp_path / "sysmanage-agent-3.15.0.28-openbsd80.tgz"
    published.write_bytes(_bsd_package("sysmanage-agent-3.15.0.28p0"))
    renamed = up.as_declared(str(published))
    assert renamed == str(tmp_path / "sysmanage-agent-3.15.0.28p0.tgz")
    assert not published.exists()
    stranger = tmp_path / "x.tgz"
    stranger.write_bytes(_bsd_package("evil-1.0"))
    with pytest.raises(up.UpgradeError):
        up.as_declared(str(stranger))


@pytest.mark.usefixtures("amd64_host")
def test_openbsd_downloads_its_release_build_under_its_own_name(tmp_path):
    # ROADMAP 28.16: published per release, under the name pkg_add expects.
    body = _bsd_package("sysmanage-agent-3.15.0.28p0")
    fetch = _repo("openbsd", "8.0/sysmanage-agent-3.15.0.28p0.tgz", body=body)
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.platform, "release", return_value="8.0"
    ), patch.object(up.os, "geteuid", return_value=1000, create=True):
        out = up.upgrade(None, "3.15.0.23p0", fetch=fetch, popen=Mock(),
                         system="OpenBSD")  # fmt: skip
    assert out["started"]
    package = tmp_path / "sysmanage-agent-3.15.0.28p0.tgz"
    assert package.read_bytes() == body
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))["steps"]
    assert plan[0][-1] == str(package)


@pytest.mark.usefixtures("amd64_host")
def test_openbsd_falls_back_to_the_flat_name_older_releases_published(tmp_path):
    body = _bsd_package("sysmanage-agent-3.15.0.28p0")
    fetch = _repo("openbsd", "sysmanage-agent-3.15.0.28-openbsd80.tgz", body=body)
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.platform, "release", return_value="8.0"
    ), patch.object(up.os, "geteuid", return_value=1000, create=True):
        out = up.upgrade(None, "3.15.0.23p0", fetch=fetch, popen=Mock(),
                         system="OpenBSD")  # fmt: skip
    assert out["started"]
    # Renamed to the declared name before pkg_add sees it.
    assert (tmp_path / "sysmanage-agent-3.15.0.28p0.tgz").read_bytes() == body
    assert not (tmp_path / "sysmanage-agent-3.15.0.28-openbsd80.tgz").exists()


def test_legacy_names():
    assert up.legacy_asset("7.9/sysmanage-agent-3.16.0.1p0.tgz") == (
        "sysmanage-agent-3.16.0.1-openbsd79.tgz"
    )
    assert up.legacy_asset("sysmanage-agent-3.16.0.1-freebsd14.pkg") == (
        "sysmanage-agent-3.16.0.1.pkg"
    )
    assert up.legacy_asset("sysmanage-agent-3.16.0.1-freebsd15.pkg") is None
    assert up.legacy_asset("sysmanage-agent-3.16.0.1-freebsd14-aarch64.pkg") is None
    assert up.legacy_asset("8.0/arm64/sysmanage-agent-3.16.0.1p0.tgz") == (
        "sysmanage-agent-3.16.0.1-openbsd80-arm64.tgz"
    )
    assert up.legacy_asset("sysmanage-agent-3.16.0.1.tgz") is None


def test_an_unknown_openbsd_release_is_refused():
    with pytest.raises(up.UpgradeError):
        up.channel("OpenBSD", "amd64", "8.0-current")


def test_openbsd_uses_doas_and_rcctl_and_root_needs_neither():
    with patch.object(up.os, "geteuid", return_value=0, create=True):
        assert up.install_steps("openbsd", "/t/p.tgz")[0][0] == "/usr/sbin/pkg_add"
    with patch.object(up.os, "geteuid", return_value=1000, create=True):
        steps = up.install_steps("openbsd", "/t/p.tgz")
    assert steps == [
        ["doas", "-n", "/usr/sbin/pkg_add", "-D", "unsigned", "-r", "/t/p.tgz"],
        ["doas", "-n", "/usr/sbin/rcctl", "restart", "sysmanage_agent"],
    ]
    assert up.install_steps("darwin", "/t/a.pkg") == [
        ["/usr/sbin/installer", "-pkg", "/t/a.pkg", "-target", "/"]
    ]


def test_windows_runs_msiexec_from_a_system_task(tmp_path):
    ran = []

    def run(argv, **_kwargs):
        ran.append(argv)
        return subprocess.CompletedProcess(argv, 0, "SUCCESS", "")

    up.windows_task(str(tmp_path), str(tmp_path / "a.msi"), run)
    raw = (tmp_path / "upgrade.cmd").read_bytes()
    assert raw.count(b"\r\n") == raw.count(b"\n")  # CRLF only
    script = raw.decode("ascii")
    assert 'msiexec /i "' in script and "/qn" in script
    assert "sc start SysManageAgent" in script
    assert ran[0][:3] == ["schtasks", "/Create", "/TN"] and "SYSTEM" in ran[0]
    assert ran[1] == ["schtasks", "/Run", "/TN", up.TASK_NAME]


def test_the_windows_script_survives_a_failed_install():
    """x13s 2026-12-14: stop and wait first, no Restart Manager, retry the
    install, and keep starting the agent until it runs."""
    lines = up.windows_script(r"C:\u\a.msi", r"C:\u\m.log", r"C:\u\r.txt").split("\r\n")
    text = "\n".join(lines)
    order = [
        next(i for i, line in enumerate(lines) if line.startswith(prefix))
        for prefix in ("sc stop SysManageAgent", ":waitstop", 'start "" /wait msiexec',
                       "net start msiserver", ":startloop")
    ]  # fmt: skip
    assert order == sorted(order)
    assert "MSIRESTARTMANAGERCONTROL=Disable" in text and "/l*v+" in text
    assert f"if %try% geq {up.MSI_ATTEMPTS} goto start" in text
    assert 'find "RUNNING" >nul && goto done' in text
    assert "timeout" not in text  # no console in a scheduled task
    assert lines[-2].startswith("schtasks /Delete /TN " + up.TASK_NAME)


def test_a_failed_task_is_the_error(tmp_path):
    def run(argv, **_kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "Access is denied.")

    # tmp_path, never the working directory: the script is written first,
    # and a stray upgrade.cmd in the checkout got committed (2026-12-14).
    with pytest.raises(up.UpgradeError, match="Access is denied"):
        up.windows_task(str(tmp_path), str(tmp_path / "x.msi"), run)


def test_a_current_agent_downloads_nothing():
    fetch = _repo("mac", "sysmanage-agent-3.15.0.28-macos.pkg")
    out = up.upgrade(None, "3.15.0.28", fetch=fetch, system="Darwin")
    assert out == {"started": False, "version": "3.15.0.28"}
    assert fetch.seen == [f"{BASE}/mac/latest.txt"]


def test_the_runner_stops_at_the_first_failed_step():
    calls = []

    def run(argv, **_kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "b" else 0, "", "")

    out = io.StringIO()
    assert runner.run_steps([["a"], ["b"], ["c"]], run, out) == 1
    assert calls == [["a"], ["b"]]
    assert "stopping" in out.getvalue()


def _upgrade_workdir(tmp_path, monkeypatch):
    """An upgrade workdir where ``_workdir`` makes one, under a temporary
    directory of the test's own."""
    monkeypatch.setattr(runner.tempfile, "gettempdir", lambda: str(tmp_path))
    workdir = tmp_path / (runner.WORKDIR_PREFIX + "abc")
    workdir.mkdir(mode=0o700)
    return workdir


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX owners only")
def test_the_runner_refuses_a_plan_in_a_workdir_others_can_write(tmp_path, monkeypatch):
    workdir = _upgrade_workdir(tmp_path, monkeypatch)
    plan = workdir / "plan.json"
    plan.write_text(json.dumps({"steps": [["id"]]}), encoding="utf-8")
    assert runner.plan_path(str(plan)) == os.path.realpath(plan)
    # A deliberately world-writable workdir: the runner must refuse it.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(workdir, 0o777)
    assert runner.plan_path(str(plan)) is None
    # Back to owner only (as mkdtemp makes it) for the next check.
    # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    os.chmod(workdir, 0o700)
    someone_else = os.getuid() + 1
    monkeypatch.setattr(runner.os, "getuid", lambda: someone_else)
    assert runner.plan_path(str(plan)) is None


def test_the_runner_refuses_an_unreadable_plan(tmp_path, monkeypatch):
    plan = _upgrade_workdir(tmp_path, monkeypatch) / "plan.json"
    plan.write_text(json.dumps({"steps": ["sh -c id"]}), encoding="utf-8")
    assert runner.main(["x", str(plan)]) == 2
    plan.write_text(json.dumps(["not", "a", "plan"]), encoding="utf-8")
    assert runner.main(["x", str(plan)]) == 2


def test_the_runner_runs_a_plan_in_its_workdir(tmp_path, monkeypatch):
    workdir = _upgrade_workdir(tmp_path, monkeypatch)
    plan = workdir / "plan.json"
    plan.write_text(json.dumps({"steps": [["true"]], "cwd": str(workdir)}),
                    encoding="utf-8")  # fmt: skip
    monkeypatch.setattr(runner, "SETTLE_SECONDS", 0)
    with patch.object(runner, "run_steps", return_value=0) as run_steps:
        assert runner.main(["x", str(plan)]) == 0
    run_steps.assert_called_once_with([["true"]], cwd=os.path.realpath(workdir))


@pytest.mark.parametrize(
    "where",
    [
        "elsewhere/plan.json",  # not an upgrade workdir
        runner.WORKDIR_PREFIX + "abc/other.json",  # not the plan
        runner.WORKDIR_PREFIX + "abc/../elsewhere/plan.json",  # climbs out
        runner.WORKDIR_PREFIX + "abc/deeper/plan.json",  # not directly in it
    ],
)
def test_the_runner_refuses_a_plan_outside_an_upgrade_workdir(
    tmp_path, monkeypatch, where
):
    _upgrade_workdir(tmp_path, monkeypatch)
    plan = tmp_path / where
    plan.parent.mkdir(parents=True, exist_ok=True)
    plan.write_text(json.dumps({"steps": [["id"]]}), encoding="utf-8")
    monkeypatch.setattr(runner, "run_steps", Mock(side_effect=AssertionError))
    assert runner.main(["x", str(plan)]) == 2


def test_the_runner_refuses_a_plan_linked_from_outside(tmp_path, monkeypatch):
    workdir = _upgrade_workdir(tmp_path, monkeypatch)
    outside = tmp_path / "evil.json"
    outside.write_text(json.dumps({"steps": [["id"]]}), encoding="utf-8")
    try:
        (workdir / "plan.json").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    monkeypatch.setattr(runner, "run_steps", Mock(side_effect=AssertionError))
    assert runner.main(["x", str(workdir / "plan.json")]) == 2


def test_the_runner_refuses_a_plan_working_outside_its_workdir(tmp_path, monkeypatch):
    plan = _upgrade_workdir(tmp_path, monkeypatch) / "plan.json"
    plan.write_text(json.dumps({"steps": [["id"]], "cwd": str(tmp_path)}),
                    encoding="utf-8")  # fmt: skip
    monkeypatch.setattr(runner, "run_steps", Mock(side_effect=AssertionError))
    assert runner.main(["x", str(plan)]) == 2


def test_the_upgrade_workdir_is_one_the_runner_accepts():
    workdir = up._workdir("linux")  # pylint: disable=protected-access
    try:
        plan = os.path.join(workdir, runner.PLAN_NAME)
        assert runner.plan_path(plan) == os.path.realpath(plan)
    finally:
        os.rmdir(workdir)


def _control():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations.system_control import SystemControl

    return SystemControl(Mock())


@pytest.mark.parametrize("system", ["Windows", "Darwin", "OpenBSD", "NetBSD"])
def test_update_agent_no_longer_refuses_these_platforms(system):
    control = _control()
    control.agent_instance.config.get.return_value = None  # no local mirror
    started = {"started": True, "version": "3.15.0.28", "log": "/tmp/x"}
    with patch("platform.system", return_value=system), patch(
        "src.sysmanage_agent.core.version.get_agent_version", return_value="3.15.0.23"
    ), patch.object(up, "upgrade", return_value=started) as upgrade:
        # A URL in the command is ignored: only the host's config names one.
        result = asyncio.run(control.update_agent({"repository_url": "https://evil"}))
    assert result["success"] is True and "3.15.0.28" in result["result"]
    assert upgrade.call_args.args == ({"repository_url": None}, "3.15.0.23")
    control.agent_instance.config.get.assert_called_with("agent_upgrade.repository_url")


def test_a_source_checkout_is_not_upgraded_by_a_package():
    control = _control()
    with patch("platform.system", return_value="OpenBSD"), patch(
        "src.sysmanage_agent.core.version.get_agent_version",
        return_value="v3.15.0.28-dev",
    ), patch.object(up, "upgrade") as upgrade:
        result = asyncio.run(control.update_agent())
    assert result["success"] is False
    upgrade.assert_not_called()


def test_a_snap_agent_is_refreshed_by_snapd(monkeypatch):
    control = _control()
    monkeypatch.setenv("SNAP_NAME", "sysmanage-agent")
    control.execute_shell_command = AsyncMock(return_value={"success": True})
    with patch("platform.system", return_value="Linux"):
        result = asyncio.run(control.update_agent())
    assert result["success"] is True
    command = control.execute_shell_command.call_args.args[0]["command"]
    assert command == "snap refresh --no-wait sysmanage-agent"


# --- Arch: built from the AUR (2026-12-01) ------------------------------------------

AUR_INFO = json.dumps(
    {"results": [{"Name": "sysmanage-agent", "Version": "3.15.0.29-1"}]}
)


def _snapshot(extra=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for name, body in [
            ("sysmanage-agent/PKGBUILD", b"pkgname=sysmanage-agent\n")
        ] + (extra or []):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return buffer.getvalue()


def _aur(snapshot):
    def fetch(url, _limit):
        return AUR_INFO.encode() if url == up.AUR_INFO else snapshot

    return fetch


def test_arch_builds_as_itself_then_installs_and_restarts(tmp_path):
    popen = Mock()
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up.os, "geteuid", return_value=969, create=True
    ):
        out = up.upgrade_from_aur("3.15.0.28-1", fetch=_aur(_snapshot()), popen=popen)
    assert out["started"] and out["version"] == "3.15.0.29-1"
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    folder = str(tmp_path / "sysmanage-agent")
    assert plan["cwd"] == folder
    assert plan["steps"][0][0] == "makepkg"  # never as root: makepkg refuses
    assert plan["steps"][1][:4] == ["sudo", "-n", "/usr/bin/pacman", "-U"]
    assert plan["steps"][1][-1] == "glob:" + os.path.join(
        folder, "sysmanage-agent-*.pkg.tar.*"
    )
    assert plan["steps"][2] == ["sudo", "-n", "/usr/bin/systemctl", "restart",
                                "sysmanage-agent"]  # fmt: skip


def test_arch_compares_pkgrel_and_refuses_root(tmp_path):
    with patch.object(up.os, "geteuid", return_value=969, create=True):
        current = up.upgrade_from_aur("3.15.0.29-1", fetch=_aur(_snapshot()))
    assert current == {"started": False, "version": "3.15.0.29-1"}
    with patch.object(up.os, "geteuid", return_value=0, create=True):
        with pytest.raises(up.UpgradeError, match="root"):
            up.upgrade_from_aur("3.15.0.28-1", fetch=_aur(_snapshot()))


def _linked_snapshot(name, kind, linkname):
    """A snapshot with one link member besides its PKGBUILD."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        body = b"pkgname=sysmanage-agent\n"
        info = tarfile.TarInfo("sysmanage-agent/PKGBUILD")
        info.size = len(body)
        tar.addfile(info, io.BytesIO(body))
        link = tarfile.TarInfo(name)
        link.type, link.linkname = kind, linkname
        tar.addfile(link)
    return buffer.getvalue()


@pytest.mark.parametrize("with_data_filter", [True, False])
@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot([("../../etc/evil", b"x")]),
        _snapshot([("sysmanage-agent/../../evil", b"x")]),
        _snapshot([("/etc/evil", b"x")]),
        _snapshot([("sysmanage-agent/\\..\\..\\evil", b"x")]),
        _linked_snapshot("sysmanage-agent/up", tarfile.SYMTYPE, "../../etc"),
        _linked_snapshot("sysmanage-agent/up", tarfile.SYMTYPE, "/etc/passwd"),
        _linked_snapshot("sysmanage-agent/hard", tarfile.LNKTYPE, "/etc/passwd"),
        _linked_snapshot("sysmanage-agent/fifo", tarfile.FIFOTYPE, ""),
    ],
    ids=["dotdot", "inner-dotdot", "absolute", "backslashes", "symlink-up",
         "symlink-absolute", "hardlink", "fifo"],  # fmt: skip
)
def test_a_snapshot_cannot_write_outside_its_folder(
    tmp_path, monkeypatch, snapshot, with_data_filter
):
    if not with_data_filter:
        monkeypatch.delattr(up.tarfile, "data_filter", raising=False)
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(snapshot)
    into = tmp_path / "a" / "b" / "w"
    into.mkdir(parents=True)
    with pytest.raises(up.UpgradeError, match="unexpected entry"):
        up._unpack(str(archive), str(into))  # pylint: disable=protected-access
    assert sorted(p.name for p in tmp_path.rglob("*")) == ["a", "b", "s.tar.gz", "w"]


@pytest.mark.parametrize("with_data_filter", [True, False])
def test_a_good_snapshot_unpacks_with_or_without_the_data_filter(
    tmp_path, monkeypatch, with_data_filter
):
    if not with_data_filter:
        monkeypatch.delattr(up.tarfile, "data_filter", raising=False)
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(_snapshot([("sysmanage-agent/sub/file.install", b"y")]))
    folder = up._unpack(  # pylint: disable=protected-access
        str(archive), str(tmp_path / "w")
    )
    assert folder == os.path.join(os.path.realpath(tmp_path / "w"), "sysmanage-agent")
    assert (tmp_path / "w/sysmanage-agent/sub/file.install").read_bytes() == b"y"
    assert (tmp_path / "w/sysmanage-agent/PKGBUILD").is_file()


def test_a_snapshot_with_too_many_or_too_large_entries_is_refused(
    tmp_path, monkeypatch
):
    archive = tmp_path / "s.tar.gz"
    archive.write_bytes(
        _snapshot([("sysmanage-agent/a", b"1"), ("sysmanage-agent/b", b"2")])
    )
    monkeypatch.setattr(up, "_UNPACK_MAX_MEMBERS", 2)
    with pytest.raises(up.UpgradeError, match="too many"):
        up._unpack(str(archive), str(tmp_path))  # pylint: disable=protected-access
    monkeypatch.setattr(up, "_UNPACK_MAX_MEMBERS", 10)
    monkeypatch.setattr(up, "_UNPACK_MAX_BYTES", 10)
    with pytest.raises(up.UpgradeError, match="too large"):
        up._unpack(str(archive), str(tmp_path))  # pylint: disable=protected-access
    assert not (tmp_path / "sysmanage-agent").exists()  # nothing written


def test_the_runner_finds_the_built_package_and_works_in_its_folder(tmp_path):
    (tmp_path / "sysmanage-agent-3.15.0.29-1-any.pkg.tar.zst").write_bytes(b"x")
    seen = []

    def run(argv, **kwargs):
        seen.append((argv, kwargs.get("cwd")))
        return subprocess.CompletedProcess(argv, 0, "", "")

    steps = [["pacman", "-U", "glob:" + str(tmp_path / "sysmanage-agent-*.pkg.tar.*")]]
    assert runner.run_steps(steps, run, io.StringIO(), cwd=str(tmp_path)) == 0
    assert seen == [(["pacman", "-U",
                      str(tmp_path / "sysmanage-agent-3.15.0.29-1-any.pkg.tar.zst")],
                     str(tmp_path))]  # fmt: skip
    nothing = [["pacman", "-U", "glob:" + str(tmp_path / "none-*")]]
    assert runner.run_steps(nothing, run, io.StringIO()) == 1  # no build, no install


def test_an_arch_host_upgrades_from_the_aur():
    control = _control()
    started = {"started": True, "version": "3.15.0.29-1", "log": "/tmp/x"}
    with patch("platform.system", return_value="Linux"), patch.object(
        control, "_detect_linux_distro", return_value=("arch", "")
    ), patch(
        "src.sysmanage_agent.core.version.get_agent_version", return_value="3.15.0.28-1"
    ), patch.object(
        up, "upgrade_from_aur", return_value=started
    ) as aur:
        result = asyncio.run(control.update_agent())
    assert result["success"] is True and "3.15.0.29-1" in result["result"]
    aur.assert_called_once_with("3.15.0.28-1")


def test_a_flatpak_agent_exits_for_its_unit_to_update_it(monkeypatch):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import system_control as module

    control = _control()
    monkeypatch.setenv("FLATPAK_ID", "org.sysmanage.Agent")
    monkeypatch.setenv("SYSMANAGE_FLATPAK_UPDATER", "1")
    monkeypatch.delenv("SNAP_NAME", raising=False)
    loop = Mock()
    with patch("platform.system", return_value="Linux"), patch.object(
        module.asyncio, "get_running_loop", return_value=loop
    ):
        result = asyncio.run(control.update_agent())
    assert result["success"] is True
    assert "cannot update the agent itself" in result["result"]
    assert "flatpak update" in result["result"]
    delay, exit_fn, code = loop.call_later.call_args.args
    assert (
        exit_fn is os._exit and code == 75 and delay > 0
    )  # pylint: disable=protected-access


def test_a_flatpak_agent_no_unit_started_says_what_to_run(monkeypatch):
    # Exiting would only stop it: nothing would update or restart it.
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import system_control as module

    control = _control()
    monkeypatch.setenv("FLATPAK_ID", "org.sysmanage.Agent")
    monkeypatch.delenv("SYSMANAGE_FLATPAK_UPDATER", raising=False)
    monkeypatch.delenv("SNAP_NAME", raising=False)
    loop = Mock()
    with patch("platform.system", return_value="Linux"), patch.object(
        module.asyncio, "get_running_loop", return_value=loop
    ):
        result = asyncio.run(control.update_agent())
    assert result["success"] is False
    assert "cannot update the agent itself" in result["error"]
    assert "flatpak update org.sysmanage.Agent" in result["error"]
    assert "sysmanage-service-install.sh" in result["error"]
    loop.call_later.assert_not_called()


def test_the_flatpak_unit_tells_the_agent_it_updates_it():
    script = (
        Path(__file__).resolve().parents[1]
        / "installer/flatpak/sysmanage-service-install.sh"
    ).read_text(encoding="utf-8")
    assert "ExecStartPre=-/usr/bin/flatpak update" in script
    assert (
        "ExecStart=/usr/bin/flatpak run --env=SYSMANAGE_FLATPAK_UPDATER=1 "
        "org.sysmanage.Agent" in script
    )


def test_arch_version_comes_from_pacman():
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import version

    with patch.object(version, "_try_run", return_value="sysmanage-agent 3.15.0.28-1"):
        assert (
            version._from_pacman() == "3.15.0.28-1"
        )  # pylint: disable=protected-access
    with patch.object(version, "_try_run", return_value=None):
        assert version._from_pacman() is None  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "system, euid, expected",
    [
        ("Linux", 1001, "sudo -n shutdown -r +1"),
        ("OpenBSD", 0, "/sbin/shutdown -r +1"),  # t480: root, and no sudo at all
        ("OpenBSD", 1001, "doas -n /sbin/shutdown -r +1"),
        ("NetBSD", 1001, "sudo -n /sbin/shutdown -r +1"),  # PATH has no /sbin
        ("Darwin", 0, "/sbin/shutdown -r +1"),
    ],
)
def test_reboot_runs_shutdown_as_each_platform_allows(system, euid, expected):
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import system_control as module

    # A host with shutdown on its PATH: the CI host's own PATH decided before
    # (FreeBSD CI, non-root: no /sbin, so the busybox branch ran, 2026-12-19).
    with patch.object(module.platform, "system", return_value=system), patch.object(
        module.os, "geteuid", return_value=euid, create=True
    ), patch.object(module.shutil, "which", side_effect=lambda name: f"/sbin/{name}"):
        assert (
            module._shutdown_command("-r") == expected
        )  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "flag, euid, expected",
    [
        ("-r", 0, "reboot -d 60"),
        ("-h", 0, "poweroff -d 60"),
        ("-r", 1001, "sudo -n reboot -d 60"),
    ],
)
def test_busybox_without_shutdown_reboots_with_a_delay(flag, euid, expected):
    """Alpine (busybox) has no shutdown: a reboot request did nothing (28.3
    lab, 2026-12-18)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.operations import system_control as module

    found = {"reboot": "/sbin/reboot", "sudo": "/usr/bin/sudo"}
    with patch.object(module.platform, "system", return_value="Linux"), patch.object(
        module.os, "geteuid", return_value=euid, create=True
    ), patch.object(module.shutil, "which", side_effect=found.get), patch(
        "src.sysmanage_agent.core.agent_privileges.shutil.which", side_effect=found.get
    ), patch(
        "src.sysmanage_agent.core.agent_privileges._host_system", return_value="Linux"
    ):
        assert (
            module._shutdown_command(flag) == expected
        )  # pylint: disable=protected-access


@pytest.mark.parametrize(
    "pattern",
    [
        "../outside-*.pkg",  # climbs out with ..
        "sub/../../outside-*.pkg",
        "OUTSIDE",  # absolute, aimed elsewhere (filled in below)
        "link/outside-*.pkg",  # a symlink inside that leads out
    ],
)
def test_the_runner_refuses_a_glob_that_leaves_its_folder(tmp_path, pattern):
    root = tmp_path / "work"
    (root / "sub").mkdir(parents=True)
    (tmp_path / "outside-1.pkg").write_bytes(b"x")
    if pattern.startswith("link/"):
        if os.name == "nt":
            pytest.skip("symlinks need privileges on Windows")
        os.symlink(tmp_path, root / "link")
    if pattern == "OUTSIDE":
        pattern = str(tmp_path / "outside-*.pkg")
    run = Mock(side_effect=AssertionError("must not run"))
    out = io.StringIO()
    steps = [["pacman", "-U", "glob:" + pattern]]
    assert runner.run_steps(steps, run, out, cwd=str(root)) == 1
    assert "outside" in out.getvalue()
    run.assert_not_called()


def test_the_runner_takes_a_relative_glob_from_its_folder(tmp_path):
    (tmp_path / "sysmanage-agent-1-any.pkg.tar.zst").write_bytes(b"x")
    run = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
    steps = [["pacman", "-U", "glob:sysmanage-agent-*.pkg.tar.*"]]
    assert runner.run_steps(steps, run, io.StringIO(), cwd=str(tmp_path)) == 0
    assert run.call_args.args[0][-1] == os.path.join(
        os.path.realpath(tmp_path), "sysmanage-agent-1-any.pkg.tar.zst"
    )


def test_alpine_reads_its_own_release_not_the_kernels(tmp_path):
    release = tmp_path / "alpine-release"
    release.write_text("3.20.3\n", encoding="ascii")
    assert up.alpine_release(str(release)) == "3.20.3"
    with pytest.raises(up.UpgradeError):
        up.alpine_release(str(tmp_path / "missing"))
    with pytest.raises(up.UpgradeError):
        up.channel("alpine", "x86_64", "edge")


def test_alpine_installs_the_verified_apk_and_restarts_through_openrc(tmp_path):
    """No apk repository carries the agent, so ``apk upgrade`` could never
    work: the published file, checked, then ``apk add`` of that file."""
    popen = Mock()
    asset = "sysmanage-agent-3.15.0.28-alpine320.apk"
    fetch = _repo("alpine", asset)
    with patch.object(up, "_workdir", return_value=str(tmp_path)), patch.object(
        up, "alpine_release", return_value="3.20.3"
    ), patch.object(up.platform, "machine", return_value="x86_64"), patch.object(
        up.os, "geteuid", return_value=0, create=True
    ):
        out = up.upgrade(None, "3.15.0.23", fetch=fetch, popen=popen, system="alpine")
    assert out["started"] and out["version"] == "3.15.0.28"
    package = str(tmp_path / asset)
    plan = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))["steps"]
    assert plan == [
        ["/sbin/apk", "add", "--allow-untrusted", package],
        ["/sbin/rc-service", "sysmanage-agent", "restart"],
    ]
    assert popen.call_args.kwargs["start_new_session"] is True


def test_the_release_publishes_openbsd_where_the_agent_looks():
    workflow = (
        Path(__file__).resolve().parents[1] / ".github/workflows/build-and-release.yml"
    ).read_text(encoding="utf-8")
    # The package is built with REVISION = 0, so it declares <v>p0 (the
    # recipe the release job and lab hardware share, 28.25) ...
    recipe = (
        Path(__file__).resolve().parents[1] / "installer/bsd-lab/openbsd-package.sh"
    ).read_text(encoding="utf-8")
    assert 'sed -i "s/^REVISION.*=.*/REVISION = 0/" Makefile' in recipe
    assert "sh installer/bsd-lab/openbsd-package.sh" in workflow
    assert up.OPENBSD_NAME == "sysmanage-agent-{v}p0.tgz"
    # ... and is published per release under that name, next to its checksum.
    assert 'DIR="repo/agent/openbsd/packages/$VERSION/$REL$ARCH"' in workflow
    assert 'cp "$PKG" "$DIR/$NAME.tgz"' in workflow
    assert 'sha256sum "$NAME.tgz" > "$NAME.tgz.sha256"' in workflow
    assert '"$NAME" != "sysmanage-agent-${VERSION}p0"' in workflow


def test_version_and_url_checks_take_ascii_digits_only():
    arabic_indic = "٣"  # a Unicode digit "3" that \d alone would match
    with pytest.raises(up.UpgradeError):
        up.repository({"repository_url": f"https://example.com:{arabic_indic}443"})
    assert up.repository({"repository_url": "https://example.com:8443/x"}) == (
        "https://example.com:8443/x"
    )
    answer = json.dumps({"results": [{"Version": f"{arabic_indic}.15.0.29-1"}]})
    with pytest.raises(up.UpgradeError, match="unreadable"):
        up.aur_latest(lambda _url, _limit: answer.encode())
