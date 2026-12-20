# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's ``run`` verb (installer/common/agent-helper-run,
ROADMAP 28.3): how it runs an argv it accepts -- the root-owned program,
from /, with a fixed environment, in the host's mount namespace when asked,
freebsd-update with the helper's own configuration -- and how it says no.
Which argvs it accepts is tests/test_sudoers_agent_argv.py's business."""

# pylint: disable=redefined-outer-name,unused-import  # pytest fixtures

import os

import pytest

from tests.agent_helper_support import _helper  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")


class Exec:
    """os.execve, recorded instead of done."""

    def __init__(self):
        self.calls = []

    def __call__(self, path, argv, env):
        self.calls.append((path, list(argv), dict(env)))


@pytest.fixture
def part(helper, monkeypatch):
    plan = helper.load_part("run")
    # The shapes differ per OS (a NetBSD helper refuses apt-get): pin the one
    # these tests exercise instead of the runner's.
    plan["SYSTEM"] = "linux"
    plan["HELPER"]["find_tool"] = lambda names, path=None: "/usr/bin/" + names[0]
    done = Exec()
    monkeypatch.setattr(os, "execve", done)
    monkeypatch.setattr(os, "chdir", lambda path: None)
    monkeypatch.setattr(os, "umask", lambda mask: 0o022)
    plan["executed"] = done
    return plan


def test_an_accepted_argv_runs_the_root_owned_program_with_a_fixed_env(
    part, monkeypatch
):
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert part["run_main"](["--", "apt-get", "install", "-y", "--", "restate"]) == 1
    path, argv, env = part["executed"].calls[0]
    assert path == "/usr/bin/apt-get"
    assert argv == ["/usr/bin/apt-get", "install", "-y", "--", "restate"]
    assert "LD_PRELOAD" not in env
    assert env["LANG"] == "de_DE.UTF-8"
    assert env["DEBIAN_FRONTEND"] == "noninteractive"
    assert env["PAGER"] == "cat" and env["EDITOR"] == "true"
    assert env["PATH"] == part["HELPER"]["SAFE_PATH"]


def test_a_locale_that_is_not_a_name_is_dropped(part, monkeypatch):
    monkeypatch.setenv("LC_ALL", "../../tmp/x")
    part["run_main"](["systemctl", "restart", "--", "nginx"])
    assert "LC_ALL" not in part["executed"].calls[0][2]
    assert "DEBIAN_FRONTEND" not in part["executed"].calls[0][2]


def test_the_host_namespace_prefix_runs_the_package_manager_through_nsenter(part):
    part["run_main"](["--", "nsenter", "--mount=/proc/1/ns/mnt", "--", "dnf", "install",
                      "-y", "restate"])  # fmt: skip
    path, argv, _env = part["executed"].calls[0]
    assert path == "/usr/bin/nsenter"
    assert argv == ["/usr/bin/nsenter", "--mount=/proc/1/ns/mnt", "--", "/usr/bin/dnf",
                    "install", "-y", "restate"]  # fmt: skip


@pytest.mark.parametrize("argv", [
    ["nsenter", "--mount=/proc/1/ns/mnt", "--", "hostname", "x"],
    ["nsenter", "--mount=/proc/1/ns/mnt", "--"],
    ["nsenter", "--mount=/proc/self/ns/mnt", "--", "apt-get", "update"],
])  # fmt: skip
def test_only_a_package_manager_runs_in_the_host_namespace(part, capsys, argv):
    assert part["run_main"](argv) == 64
    assert "refused" in capsys.readouterr().err
    assert not part["executed"].calls


@pytest.mark.parametrize("argv", [
    [],
    ["sh", "-c", "id"],
    ["/tmp/apt-get", "update"],
    ["./apt-get", "update"],
    ["apt-get", ""],
    ["apt-get", "install", "-y", "a\nb"],
    ["systemctl", "start", "ctrl-alt-del.target"],
    ["systemctl", "restart", "rescue"],
    ["systemctl", "start", "x.mount"],
])  # fmt: skip
def test_a_refusal_is_exit_64_and_runs_nothing(part, capsys, argv):
    assert part["run_main"](argv) == 64
    assert capsys.readouterr().err.startswith("sysmanage-agent-helper: refused")
    assert not part["executed"].calls


def test_no_root_owned_program_is_a_refusal(part, capsys):
    part["HELPER"]["find_tool"] = lambda names, path=None: None
    assert part["run_main"](["apt-get", "update"]) == 64
    assert "no_tool" in capsys.readouterr().err


@pytest.mark.parametrize("system", ["netbsd10", "openbsd7"])
def test_a_bsd_helper_refuses_a_linux_package_manager(part, capsys, system):
    part["SYSTEM"] = system
    assert part["run_main"](["apt-get", "update"]) == 64
    assert "bad_program" in capsys.readouterr().err
    assert not part["executed"].calls


def test_freebsd_update_gets_the_helpers_own_merge_free_conf(part, tmp_path):
    part["SYSTEM"] = "freebsd14"
    source = tmp_path / "freebsd-update.conf"
    source.write_text(
        "ServerName update.FreeBSD.org\nMergeChanges /etc/ /boot/device.hints\n"
    )
    target = tmp_path / "state" / "freebsd-update.conf"
    real = part["freebsd_update_conf"]
    part["freebsd_update_conf"] = lambda: real(str(source), str(target))
    part["run_main"](["freebsd-update", "-f", "/var/db/sysmanage-agent/evil.conf",
                      "--not-running-from-cron", "-r", "14.3-RELEASE", "upgrade"])  # fmt: skip
    _path, argv, env = part["executed"].calls[0]
    assert argv[1:3] == ["-f", str(target)]
    assert target.read_text() == (
        "ServerName update.FreeBSD.org\nMergeChanges /nonexistent-sysmanage-nomerge/\n"
    )
    assert oct(target.stat().st_mode & 0o777) == oct(0o600)
    assert env["PAGER"] == "cat"


def test_a_conf_that_cannot_be_written_is_a_failure_not_a_traceback(part, capsys):
    def broken():
        raise OSError("read-only file system")

    part["SYSTEM"] = "freebsd14"
    part["freebsd_update_conf"] = broken
    argv = ["freebsd-update", "-f", "/x", "--not-running-from-cron", "fetch"]
    assert part["run_main"](argv) == 1
    assert "read-only" in capsys.readouterr().err


def test_main_runs_the_verb_only_as_root(helper, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert helper.main(["run", "--", "apt-get", "update"]) != 0
    assert "apt-get" not in capsys.readouterr().out


def test_main_hands_the_verb_to_the_plan_part(helper, monkeypatch):
    seen = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(helper, "load_part",
                        lambda name: {"run_main": lambda argv: seen.append(argv) or 7})  # fmt: skip
    assert helper.main(["run", "--", "apt-get", "update"]) == 7
    assert seen == [["--", "apt-get", "update"]]


def test_plan_steps_with_apt_get_get_its_non_interactive_environment(
    helper, monkeypatch
):
    seen = {}
    plan = helper.load_part("plan")  # plan steps stay in -plan (run moved out, 28.3)

    class Proc:  # pylint: disable=too-few-public-methods
        returncode = 0
        pid = 1

        def __init__(self, argv, **kwargs):
            seen.update(kwargs["env"])

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def communicate(self, timeout=None):  # pylint: disable=unused-argument
            return b"", b""

    monkeypatch.setattr(plan["subprocess"], "Popen", Proc)
    plan["run_step"](["/usr/bin/apt-get", "update"], 5)
    assert seen["DEBIAN_FRONTEND"] == "noninteractive"
