# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's host changes (installer/common/agent-helper-ops, server
ROADMAP 28.24), part one: snap_install, user_add (signed), sources_codename
and NetBSD's rc.d script and rc.conf -- the argv the helper builds itself,
and each way a field, a signature or a replay is refused."""

# pylint: disable=unused-import,redefined-outer-name  # pytest fixtures

import json
import os
import stat

import pytest

from src.security import pq_channel
from tests.agent_helper_support import _helper  # noqa: F401
from tests.agent_helper_files_support import server  # noqa: F401
from tests.agent_helper_host_ops_support import env, read, write  # noqa: F401

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")
if not pq_channel.supported():
    pytest.skip("no ML-DSA here to sign with", allow_module_level=True)


# ------------------------------------------------------------ snap_install


def test_a_store_snap_is_installed_with_a_built_argv(env):
    answer = env.call({"op": "snap_install", "name": "hello-world",
                       "channel": "latest/stable", "classic": True})  # fmt: skip
    assert answer["ok"] and answer["exit_code"] == 0
    assert env.stub.calls == [["/fake/snap", "install", "--classic",
                               "--channel=latest/stable", "--", "hello-world"]]  # fmt: skip


def test_a_local_snap_file_is_installed_without_dangerous(env):
    path = write(env.tmp / "dl" / "x_1.snap", "squash")
    answer = env.call({"op": "snap_install", "path": path, "classic": False})
    assert answer["ok"]
    assert env.stub.calls == [["/fake/snap", "install", "--", path]]


def test_a_failed_install_says_so(env):
    env.stub.exit = 1
    answer = env.call({"op": "snap_install", "name": "hello"})
    assert not answer["ok"] and answer["exit_code"] == 1


@pytest.mark.parametrize("request_, code", [
    ({"name": "--dangerous"}, "bad_name"),
    ({"name": "Hello"}, "bad_name"),
    ({"name": "a" * 41}, "bad_name"),
    ({"name": "x", "channel": "--devmode"}, "bad_field"),
    ({"name": "x", "classic": "yes"}, "bad_field"),
    ({"path": "relative.snap"}, "bad_path"),
    ({"path": "/a/../b.snap"}, "bad_path"),
])  # fmt: skip
def test_a_snap_request_out_of_shape_is_refused(env, request_, code):
    assert env.refused({"op": "snap_install", **request_}) == code
    assert not env.stub.calls


def test_a_local_snap_must_be_a_regular_file_not_a_link(env):
    target = write(env.tmp / "real.snap", "x")
    link = env.tmp / "link.snap"
    os.symlink(target, link)
    assert env.refused({"op": "snap_install", "path": str(link)}) == "symlink"
    os.mkdir(env.tmp / "dir.snap")
    assert env.refused({"op": "snap_install", "path": str(env.tmp / "dir.snap")}) == (
        "not_a_file"
    )
    assert (
        env.refused({"op": "snap_install", "path": target[:-5] + ".txt"}) == "bad_path"
    )


# ----------------------------------------------------------------- user_add


def _user(env, **params):
    return env.signed("user_add", {"username": "alice", **params}, "create_host_user")


def test_a_signed_user_is_added_from_the_signed_parameters(env, monkeypatch):
    write(env.part["SHELLS"], "# shells\n/bin/sh\n/bin/bash\n")
    monkeypatch.setattr(env.part["sys"], "platform", "linux")
    home = str(env.homes / "alice")
    answer = env.call(_user(env, uid=1500, primary_group="users", home_directory=home,
                            shell="/bin/bash", full_name="Alice A"))  # fmt: skip
    assert answer["ok"]
    assert env.stub.calls == [["/fake/useradd", "-u", "1500", "-g", "users", "-d", home,
                               "-s", "/bin/bash", "-c", "Alice A", "-m", "alice"]]  # fmt: skip


def test_freebsd_uses_pw_with_the_name_first(env, monkeypatch):
    monkeypatch.setattr(env.part["sys"], "platform", "freebsd14")
    env.call(_user(env, create_home_dir=False))
    assert env.stub.calls == [["/fake/pw", "useradd", "alice"]]


def test_the_request_cannot_add_fields_the_server_did_not_sign(env):
    request = _user(env)
    request["uid"] = 0
    request["argv"] = ["useradd", "-o", "-u", "0", "x"]
    env.call(request)
    assert env.stub.calls[0][-2:] == ["-m", "alice"] and "-o" not in env.stub.calls[0]


@pytest.mark.parametrize("params, code", [
    ({"uid": "0"}, "bad_uid"),
    ({"uid": "-5"}, "bad_uid"),
    ({"uid": True}, "bad_uid"),
    ({"primary_group": "0"}, "bad_group"),
    ({"primary_group": "-o"}, "bad_group"),
    ({"primary_group": "sudo"}, "bad_group"),
    ({"primary_group": "wheel"}, "bad_group"),
    ({"primary_group": "shadow"}, "bad_group"),
    ({"username": "alice\n"}, "bad_name"),
    ({"shell": "/tmp/evil"}, "bad_shell"),
    ({"home_directory": "/etc"}, "bad_home"),
    ({"home_directory": "relative"}, "bad_path"),
    ({"full_name": "a:b"}, "bad_field"),
    ({"full_name": "a\nroot::0:0::/:/bin/sh"}, "bad_field"),
    ({"username": "-o"}, "bad_name"),
    ({"username": "a b"}, "bad_name"),
])  # fmt: skip
def test_a_signed_field_out_of_bounds_is_refused(env, params, code):
    assert env.refused(_user(env, **params)) == code
    assert not env.stub.calls


def test_a_group_named_with_gid_zero_is_refused(env):
    import grp  # pylint: disable=import-outside-toplevel

    name = grp.getgrgid(0).gr_name
    assert env.refused(_user(env, primary_group=name)) == "bad_group"


def test_a_nologin_shell_is_allowed(env):
    write(env.part["SHELLS"], "/bin/sh\n")
    assert env.call(_user(env, shell="/usr/sbin/nologin"))["ok"]


def test_a_home_through_a_planted_link_is_refused(env):
    os.symlink("/etc", env.homes / "evil")
    assert env.refused(_user(env, home_directory=str(env.homes / "evil" / "x"))) == (
        "bad_home"
    )


def test_user_add_needs_the_signed_command(env):
    assert env.refused({"op": "user_add", "username": "alice"}) == "unsigned"
    other = env.signed("user_add", {"username": "alice"}, "delete_host_user")
    assert env.refused(other) == "wrong_command"


def test_a_signed_user_add_runs_once(env):
    request = _user(env)
    env.call(request)
    assert env.refused(request) == "replayed"
    assert len(env.stub.calls) == 1


def test_a_tampered_command_is_refused(env):
    request = _user(env)
    request["envelope"]["data"]["parameters"]["uid"] = 1
    assert env.refused(request) == "bad_signature"


# -------------------------------------------------------- sources_codename


def test_the_codename_moves_in_every_apt_source(env):
    apt = env.part["APT_DIR"]
    write(env.part["OS_RELEASE"], 'ID=debian\nVERSION_CODENAME="bookworm"\n')
    main = write(os.path.join(apt, "sources.list"),
                 "deb http://deb.debian.org/debian bookworm main\n", 0o600)  # fmt: skip
    extra = write(os.path.join(apt, "sources.list.d", "x.sources"),
                  "Suites: bookworm bookworm-updates notbookworm\n")  # fmt: skip
    other = write(os.path.join(apt, "sources.list.d", "x.save"), "bookworm\n")
    answer = env.call({"op": "sources_codename", "from": "bookworm", "to": "trixie"})
    assert answer["ok"] and sorted(answer["changed"]) == sorted([main, extra])
    assert read(main) == "deb http://deb.debian.org/debian trixie main\n"
    assert read(extra) == "Suites: trixie trixie-updates notbookworm\n"
    assert read(other) == "bookworm\n"
    assert stat.S_IMODE(os.stat(main).st_mode) == 0o600


@pytest.mark.parametrize("old, new", [("bookworm", "Trixie"), ("x", "trixie"),
                                      ("bookworm", "bookworm"), ("a/b", "c"),
                                      ("bookworm", None),
                                      # 28.2: "$" let a final newline through
                                      # into every sources line.
                                      ("bookworm", "trixie\n")])  # fmt: skip
def test_a_codename_out_of_shape_is_refused(env, old, new):
    assert env.refused({"op": "sources_codename", "from": old, "to": new}) == "bad_name"


def test_only_the_running_release_codename_moves(env):
    write(env.part["OS_RELEASE"], "VERSION_CODENAME=bookworm\n")
    request = {"op": "sources_codename", "from": "jammy", "to": "noble"}
    assert env.refused(request) == "wrong_release"


def test_a_source_that_is_a_link_is_not_followed(env):
    victim = write(env.tmp / "victim", "bookworm\n")
    os.symlink(victim, os.path.join(env.part["APT_DIR"], "sources.list.d", "x.list"))
    request = {"op": "sources_codename", "from": "bookworm", "to": "trixie"}
    assert env.refused(request) == "symlink"
    assert read(victim) == "bookworm\n"


# ------------------------------------------------------------- NetBSD rc.d


def test_an_rc_script_is_copied_from_the_examples(env):
    write(os.path.join(env.part["RC_EXAMPLES"], "clamd"), "#!/bin/sh\n")
    answer = env.call({"op": "rc_script_install", "service": "clamd"})
    target = os.path.join(env.part["RC_D"], "clamd")
    assert answer["installed"] and read(target) == "#!/bin/sh\n"
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o700
    assert not env.call({"op": "rc_script_install", "service": "clamd"})["installed"]


def test_a_missing_or_untrusted_example_is_refused(env):
    assert env.refused({"op": "rc_script_install", "service": "nope"}) == "not_found"
    write(os.path.join(env.part["RC_EXAMPLES"], "open"), "x", 0o666)
    assert (
        env.refused({"op": "rc_script_install", "service": "open"}) == "untrusted_path"
    )


def test_an_example_that_is_a_link_is_refused(env):
    target = write(env.tmp / "elsewhere", "#!/bin/sh\n")
    os.symlink(target, os.path.join(env.part["RC_EXAMPLES"], "linked"))
    assert env.refused({"op": "rc_script_install", "service": "linked"}) in (
        "untrusted_path",
        "symlink",
    )


@pytest.mark.parametrize("service", ["../x", "-x", "", None, "a/b", "clamd\n"])
def test_an_rc_service_name_out_of_shape_is_refused(env, service):
    assert env.refused({"op": "rc_script_install", "service": service}) == "bad_name"


def test_rc_conf_gets_one_assignment(env):
    write(env.part["RC_CONF"], "sshd=YES\nclamd=NO\n  clamd=maybe\n")
    env.call({"op": "rc_conf_set", "service": "clamd", "enabled": True})
    assert read(env.part["RC_CONF"]) == "sshd=YES\nclamd=YES\n"


@pytest.mark.parametrize("service", ["a-b", "a.b", "x;reboot", "1x", "halt\n"])
def test_an_rc_conf_name_that_is_no_variable_is_refused(env, service):
    # "halt\n" (28.2): "$" matched before the newline, and rc.conf got a
    # line "halt" of its own, which /etc/rc runs at every boot.
    write(env.part["RC_CONF"], "sshd=YES\n")
    request = {"op": "rc_conf_set", "service": service, "enabled": True}
    assert env.refused(request) == "bad_name"
    assert read(env.part["RC_CONF"]) == "sshd=YES\n"


def test_the_section_missing_says_what_to_add(env):
    del env.rules["host_changes"]
    answer = None
    try:
        env.call({"op": "rc_conf_set", "service": "x", "enabled": True})
    except env.helper.Refused as refused:
        answer = refused
    assert answer.code == "rules_section_missing"
    assert json.loads(json.dumps(answer.extra["example"]))["host_changes"]["enabled"]
