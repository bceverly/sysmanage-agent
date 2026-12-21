# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The root helper's argument checks, fuzzed (ROADMAP 28.7).

The agent reaches root only through its sudoers file, and the sudoers file
grants (beyond fixed argvs) one program: sysmanage-agent-helper.  Its checks
of the paths, names, argvs and file content it is handed are the sudoers
boundary.  For any value: the check returns or raises the helper's own
``Refused``, never anything else, and what it accepts meets its rule."""

# pylint: disable=redefined-outer-name  # pytest fixtures

import os
import posixpath

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from tests.agent_helper_support import load_helper
from tests.fuzz.fuzz_support import json_values, text

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the helper is POSIX only")


@pytest.fixture(scope="module")
def helper(tmp_path_factory):
    """The helper, from a private copy (it refuses a group-writable tree)."""
    module = load_helper(tmp_path_factory.mktemp("fuzz-helper") / "helper")
    module.TRUSTED_UID = os.getuid()
    return module


@pytest.fixture(scope="module")
def parts(helper):
    """The helper's parts, by name."""
    return {name: helper.load_part(name) for name in ("files", "plan", "ops", "backup")}


def _verdict(helper, check, *args):
    """(True, value) when ``check`` accepts, (False, None) on Refused."""
    try:
        return True, check(*args)
    except helper.Refused:
        return False, None


def _plain_absolute(value):
    return (
        isinstance(value, str)
        and value.startswith("/")
        and not value.startswith("//")
        and "\0" not in value
        and posixpath.normpath(value) == value
        and ".." not in value.split("/")
    )


paths = st.one_of(
    json_values,
    st.from_regex(r"\A/[a-z0-9./_\n-]{0,30}\Z"),
    st.sampled_from(["//etc/shadow", "/etc/../root", "/a/./b", "/a/", "/\0x", "/"]),
)


@given(paths)
@example("//etc/shadow")
@example("/etc/restate/../sudoers.d/x")
def test_every_path_check_accepts_only_plain_absolute_paths(helper, parts, value):
    """files/ops/backup/plan ``check_path`` and the quarantine path check."""
    checks = [
        parts["files"]["check_path"],
        parts["ops"]["check_path"],
        parts["backup"]["check_path"],
        parts["plan"]["check_path"],
        helper._check_path,  # pylint: disable=protected-access
    ]
    for check in checks:
        accepted, out = _verdict(helper, check, value)
        if accepted:
            assert out == value and _plain_absolute(value), (check, value)


@given(st.one_of(json_values, st.uuids().map(str)))
@example("0F8FAD5B-D9CB-469F-A165-70867728950E")
@example("0f8fad5b-d9cb-469f-a165-70867728950e\n")
def test_uuid_check(helper, parts, value):
    """Only a lowercase uuid, exactly."""
    accepted, _out = _verdict(helper, parts["files"]["check_uuid"], value)
    if accepted:
        assert value == value.lower() and len(value) == 36 and "\n" not in value


@given(st.one_of(json_values, st.from_regex(r"\A[a-z0-9/_.:-]{1,20}\Z")))
@example("-o")
@example("rpool/x\n")
@example("rpool/../x")
def test_dataset_check(helper, parts, value):
    """A ZFS dataset name: never an option, never a second line."""
    accepted, _out = _verdict(helper, parts["files"]["check_dataset"], value)
    if accepted:
        assert not value.startswith("-") and "\n" not in value
        assert all(part and part[0].isalnum() for part in value.split("/"))


argvs = st.one_of(
    json_values,
    st.lists(
        st.one_of(text, st.sampled_from(["sudo", "systemctl", "/bin/sh"])), max_size=5
    ),
)


@given(argvs)
@example(["sudo", "sh", "-c", "id"])
@example(["/tmp/systemctl", "restart", "x"])
@example(["systemctl\0", "x"])
def test_plan_step_argv(helper, parts, argv):
    """A plan step runs one of the plan tools, named plainly."""
    accepted, out = _verdict(helper, parts["plan"]["check_argv"], argv)
    if accepted:
        program, _rest = out
        assert program in parts["plan"]["PLAN_TOOLS"]
        assert all(isinstance(w, str) and "\0" not in w for w in argv)


_PROTECTED = ["/etc/sysmanage-agent.yaml", "/etc/sudoers.d", "/etc/sudoers"]


@given(
    st.sampled_from(["chmod", "chown", "find", "install", "mv", "rm", "cp"]),
    st.lists(
        st.one_of(
            text,
            st.sampled_from(
                _PROTECTED + ["/etc", "/", "--target=/etc/sudoers.d", "-o/etc"]
            ),
        ),
        max_size=4,
    ),
)
@example("chmod", ["-R", "777", "/etc"])
@example("rm", ["-rf", "/etc/sudoers.d"])
@example("install", ["-m", "0440", "x", "--target-directory=/etc/sudoers.d"])
def test_plan_step_paths_never_reach_the_sudoers_files(helper, parts, program, words):
    """Accepted step words name no protected path (sudoers, the agent's own
    settings), and a tree tool names no directory above one."""
    check = parts["plan"]["check_step_paths"]
    accepted, _out = _verdict(helper, check, program, words, {})
    if not accepted:
        return
    for word in words:
        for path in parts["plan"]["_word_paths"](word):
            assert not any(path == p or path.startswith(p + "/") for p in _PROTECTED)
            if program in ("chmod", "chown", "find"):
                assert not any(p.startswith(path.rstrip("/") + "/") for p in _PROTECTED)


_LINES = st.sampled_from(
    [
        "SigLevel = Never",
        "Include = /tmp/evil",
        "Include = /etc/pacman.d/mirrorlist",
        "deb [trusted=yes] http://h/ ./",
        "[core]",
        "Server = https://mirror/x",
        "# Server = https://mirror/y",
        "",
    ]
)
_TEXT = st.lists(st.one_of(_LINES, text), max_size=5).map("\n".join)


@given(_TEXT, _TEXT, st.lists(st.one_of(text, st.just("https://mirror/x")), max_size=3))
@example("[core]\n", "[core]\nSigLevel = Never\n", ["SigLevel=Never"])
@example("", "Include = /tmp/evil", ["/tmp/evil"])
@example(
    "", "Server = https://m/x\rSigLevel = Never", ["https://m/x\rSigLevel = Never"]
)
def test_repository_content_never_adds_a_trust_override(
    helper, parts, old, new, tokens
):
    """A repository file write adds no signature or trust override that was
    not there before, whatever the signed tokens say."""
    # The op passes only tokens that ``repo_token`` admits (one printable word).
    tokens = [t for t in tokens if parts["ops"]["repo_token"](t)]
    accepted, _out = _verdict(helper, parts["ops"]["check_content"], old, new, tokens)
    if not accepted:
        return
    before = {line.strip().lstrip("#").strip() for line in old.split("\n")}
    for line in new.split("\n"):
        bare = line.strip().lstrip("#").strip()
        if bare in before:
            continue
        assert "SigLevel" not in line and "trusted=yes" not in line
        assert not bare.startswith("Include") or bare.startswith(
            "Include = /etc/pacman.d/"
        )


@given(st.one_of(json_values, st.text(max_size=200)))
@example("- hosts: all\n  delegate_to: evil.example\n")
@example("- hosts: all\n  connection: ssh\n")
@example("\ud800")
def test_playbook_check(helper, value):
    """A playbook check returns the text or refuses; nothing else."""
    accepted, out = _verdict(helper, helper.check_playbook, value, 65536)
    if accepted:
        assert out == value and value.strip()
