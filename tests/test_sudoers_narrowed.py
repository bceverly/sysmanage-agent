# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No sudoers or doas file grants a root-equivalent program (server ROADMAP
28.24).

Granted with any arguments, each of these let the agent's account become
root: systemd-run runs anything, rsync -e / --rsync-path run a program, curl
-o and mv overwrite any file, find -exec and GNU sed's ``e`` run a command,
chmod u+s / chown / install make or place a root-owned program, ``snap
install --dangerous`` installs an unchecked snap, useradd -o -u 0 makes a
second root.  The server's plans run them as steps of their own, which the
root helper runs exactly as signed (installer/common/agent-helper-plan); the
agent's own uses are narrow helper ops.  And no file keeps EDITOR or VISUAL
through sudo: a granted tool that opens the editor as root would run
whatever program the account named."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SUDOERS = sorted((ROOT / "installer").glob("*/*.sudoers"))
DOAS = ROOT / "installer" / "openbsd" / "files" / "sysmanage_agent.doas"
# Not granted in any form.
GONE = (
    "systemd-run",
    "rsync",
    "curl",
    "mv",
    "find",
    "sed",
    "chmod",
    "chown",
    "install",
    "useradd",
)
# Granted for some subcommands only, never these.
GONE_FORMS = (("snap", "install"), ("pw", "useradd"))


def _rules(path):
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    return [
        line
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _commands(path):
    """Every command spec a sudoers file grants (aliases are not expanded:
    their names never look like a path)."""
    specs = []
    for line in _rules(path):
        if line.startswith("Defaults"):
            continue
        _sep, _eq, body = line.partition("=")
        if line.startswith("Cmnd_Alias"):
            specs.extend(s.strip() for s in body.split(", "))
            continue
        body = re.sub(r"^\s*\([^)]*\)\s*", "", body)
        body = re.sub(r"^(?:[A-Z_]+:\s*)+", "", body.strip())
        specs.extend(s.strip() for s in body.split(", "))
    return [s for s in specs if s.startswith("/")]


def _program(spec):
    return spec.split()[0].rsplit("/", 1)[-1]


def test_the_files_are_found():
    assert len(SUDOERS) == 7 and DOAS.is_file()


@pytest.mark.parametrize("path", SUDOERS, ids=lambda p: p.parent.name)
def test_no_sudoers_grants_the_programs_plans_run_through_the_helper(path):
    found = [s for s in _commands(path) if _program(s) in GONE]
    found += [
        s
        for s in _commands(path)
        if tuple([_program(s)] + s.split()[1:2]) in GONE_FORMS
    ]
    assert not found, (path.name, found)


def test_doas_grants_none_of_them_either():
    found = [line for line in _rules(DOAS)
             if line.startswith("permit") and _program(line.split(" cmd ", 1)[-1]) in GONE]  # fmt: skip
    assert not found, found


@pytest.mark.parametrize("path", SUDOERS, ids=lambda p: p.parent.name)
def test_no_sudoers_keeps_an_editor_through_sudo(path):
    for line in _rules(path):
        if line.startswith("Defaults") and "env_keep" in line:
            kept = line.split("=", 1)[1].replace('"', " ").split()
            assert not {"EDITOR", "VISUAL", "SUDO_EDITOR"} & set(kept), line
        assert "SETENV" not in line, line


def test_the_sweep_sees_a_grant():
    assert _program("/usr/bin/rsync") == "rsync"
    assert _commands(ROOT / "installer" / "ubuntu" / "sysmanage-agent.sudoers")
