# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The NetBSD sudoers lets the agent start restate's host jobs.

It had no restate grant at all, so every NetBSD backup failed with
"sudo: a password is required" (production, 2026-11-30)."""

import re
from pathlib import Path

from src.sysmanage_agent.backup import key_files

SUDOERS = (
    Path(__file__).resolve().parents[1]
    / "installer"
    / "netbsd"
    / "sysmanage_agent.sudoers"
).read_text(encoding="utf-8")
JOB = "/etc/restate/jobs.d/0f3c2a1b-1234-4abc-8def-0123456789ab.capture.conf"


def _rules(command):
    prefix = "sysmanage-agent ALL=(ALL) NOPASSWD: "
    return [
        line[len(prefix) + len(command) + 1 :]
        for line in SUDOERS.splitlines()
        if line.startswith(prefix + command + " ")
    ]


def test_restate_run_is_granted_for_both_install_paths():
    for restate in ("/usr/local/sbin/restate", "/usr/pkg/sbin/restate"):
        rules = _rules(restate)
        assert rules, restate
        pattern = rules[0]
        assert pattern.startswith("^") and pattern.endswith("$")
        assert re.match(pattern, f"run {JOB}")
        assert not re.match(pattern, f"run {JOB} --result /etc/passwd")
        assert not re.match(pattern, "run /tmp/x.capture.conf")


def test_key_tmpfs_matches_what_the_agent_runs():
    mount = key_files.ramfs_mount_argvs("NetBSD")[1]
    assert mount[0] == "mount_tmpfs"
    assert " ".join(mount[1:]) in _rules("/sbin/mount_tmpfs")
