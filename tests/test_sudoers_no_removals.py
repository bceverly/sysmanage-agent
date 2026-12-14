# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""No installer's sudoers (or doas) file lets the agent's account remove as
root any more (server ROADMAP 28.24): no bare rm, no zfs destroy (direct or
through nsenter, wildcard or FreeBSD regex), no btrfs subvolume delete.
Removals go through the root helper (installer/common/agent-helper-files)."""

import glob
import os
import re

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..", "installer")
FILES = sorted(
    glob.glob(os.path.join(ROOT, "*", "*.sudoers"))
    + glob.glob(os.path.join(ROOT, "openbsd", "files", "*.doas"))
)


def _rules(path):
    with open(path, encoding="utf-8") as handle:
        return [line for line in handle.read().splitlines()
                if line.strip() and not line.lstrip().startswith("#")]  # fmt: skip


def test_every_installer_is_checked():
    names = {os.path.basename(os.path.dirname(p)) for p in FILES}
    assert {"ubuntu", "centos", "opensuse", "arch", "alpine", "freebsd", "netbsd",
            "files"} <= names  # fmt: skip


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.relpath(p, ROOT))
def test_no_rule_removes_as_root(path):
    for line in _rules(path):
        assert not re.search(r"(^|[\s,:])/(usr/)?bin/rm(\s|,|$)", line), line
        assert not re.search(r"\bzfs\b.*\^?destroy", line), line
        assert "subvolume delete" not in line, line


@pytest.mark.parametrize("path", FILES, ids=lambda p: os.path.relpath(p, ROOT))
def test_each_file_says_why(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    assert "28.24" in text and "agent-helper-files" in text
