# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The BSD rc scripts keep the agent's directories at the package's modes.

``install -d`` also sets the owner and mode of a directory that already
exists.  The FreeBSD and NetBSD rc scripts ran it with no ``-m`` on every
start, so the logs (and on NetBSD the database) went back to 0755 each
time the agent started, undoing the 0750 the package set (ROADMAP 28.3;
seen on FreeBSD 14.4 in the lab, 2026-12-22).
"""

import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[1]


def _install_d_commands(text: str) -> list:
    """Each ``install -d`` command in a script, its continuation lines joined."""
    joined = re.sub(r"\\\n\s*", " ", text)
    return [
        " ".join(line.split())
        for line in joined.splitlines()
        if re.match(r"\s*install -d\b", line)
    ]


@pytest.mark.parametrize(
    "script, dirs",
    [
        ("installer/freebsd/sysmanage-agent.rc", ["/var/log/sysmanage-agent"]),
        (
            "installer/netbsd/sysmanage_agent.rc",
            ["/var/log/sysmanage-agent", "/var/db/sysmanage-agent"],
        ),
    ],
)
def test_prestart_keeps_the_agents_directories_0750(script, dirs):
    commands = _install_d_commands((REPO / script).read_text(encoding="utf-8"))
    for directory in dirs:
        making = [c for c in commands if directory in c.split()]
        assert making, f"{script} no longer makes {directory}"
        for command in making:
            assert re.search(r"\s-m\s+0?750\b", command), command


def test_the_reader_joins_continuation_lines():
    text = "x\n    install -d -o a -g b \\\n        /var/log/x\n"
    assert _install_d_commands(text) == ["install -d -o a -g b /var/log/x"]
