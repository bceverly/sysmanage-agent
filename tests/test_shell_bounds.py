# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Shell command bounds on a real child process (ROADMAP 28.2)."""

import asyncio
import sys

import pytest

from src.sysmanage_agent.operations import shell_bounds


@pytest.mark.asyncio
async def test_a_real_child_is_read_to_the_end_and_capped():
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; sys.stdout.write('x' * 200000); sys.stderr.write('e')",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err, cut = await shell_bounds.communicate_capped(process, 1000)
    assert out == b"x" * 1000
    assert err == b"e"
    assert cut is True
    assert process.returncode == 0


@pytest.mark.parametrize(
    "value,expected",
    [(None, 300), (5, 5.0), ("30", 30.0), (86400, 86400.0), (86401, None)],
)
def test_timeout_seconds(value, expected):
    assert shell_bounds.timeout_seconds(value) == expected
