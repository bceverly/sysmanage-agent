# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The OpenBSD rc script brings the agent database to its new home.

t480, 3.16.0.4 -> 3.16.0.17 (2026-12-13): older packages lost
SYSMANAGE_DB_PATH, so the agent kept its database in /root; the new one
started on an empty database at /var/db/sysmanage-agent, lost the host's
token, and every report was refused.  These run the block itself, cut from
the rc script, against temporary paths.
"""

import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

import pytest

RC = Path(__file__).resolve().parents[1] / "installer/openbsd/files/sysmanage_agent.rc"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("sh"), reason="runs a shell script"
)


def _block():
    text = RC.read_text(encoding="utf-8")
    start = text.index("\tif [ ! -e ${SYSMANAGE_DB_PATH} ]; then")
    end = text.index("\n\tfi\n", text.index("\t\tdone\n", start)) + len("\n\tfi\n")
    return text[start:end]


def _run(tmp_path, olds=(), new=None):
    var_lib = tmp_path / "var-lib/agent.db"
    root = tmp_path / "root/agent.db"
    target = tmp_path / "var-db/agent.db"
    for path in (var_lib, root, target):
        path.parent.mkdir(parents=True, exist_ok=True)
    for name, content in olds:
        {"var_lib": var_lib, "root": root}[name].write_text(content, encoding="utf-8")
    if new is not None:
        target.write_text(new, encoding="utf-8")
    block = (
        _block()
        .replace("/var/lib/sysmanage-agent/agent.db", str(var_lib))
        .replace("/root/agent.db", str(root))
    )
    subprocess.run(  # nosec B603
        [shutil.which("sh"), "-c", f'SYSMANAGE_DB_PATH="{target}"\n{block}'],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return var_lib, root, target


def test_the_database_in_root_is_moved(tmp_path):
    _, root, target = _run(tmp_path, olds=[("root", "token")])
    assert target.read_text(encoding="utf-8") == "token"
    assert not root.exists()


def test_var_lib_wins_over_root(tmp_path):
    var_lib, root, target = _run(
        tmp_path, olds=[("var_lib", "var-lib"), ("root", "root")]
    )
    assert target.read_text(encoding="utf-8") == "var-lib"
    assert not var_lib.exists() and root.exists()


def test_an_existing_database_is_never_replaced(tmp_path):
    _, root, target = _run(tmp_path, olds=[("root", "old")], new="current")
    assert target.read_text(encoding="utf-8") == "current"
    assert root.read_text(encoding="utf-8") == "old"


def test_an_empty_old_file_is_left_alone(tmp_path):
    _, root, target = _run(tmp_path, olds=[("root", "")])
    assert not target.exists() and root.exists()
