# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The NetBSD package is one pkg_add accepts and that works once installed.

3.15.0.23's was refused ("misordered package"), declared five fewer
dependencies than the agent imports, shipped no sudoers file, and its
+INSTALL never ran a step (it read $STAGE; pkg_add passes the stage as $2)."""

import importlib.util
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "make_package", REPO / "installer" / "netbsd" / "make_package.py"
)
mp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mp)


def _build(tmp_path):
    target = mp.build("9.9.9.9", tmp_path)
    with tarfile.open(target) as tar:
        names = tar.getnames()
        plist = tar.extractfile("+CONTENTS").read().decode().splitlines()
    return names, plist


def test_metadata_comes_first_and_files_follow_the_plist(tmp_path):
    names, plist = _build(tmp_path)
    assert names[:5] == list(mp.METADATA)
    files = [line for line in plist if not line.startswith("@")]
    assert names[5:] == files


def test_plist_header(tmp_path):
    _names, plist = _build(tmp_path)
    assert plist[0] == "@name sysmanage-agent-9.9.9.9"
    cwd = plist.index("@cwd /usr/pkg")
    assert all(line.startswith("@pkgdep ") for line in plist[1:cwd])
    deps = {line.split()[1].split(">=")[0] for line in plist[1:cwd]}
    for needed in (
        "py312-psutil",
        "py312-bcrypt",
        "py312-aiofiles",
        "py312-defusedxml",
    ):
        assert needed in deps


def test_every_module_and_the_sudoers_ship(tmp_path):
    _names, plist = _build(tmp_path)
    listed = set(plist)
    for path in (REPO / "src").rglob("*.py"):
        if "__pycache__" not in path.parts:
            assert f"lib/sysmanage-agent/{path.relative_to(REPO).as_posix()}" in listed
    assert "share/examples/sudoers.d/sysmanage-agent" in listed
    assert "share/examples/rc.d/sysmanage_agent" in listed


def test_wrapper_puts_pkgsrc_on_the_path():
    # rc's base PATH has no /usr/pkg/bin, where sudo lives (2026-11-30).
    script = (REPO / "installer" / "netbsd" / "sysmanage-agent-wrapper.sh").read_text(
        encoding="utf-8"
    )
    assert ":/usr/pkg/bin" in script and "export PATH=" in script


def test_install_script_reads_the_stage_argument():
    script = (REPO / "installer" / "netbsd" / "+INSTALL").read_text(encoding="utf-8")
    assert "STAGE=${STAGE:-$2}" in script
    assert "sudoers.d" in script
