# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.
"""The Windows installer holds every Python file to BOTH digests of the lock
(ROADMAP 28.28, "SHA-512 across the board"): pip's --require-hashes accepts a
file matching either digest the lock lists, so install.ps1 downloads first,
runs requirements_lock.py verify, and installs from the verified folder
alone.  The flow was run in PowerShell 7 against PyPI (installs), a lock
whose SHA-512s were altered (refused) and a local wheels folder (installs
offline)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "installer" / "windows" / "install.ps1"
WXS = ROOT / "installer" / "windows" / "sysmanage-agent.wxs"


def _text(path):
    return path.read_text(encoding="utf-8")


def test_the_msi_carries_the_lock_tool():
    wxs = _text(WXS)
    assert 'Source="..\\..\\scripts\\requirements_lock.py"' in wxs
    assert 'Source="..\\..\\requirements-lock.txt"' in wxs


def test_install_downloads_verifies_then_installs_offline():
    text = _text(INSTALL)
    download = text.index(
        '@("-m", "pip", "download", "--require-hashes", "-d", $PinnedDir'
    )
    verify = text.index("& $NewPython -I $LockTool verify $PinnedDir $LockFile")
    install = text.index(
        "& $NewPython -m pip install --require-hashes --no-index --find-links $PinnedDir"
    )
    assert download < verify < install


def test_no_pip_install_reaches_an_index():
    """The only pip install is the offline one from the verified folder."""
    installs = re.findall(r"^\s*&.*-m pip install.*$", _text(INSTALL), re.M)
    assert len(installs) == 1
    for line in installs:
        assert "--no-index --find-links $PinnedDir" in line, line


def test_a_failed_verify_installs_nothing():
    text = _text(INSTALL)
    start = text.index("& $NewPython -I $LockTool verify")
    block = text[start : text.index('Write-Stage "12b"', start)]
    assert "$built = ($LASTEXITCODE -eq 0)" in block
    assert "nothing was installed" in block
    assert "if ($built) {" in text[start : start + 2000]
