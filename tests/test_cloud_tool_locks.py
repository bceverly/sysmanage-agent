# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The cloud backup tools' venvs install from hash locks (ROADMAP 28.28).

icloudpd (where its executable is not offered), vdirsyncer, pyicloud and the
Notes parser are installed on a storage host into venvs of their own.  Their
dependencies come from PyPI, so each venv installs from a lock that names
every file's SHA-256, with pip's --require-hashes.
"""

import hashlib
import sys
from pathlib import Path

import pytest

from src.sysmanage_agent.cloud_backup import kind_tools, tool

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import cloud_tool_locks  # noqa: E402  pylint: disable=wrong-import-position


def test_every_lock_matches_its_pins():
    assert cloud_tool_locks.problems() == []


def test_a_changed_pin_without_a_new_lock_is_caught(monkeypatch):
    pins = tuple(
        "requests==2.0.0" if pin.startswith("requests==") else pin
        for pin in tool.ICLOUDPD_PINS
    )
    monkeypatch.setattr(tool, "ICLOUDPD_PINS", pins)
    found = cloud_tool_locks.problems()
    assert any("other pins than tool.py ICLOUDPD_PINS" in p for p in found)
    assert any("does not pin requests==2.0.0" in p for p in found)


def test_every_venv_tool_has_a_lock():
    for name in kind_tools._VENVS:  # pylint: disable=protected-access
        assert (Path(tool.LOCK_DIR) / f"{name}.txt").is_file(), name
    assert (Path(tool.LOCK_DIR) / "icloudpd.txt").is_file()


def test_the_requirements_name_the_wheel_by_its_digest():
    digest = hashlib.sha256(b"x").hexdigest()
    text = tool.hashed_requirements("pyicloud", "/s/pyicloud.whl", digest).decode()
    assert text.endswith(f"\n/s/pyicloud.whl --hash=sha256:{digest}\n")
    for pin in kind_tools.PYICLOUD_PINS:
        project = pin.partition("==")[0].lower().replace("_", "-").replace(".", "-")
        assert any(
            line.lower().replace("_", "-").replace(".", "-").startswith(project + "==")
            for line in text.splitlines()
        ), pin


def test_a_missing_lock_refuses_the_install(monkeypatch, tmp_path):
    monkeypatch.setattr(tool, "LOCK_DIR", str(tmp_path))
    with pytest.raises(tool.ToolError) as caught:
        tool.hashed_requirements("pyicloud", "/s/w.whl", "0" * 64)
    assert caught.value.reason == "install_failed"


def test_the_kind_tools_install_requires_hashes(tmp_path):
    body = b"wheel"
    calls = []
    texts = []

    def run(argv, _timeout):
        calls.append(argv)
        if "--require-hashes" in argv:
            with open(argv[argv.index("-r") + 1], encoding="utf-8") as handle:
                texts.append(handle.read())
        return 0, ""

    name = kind_tools.VDIRSYNCER
    version, (wheel_name, _digest), _pins, _exe = kind_tools._VENVS[
        name
    ]  # pylint: disable=protected-access
    digest = hashlib.sha256(body).hexdigest()
    original = kind_tools._VENVS[name]  # pylint: disable=protected-access
    kind_tools._VENVS[name] = (  # pylint: disable=protected-access
        version, (wheel_name, digest), original[2], original[3]
    )  # fmt: skip
    try:
        kind_tools.install_venv(
            str(tmp_path), name, run, get=lambda _u, _l: body,
            which=lambda n: "/usr/bin/" + n, system="Linux",
        )  # fmt: skip
    finally:
        kind_tools._VENVS[name] = original  # pylint: disable=protected-access
    pip = calls[1]
    assert "--require-hashes" in pip and "--constraint" not in pip
    assert len(texts) == 1
    text = texts[0]
    assert (
        text.strip().splitlines()[-1].endswith(f"{wheel_name} --hash=sha256:{digest}")
    )
    assert "aiohttp==3.14.5" in text
