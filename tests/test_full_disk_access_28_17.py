# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The agent reports Full Disk Access on a Mac (ROADMAP 28.17): one
read-only open of a file only Full Disk Access may open, never a write."""

import errno
import os
import sys
from unittest.mock import patch

import pytest

from src.sysmanage_agent.core import capabilities
from src.sysmanage_agent.core import full_disk_access as fda


def _opener(errors):
    seen = []

    def opener(path, flags):
        seen.append((path, flags))
        error = errors.get(path)
        if error is not None:
            raise error
        return 7

    opener.seen = seen
    return opener


def test_granted_when_the_protected_file_opens_read_only():
    closed = []
    opener = _opener({})
    assert fda.probe(opener=opener, closer=closed.append) == fda.GRANTED
    assert opener.seen == [(fda.PROBE_PATHS[0], os.O_RDONLY)]
    assert closed == [7]


def test_denied_when_macos_refuses_with_eperm():
    opener = _opener(
        {fda.PROBE_PATHS[0]: PermissionError(errno.EPERM, "Operation not permitted")}
    )
    assert fda.probe(opener=opener, closer=lambda _h: None) == fda.DENIED


def test_eacces_and_other_errors_cannot_tell():
    eacces = _opener(
        {fda.PROBE_PATHS[0]: PermissionError(errno.EACCES, "Permission denied")}
    )
    assert fda.probe(opener=eacces, closer=lambda _h: None) == fda.UNKNOWN
    other = _opener({fda.PROBE_PATHS[0]: OSError(errno.EIO, "io")})
    assert fda.probe(opener=other, closer=lambda _h: None) == fda.UNKNOWN


def test_the_next_file_is_tried_when_one_is_missing():
    opener = _opener({fda.PROBE_PATHS[0]: FileNotFoundError()})
    assert fda.probe(opener=opener, closer=lambda _h: None) == fda.GRANTED
    assert [p for p, _ in opener.seen] == list(fda.PROBE_PATHS)
    none = _opener({p: FileNotFoundError() for p in fda.PROBE_PATHS})
    assert fda.probe(opener=none, closer=lambda _h: None) == fda.UNKNOWN


@pytest.mark.skipif(
    sys.platform == "win32", reason="symlinks need privileges on Windows"
)
def test_the_section_is_macos_only_and_names_the_real_interpreter(tmp_path):
    assert fda.section("Linux") is None
    assert fda.section("Windows") is None
    real = tmp_path / "python3.12"
    real.write_text("")
    link = tmp_path / "python3"
    link.symlink_to(real)
    assert fda.program(str(link)) == str(real)
    out = fda.section("Darwin", prober=lambda: fda.DENIED)
    assert out["state"] == fda.DENIED and out["program"].startswith("/")


def test_the_capability_report_carries_it_on_a_mac():
    handlers = {"get_system_info": object()}
    with patch.object(capabilities, "_fact_coverage", return_value={}), patch.object(
        fda, "section", return_value={"state": "denied", "program": "/p"}
    ):
        report = capabilities.build_capability_report(handlers)
    assert report["full_disk_access"] == {"state": "denied", "program": "/p"}
    with patch.object(capabilities, "_fact_coverage", return_value={}), patch.object(
        fda, "section", return_value=None
    ):
        assert "full_disk_access" not in capabilities.build_capability_report(handlers)
    with patch.object(capabilities, "_fact_coverage", return_value={}), patch.object(
        fda, "section", side_effect=RuntimeError("x")
    ):
        assert "full_disk_access" not in capabilities.build_capability_report(handlers)


def test_the_notes_steps_name_the_real_interpreter(monkeypatch):
    """System Settings lists, and TCC grants, the file behind the venv's
    link: the signed python3.12 since 3.16.1.71 (macbookair's TCC.db row is
    /opt/sysmanage-agent/python/bin/python3.12)."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.cloud_backup import notes

    real = "/opt/sysmanage-agent/python/bin/python3.12"
    monkeypatch.setattr(
        fda.os.path,
        "realpath",
        lambda path: real if path == notes.AGENT_PYTHON else path,
    )
    text = notes.full_disk_access()
    assert real in text and notes.AGENT_PYTHON not in text
