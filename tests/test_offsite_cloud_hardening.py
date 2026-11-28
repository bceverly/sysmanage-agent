# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Inputs the detached off-site run takes from outside are checked.

* its run directory, from the command line, is a copy's own
  ``.../offsite-cloud/<uuid>`` and nothing else;
* a resume never reads past one part, whatever the state file says;
* a log line carries a run id, never a file's raw text.
"""

import os
import uuid

import pytest

from src.sysmanage_agent.offsite_cloud import operations as ops
from src.sysmanage_agent.offsite_cloud import runfiles, runner


def _run_dir(tmp_path):
    return runfiles.ensure(runfiles.run_dir(str(tmp_path), str(uuid.uuid4())))


def test_a_copys_run_directory_is_accepted(tmp_path):
    directory = _run_dir(tmp_path)
    assert runfiles.checked_run_dir(directory) == os.path.realpath(directory)


@pytest.mark.parametrize("bad", ["/etc", "/tmp/offsite-cloud/not-a-uuid"])
def test_anything_else_is_refused(bad):
    with pytest.raises(runfiles.RunDirError):
        runfiles.checked_run_dir(bad)


def test_a_traversal_out_of_the_run_directory_is_refused(tmp_path):
    directory = _run_dir(tmp_path)
    with pytest.raises(runfiles.RunDirError):
        runfiles.checked_run_dir(os.path.join(directory, "..", "..", ".."))


def test_the_runner_refuses_a_directory_that_is_not_a_run_directory(tmp_path, capsys):
    assert runner.main([str(tmp_path), "/sbin/zfs"]) == 2
    assert "not a run directory" in capsys.readouterr().err


def test_a_log_line_gets_a_run_id_or_unknown():
    run_id = str(uuid.uuid4())
    assert (
        ops._run_label({"run_id": run_id}) == run_id
    )  # pylint: disable=protected-access
    assert (
        ops._run_label({"run_id": "x\nFAKE LOG LINE"}) == "unknown"
    )  # pylint: disable=protected-access


def test_a_resume_never_reads_past_one_part():
    from src.sysmanage_agent.offsite_cloud.upload import (  # pylint: disable=import-outside-toplevel
        Upload,
        ZfsError,
    )

    upload = Upload.__new__(Upload)
    upload.job = {"part_bytes": 16 << 20}
    entry = {"parts": [{"plain_bytes": 10**15, "plain_sha256": "0" * 64}]}
    with pytest.raises(ZfsError):
        upload._skip_done(None, entry)  # pylint: disable=protected-access
