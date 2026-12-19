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


def test_a_resume_refuses_an_impossible_part_count(monkeypatch):
    from src.sysmanage_agent.offsite_cloud import (
        upload as up,
    )  # pylint: disable=import-outside-toplevel

    upload = up.Upload.__new__(up.Upload)
    upload.job = {"part_bytes": 16 << 20}
    monkeypatch.setattr(up, "MAX_PARTS", 2)
    part = {"plain_bytes": 1, "plain_sha256": "0" * 64}
    with pytest.raises(up.ZfsError, match="part count"):
        upload._skip_done(
            None, {"parts": [part] * 3}
        )  # pylint: disable=protected-access
    with pytest.raises(up.ZfsError, match="part count"):
        upload._skip_done(
            None, {"parts": "not a list"}
        )  # pylint: disable=protected-access


def test_run_files_are_only_the_known_ones_and_never_symlinks(tmp_path):
    directory = _run_dir(tmp_path)
    with pytest.raises(runfiles.RunDirError):
        runfiles.write_json(os.path.join(directory, "other.json"), {})
    outside = tmp_path / "outside.json"
    outside.write_text('{"x": 1}', encoding="utf-8")
    os.symlink(outside, os.path.join(directory, runfiles.STATE))
    assert runfiles.read_json(os.path.join(directory, runfiles.STATE)) is None
    with pytest.raises(runfiles.RunDirError):
        runfiles.write_json(os.path.join(directory, runfiles.STATE), {"y": 2})
    assert outside.read_text(encoding="utf-8") == '{"x": 1}'
    runfiles.write_json(os.path.join(directory, runfiles.JOB), {"a": 1})
    assert runfiles.read_json(os.path.join(directory, runfiles.JOB)) == {"a": 1}


def test_the_lock_cannot_be_a_symlink_out(tmp_path):
    directory = _run_dir(tmp_path)
    os.symlink(tmp_path / "elsewhere", os.path.join(directory, runfiles.LOCK))
    with pytest.raises(runfiles.RunDirError):
        with runfiles.take_lock(directory):
            pass  # never reached: the symlink is refused first


def test_dataset_sizes_are_read_from_zfs_list():
    from src.sysmanage_agent.offsite_cloud import (
        datasets as ds,
    )  # pylint: disable=import-outside-toplevel

    listing = (
        "zfs-pool/backups/restate\t1170000000000\t1000\t/srv/backups/restate\n"
        "zfs-pool/gdr\t4800000000000\t5000000000000\t/zfs-pool/gdr\n"
        "bad line\n"
        "zfs-pool/x\tnot-a-number\t1\t/x\n"
    )
    found = ds.sizes(listing)
    assert [d["name"] for d in found] == ["zfs-pool/backups/restate", "zfs-pool/gdr"]
    assert found[1]["send_bytes"] == 5_000_000_000_000
    assert ds.list_sizes()[:2] == ["zfs", "list"] and "-p" in ds.list_sizes()


def test_a_check_carries_the_dataset_sizes(monkeypatch):
    import asyncio  # pylint: disable=import-outside-toplevel
    from unittest.mock import (  # pylint: disable=import-outside-toplevel
        AsyncMock,
        MagicMock,
    )

    agent = MagicMock()
    agent.create_message = lambda kind, data: {"type": kind, "data": data}
    agent.send_message = AsyncMock(return_value=True)
    operations = ops.OffsiteCloudOperations(agent, "/nonexistent")
    monkeypatch.setattr(ops.runner, "decode_key", lambda k: b"k")
    monkeypatch.setattr(ops.runner, "client_for", lambda job, secrets: None)
    monkeypatch.setattr(ops.runner, "check", lambda job, key, client: {"status": "ok"})
    monkeypatch.setattr(ops, "_dataset_sizes", lambda: [{"name": "zfs-pool/gdr"}])
    job = {"run_id": str(uuid.uuid4()), "copy_id": str(uuid.uuid4())}
    asyncio.run(
        operations._check(job, {"key": "x"})
    )  # pylint: disable=protected-access
    sent = agent.send_message.call_args.args[0]["data"]
    assert sent["host_datasets"] == [{"name": "zfs-pool/gdr"}]
