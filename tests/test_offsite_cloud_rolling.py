# Copyright (c) 2024-2027 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""The cloud copy covers the storage host's data pools, sends compressed and
rolls its fulls over the nights (2026-12-20).

What must hold:
  * with ``data_pools`` every dataset and volume of every pool but the one
    ``/`` is on is sent, ``legacy``/``none`` mountpoints included, and an
    exclusion still leaves one out;
  * new streams are ``zfs send -c``; a stream begun uncompressed resumes
    uncompressed (a resume proves the bytes it skips);
  * planned runs: incrementals always go; a dataset with no base waits
    unless granted a full; no full starts after the window, and one still
    going there is paused, kept in state.json and resumed next night next
    to that night's incrementals, its snapshot never pruned meanwhile;
  * the yearly fulls keep the yearly retention, per dataset.
"""

# pylint: disable=protected-access,redefined-outer-name
import datetime
import uuid

from src.sysmanage_agent.offsite_cloud import bandwidth
from src.sysmanage_agent.offsite_cloud import datasets as ds
from src.sysmanage_agent.offsite_cloud import job as jobs
from src.sysmanage_agent.offsite_cloud import runfiles
from src.sysmanage_agent.offsite_cloud.upload import Upload

from tests.test_offsite_cloud_runs import KEY, MIB, NOW, FakeS3, FakeZfs

COPY = "11111111-2222-3333-4444-555555555555"


class Clock:
    """Time that moves an hour with every part uploaded."""

    def __init__(self, start=NOW):
        self.moment = start

    def __call__(self):
        return self.moment


class TickingS3(FakeS3):
    def __init__(self, clock, step=datetime.timedelta(hours=1)):
        super().__init__()
        self.clock = clock
        self.step = step

    def put_file(self, *args, **kwargs):
        super().put_file(*args, **kwargs)
        self.clock.moment += self.step


def _zfs():
    zfs = FakeZfs()
    zfs.filesystems.update({
        "zfs-pool": "/zfs-pool", "zfs-pool/gdr": "/zfs-pool/gdr",
        "zfs-pool/yam-hist": "legacy", "zfs-pool/vm": "-",
    })  # fmt: skip
    return zfs


def _run(tmp_path, zfs, client, clock, **over):
    job = jobs.validate(dict({
        "action": "upload", "run_id": str(uuid.uuid4()), "copy_id": COPY,
        "bucket": "acme-offsite", "region": "us-east-2", "prefix": "nas",
        "storage_path": "/srv/backups", "part_bytes": 16 * MIB,
        "retention": {"full_days": 210, "incremental_days": 180, "yearly_days": 2585},
    }, **over))  # fmt: skip
    directory = runfiles.ensure(str(tmp_path / "copy"))
    return Upload(job, KEY, directory, zfs, client, now=clock).run()


# --- which datasets ---------------------------------------------------------------


def test_data_pools_are_every_pool_but_the_root_one():
    found = {"zroot": "/zroot", "zroot/ROOT/default": "/", "zroot/usr/home": "/usr/home",
             "tank": "/tank", "tank/data": "legacy", "bpool": "/boot"}  # fmt: skip
    assert ds.root_pool(found) == "zroot"
    assert ds.data_pools(found) == ["bpool", "tank"]
    # the OS on ext4 (nas): every pool is a data pool
    assert ds.data_pools({"zfs-pool": "/zfs-pool", "tank": "none"}) == [
        "tank",
        "zfs-pool",
    ]


def test_chosen_takes_the_data_pools_minus_exclusions():
    found = {"zroot/ROOT/default": "/", "zroot/srv": "/srv/backups",
             "zroot/srv/web": "/srv/backups/web", "tank": "/tank",
             "tank/gdr": "/tank/gdr", "tank/hist": "legacy", "tank/vm": "-"}  # fmt: skip
    picked = ds.chosen(found, "zroot/srv", ["tank/gdr"], [], ds.data_pools(found))
    assert picked == ["tank", "tank/hist", "tank/vm", "zroot/srv", "zroot/srv/web"]
    # without data pools: the storage dataset only, as before
    assert ds.chosen(found, "zroot/srv", [], []) == ["zroot/srv", "zroot/srv/web"]


def test_sizes_say_pool_type_compressed_size_and_data_pool():
    listing = ("zroot/ROOT/default\t10\t20\t9\t/\tfilesystem\n"
               "tank/vm\t5\t8\t4\t-\tvolume\n"
               "tank/old\t1\t2\t/tank/old\n")  # fmt: skip
    rows = {r["name"]: r for r in ds.sizes(listing)}
    assert (
        rows["tank/vm"]["type"] == "volume" and rows["tank/vm"]["compressed_bytes"] == 4
    )
    assert rows["tank/vm"]["data_pool"] is True and rows["tank/vm"]["pool"] == "tank"
    assert rows["zroot/ROOT/default"]["data_pool"] is False
    assert "compressed_bytes" not in rows["tank/old"]  # an older agent's four fields
    assert "volume" in ds.list_sizes()[ds.list_sizes().index("-t") + 1]


def test_sends_are_compressed_never_large_block():
    snap = "sysmanage-offsite-20261220T020000Z"
    assert ds.send("tank/a", snap, compressed=True) == [
        "zfs",
        "send",
        "-c",
        f"tank/a@{snap}",
    ]
    assert "-L" not in ds.send("tank/a", snap, snap, compressed=True)


def test_an_unplanned_run_with_data_pools_sends_them_compressed(tmp_path):
    zfs, client, clock = _zfs(), FakeS3(), Clock()
    result = _run(
        tmp_path, zfs, client, clock, data_pools=True, exclude=["zfs-pool/gdr"]
    )
    assert result["status"] == "ok", result
    sent = sorted(s["dataset"] for s in result["streams"])
    # tank holds the storage path and is a data pool too: tank itself goes
    assert sent == ["tank", "tank/backups", "tank/backups/web-1a2b3c4d", "zfs-pool",
                    "zfs-pool/vm", "zfs-pool/yam-hist"]  # fmt: skip
    assert all(s["compressed"] for s in result["streams"])
    assert zfs.sent_flags == ["-c"]


def test_a_stream_begun_uncompressed_resumes_uncompressed(tmp_path):
    zfs, client, clock = FakeZfs(), FakeS3(fail_after=1), Clock()
    _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d")
    path = str(tmp_path / "copy" / runfiles.STATE)
    state = runfiles.read_json(path)
    entry = state["fulls"]["tank/backups/web-1a2b3c4d"]
    entry["compressed"] = False  # as an older agent began it
    runfiles.write_json(path, state)
    client.fail_after = None
    result = _run(
        tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d"
    )
    assert result["status"] == "ok" and zfs.sent_flags == []
    assert result["streams"][0]["compressed"] is False


# --- planned runs: rolling fulls ------------------------------------------------------


def test_planned_without_a_grant_a_new_dataset_waits(tmp_path):
    zfs, client, clock = FakeZfs(), FakeS3(), Clock()
    result = _run(tmp_path, zfs, client, clock, planned=True,
                  fulls=["tank/backups/web-1a2b3c4d"], full_window_minutes=600)  # fmt: skip
    assert [s["dataset"] for s in result["streams"]] == ["tank/backups/web-1a2b3c4d"]
    assert result["failed_datasets"] == [] and result["status"] == "ok"
    assert "tank/backups" not in zfs.snapshots  # never snapshotted while it waits


def test_no_full_starts_after_the_window(tmp_path):
    zfs, client, clock = FakeZfs(), FakeS3(), Clock()
    result = _run(tmp_path, zfs, client, clock, planned=True, full_window_minutes=0,
                  fulls=["tank/backups", "tank/backups/web-1a2b3c4d"])  # fmt: skip
    assert result["streams"] == [] and result["status"] == "ok"
    assert result["fulls_waiting"] == ["tank/backups", "tank/backups/web-1a2b3c4d"]


def test_a_full_paused_at_the_window_goes_on_next_night(tmp_path):
    web = "tank/backups/web-1a2b3c4d"
    zfs, clock = FakeZfs(), Clock()
    client = TickingS3(clock)
    first = _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d",
                 planned=True, fulls=[web], full_window_minutes=90)  # fmt: skip
    # parts at 02:00 and 03:00 went; at 04:00 the 90-minute window is over
    assert first["status"] == "ok" and first["streams"] == []
    assert first["fulls_in_progress"][0]["dataset"] == web
    assert first["fulls_in_progress"][0]["parts"] == 2
    going = [r for r in first["host_datasets"] if r.get("full_in_progress")]
    assert [r["name"] for r in going] == [web]
    full_snap = first["fulls_in_progress"][0]["snapshot"]
    state = runfiles.read_json(str(tmp_path / "copy" / runfiles.STATE))
    assert list(state["fulls"]) == [web] and state["format"] == 2

    clock.moment = NOW + datetime.timedelta(days=1)
    client.step = datetime.timedelta(minutes=1)
    second = _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d",
                  planned=True, fulls=[], full_window_minutes=600)  # fmt: skip
    assert second["status"] == "ok", second
    stream = second["streams"][0]
    assert stream["kind"] == "full" and stream["snapshot"] == full_snap
    assert len(stream["parts"]) == 3 and second["fulls_in_progress"] == []
    assert not (tmp_path / "copy" / runfiles.STATE).exists()


def test_a_paused_fulls_snapshot_survives_the_nights_incrementals(tmp_path):
    web = "tank/backups/web-1a2b3c4d"
    zfs, clock = FakeZfs(), Clock()
    client = FakeS3()
    base_run = _run(
        tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d"
    )
    base = base_run["snapshot"]
    clock.moment = NOW + datetime.timedelta(days=20)
    ticking = TickingS3(clock)
    ticking.objects = client.objects
    night = _run(tmp_path, zfs, ticking, clock, storage_path="/srv/backups/web-1a2b3c4d",
                 planned=True, bases={web: base}, fulls=[web],
                 full_window_minutes=270)  # fmt: skip
    # the incremental's 3 parts take three hours, the full gets two before 06:30
    kinds = [s["kind"] for s in night["streams"]]
    assert kinds == ["incremental"]  # the full of the same snapshot is paused
    full_snap = night["fulls_in_progress"][0]["snapshot"]
    assert full_snap == night["snapshot"]
    clock.moment += datetime.timedelta(days=1)
    ticking.step = datetime.timedelta(minutes=1)
    later = _run(tmp_path, zfs, ticking, clock, storage_path="/srv/backups/web-1a2b3c4d",
                 planned=True, bases={web: night["snapshot"]}, fulls=[],
                 full_window_minutes=600)  # fmt: skip
    assert [s["kind"] for s in later["streams"]] == ["incremental", "full"]
    assert later["streams"][1]["snapshot"] == full_snap
    assert later["snapshot"] in zfs.snapshots[web]


def test_a_rotated_key_does_not_resume_a_paused_full(tmp_path):
    web = "tank/backups/web-1a2b3c4d"
    zfs, clock = FakeZfs(), Clock()
    client = TickingS3(clock)
    _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d",
         planned=True, fulls=[web], full_window_minutes=90)  # fmt: skip
    path = str(tmp_path / "copy" / runfiles.STATE)
    state = runfiles.read_json(path)
    state["fulls"][web]["key_id"] = "0" * 16
    runfiles.write_json(path, state)
    clock.moment += datetime.timedelta(days=1)
    client.step = datetime.timedelta(minutes=1)
    result = _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d",
                  planned=True, fulls=[web], full_window_minutes=600)  # fmt: skip
    stream = result["streams"][0]
    assert stream["stream_id"] != state["fulls"][web]["stream_id"]
    assert [p["index"] for p in stream["parts"]] == [0, 1, 2]


def test_yearly_fulls_keep_the_yearly_retention_per_dataset(tmp_path):
    zfs, client, clock = FakeZfs(), FakeS3(), Clock()
    result = _run(tmp_path, zfs, client, clock, yearly=["tank/backups"])
    days = {s["dataset"]: s["retention_days"] for s in result["streams"]}
    assert days == {"tank/backups": 2585, "tank/backups/web-1a2b3c4d": 210}


def test_the_job_checks_the_rolling_fields():
    base = {"action": "upload", "run_id": str(uuid.uuid4()), "copy_id": COPY,
            "bucket": "acme-offsite", "storage_path": "/srv/backups",
            "retention": {"full_days": 210, "incremental_days": 180}}  # fmt: skip
    job = jobs.validate(base)
    assert job["planned"] is False and job["full_window_minutes"] is None
    for bad in ({"fulls": ["-rf"]}, {"full_window_minutes": -1},
                {"full_window_minutes": 10**6}, {"yearly": "tank"}):  # fmt: skip
        try:
            jobs.validate(dict(base, **bad))
        except jobs.JobError:
            continue
        raise AssertionError(bad)


def test_the_window_ends_where_business_hours_begin():
    schedule = bandwidth.validate({"rules": [{"days": [0, 1, 2, 3, 4], "start": "08:00",
                                              "end": "18:00", "kbps": 20000}]})  # fmt: skip
    monday_night = datetime.datetime(2026, 12, 21, 21, 0)
    assert bandwidth.window_end(schedule, monday_night, 22 * 60) == datetime.datetime(
        2026, 12, 22, 8, 0
    )
    friday_night = datetime.datetime(2026, 12, 25, 21, 0)  # no cap on Saturday
    assert bandwidth.window_end(schedule, friday_night, 22 * 60) == datetime.datetime(
        2026, 12, 26, 19, 0
    )
    # starting inside the cap: the window is the most it may be
    at_noon = datetime.datetime(2026, 12, 21, 12, 0)
    assert bandwidth.window_end(schedule, at_noon, 60) == at_noon + datetime.timedelta(
        hours=1
    )


def test_a_granted_full_of_a_dataset_with_a_base_goes_beside_its_incremental(
    tmp_path,
):
    """After a post-quantum rekey the server grants the repository's dataset a
    new full first (server backup_rekey_offsite): that night sends its
    incremental AND a full of the same snapshot, a chain with no older
    wrapping in it."""
    web = "tank/backups/web-1a2b3c4d"
    zfs, client, clock = FakeZfs(), FakeS3(), Clock()
    base = _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d")
    clock.moment = NOW + datetime.timedelta(days=1)
    night = _run(tmp_path, zfs, client, clock, storage_path="/srv/backups/web-1a2b3c4d",
                 planned=True, bases={web: base["snapshot"]}, fulls=[web],
                 full_window_minutes=600)  # fmt: skip
    assert night["status"] == "ok", night
    kinds = sorted((s["kind"], s["snapshot"]) for s in night["streams"])
    assert kinds == [("full", night["snapshot"]), ("incremental", night["snapshot"])]
    assert night["fulls_in_progress"] == []
