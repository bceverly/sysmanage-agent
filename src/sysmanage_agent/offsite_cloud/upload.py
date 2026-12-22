# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""One off-site upload, run detached on the storage host (server ROADMAP 27.3).

1. Take one snapshot of every chosen dataset at once (``zfs snapshot`` with
   them all: one consistent moment), named for the copy alone.
2. Per dataset: ``zfs send`` -- incremental from the base the server named
   when that snapshot is still here, else a full -- cut into parts of
   ``part_bytes``, each encrypted (``crypto``) into a spool file and uploaded
   with its storage class and Object Lock retention.  The parts done are
   written to ``state.json`` as they land.
3. Its manifest -- what the stream is, what it builds on, every part's key,
   size and SHA-256 -- encrypted to S3 Standard.
4. The dataset's older copy snapshots go, keeping the new one and its base.

Rolling fulls (servers from 2026-12-20 on, ``planned``): incrementals go
first and are always sent; then the fulls the server granted, in its order,
none started after the night's window (``full_window_minutes``, cut short by
business-hours caps).  A full still going at the window's end is PAUSED:
``state.json`` keeps it, and the next run sends its next part on, next to
that night's incrementals.  A dataset the server did not grant a full and
that has no base waits for its turn.  So no night's upload runs on into the
day, and a multi-terabyte first copy takes several nights instead of a
single upload that holds the copy for a week.

A full that was interrupted (the network, the host restarting) RESUMES the
same way: the next run sends its snapshot again and skips the parts already
in the bucket -- checking that what it skips is byte-for-byte what it
uploaded -- instead of starting over.  An interrupted incremental is simply
sent again from its base.  A ``zfs send`` that fails drops that stream (its
parts expire with the bucket's lifecycle rule) and the dataset is tried
again by the next run.
"""

import base64
import datetime
import hashlib
import json
import os
import subprocess  # nosec B404  # fixed zfs argv, no shell
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.sysmanage_agent.core import root_files
from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.offsite_cloud import bandwidth
from src.sysmanage_agent.offsite_cloud import crypto
from src.sysmanage_agent.offsite_cloud import datasets as ds
from src.sysmanage_agent.offsite_cloud import runfiles
from src.sysmanage_agent.offsite_cloud import s3

FORMAT = "sysmanage-offsite-manifest"
# A stream's parts are named with six digits (``000000``..``999999``).
MAX_PARTS = 1_000_000
OK, PARTIAL, FAILED, INTERRUPTED = "ok", "partial", "failed", "interrupted"
# state.json written by this agent; an older run's file is not resumed.
STATE_FORMAT = 2


class ZfsError(RuntimeError):
    """A zfs command that failed."""


class Paused(Exception):
    """A full stopped at the end of the night's window; it goes on next run."""


class Zfs:
    """zfs through ``sudo -n`` (the agent's account), or directly as root."""

    def __init__(self, path: str = "zfs", sudo: bool = True):
        self.path = path
        self.sudo = sudo

    def _argv(self, argv: List[str]) -> List[str]:
        argv = [self.path] + list(argv[1:])
        return elevate(argv) if self.sudo else argv

    def run(self, argv: List[str], privileged: bool = True) -> str:
        full = self._argv(argv) if privileged else [self.path] + list(argv[1:])
        done = subprocess.run(  # nosec B603  # argv from datasets.py
            full, capture_output=True, text=True, check=False, cwd="/", timeout=600
        )
        if done.returncode != 0:
            raise ZfsError(
                f"{' '.join(argv[:2])}: {(done.stderr or '').strip() or done.returncode}"
            )
        return done.stdout or ""

    def destroy(self, dataset: str, snapshot: str) -> None:
        """One of the copy's own older snapshots: through the root helper
        where the account elevates (no ``zfs destroy`` through sudo since
        28.24); it never removes one of a dataset's two newest."""
        if self.sudo and root_files.use_helper():
            error = root_files.offsite_prune(dataset, snapshot)
            if error:
                raise ZfsError(f"zfs destroy {dataset}@{snapshot}: {error}")
            return
        self.run(ds.destroy(dataset, snapshot))

    def stream(self, argv: List[str]) -> subprocess.Popen:
        return subprocess.Popen(  # nosec B603  # argv from datasets.py
            self._argv(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/"
        )

    def stream_in(self, argv: List[str]) -> subprocess.Popen:
        """A command that reads a stream (``zfs receive``)."""
        return subprocess.Popen(  # nosec B603  # argv from datasets.py
            self._argv(argv), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, cwd="/",
        )  # fmt: skip


def object_key(*parts: str) -> str:
    return "/".join(p.strip("/") for p in parts if p and p.strip("/"))


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _ordered(*groups) -> List[str]:
    seen: List[str] = []
    for group in groups:
        seen += [name for name in group if name not in seen]
    return seen


class Upload:  # pylint: disable=too-many-instance-attributes
    """One run of the copy for one storage host."""

    # pylint: disable-next=too-many-arguments,too-many-positional-arguments
    def __init__(
        self, job: Dict[str, Any], key: bytes, directory: str, zfs: Zfs,
        client: s3.Client, now: Callable[[], datetime.datetime] = _now,
        throttle: Optional[bandwidth.Throttle] = None,
    ):  # fmt: skip
        self.job = job
        self.key = key
        self.dir = directory
        self.zfs = zfs
        self.client = client
        self.now = now
        self.schedule = bandwidth.validate(job.get("bandwidth"))
        self.throttle = throttle or bandwidth.Throttle(self.schedule)
        self.state: Dict[str, Any] = {}
        self.uploaded = 0
        self.errors: List[str] = []
        self.streams: List[Dict[str, Any]] = []
        self.deadline: Optional[datetime.datetime] = None
        self.paused: List[str] = []
        self.waiting: List[str] = []
        self.failed: set = set()

    # --- state ---------------------------------------------------------------------

    def _save(self) -> None:
        runfiles.write_json(os.path.join(self.dir, runfiles.STATE), self.state)

    def _entries(self):
        for group in ("datasets", "fulls"):
            yield from (self.state.get(group) or {}).items()

    def _status(self, **extra: Any) -> None:
        entries = [entry for _name, entry in self._entries()]
        runfiles.write_json(os.path.join(self.dir, runfiles.STATUS), dict(
            extra, run_id=self.job["run_id"], snapshot=self.state.get("snapshot"),
            datasets_done=sum(1 for e in entries if e.get("done")),
            datasets_total=len(entries),
            bytes_uploaded=self.uploaded, updated_at=self.now().isoformat(),
        ))  # fmt: skip

    def _carried(
        self, previous: Optional[Dict[str, Any]], chosen: set
    ) -> Dict[str, Any]:
        """Fulls an earlier run started and paused, or was interrupted in:
        same copy, same key, dataset still in the copy, something uploaded."""
        if (not isinstance(previous, dict) or previous.get("format") != STATE_FORMAT
                or previous.get("copy_id") != self.job["copy_id"]):  # fmt: skip
            return {}
        kept: Dict[str, Any] = {}
        for name, entry in (previous.get("fulls") or {}).items():
            if (not isinstance(entry, dict) or entry.get("done") or name not in chosen
                    or entry.get("key_id") != crypto.key_id(self.key)
                    or not entry.get("stream_id") or not entry.get("parts")):  # fmt: skip
                continue
            try:
                ds.valid_snapshot(entry.get("snapshot"))
            except ds.DatasetError:
                continue
            entry.pop("paused", None)
            kept[name] = entry
        return kept

    def _chosen(self, found: Dict[str, str]) -> List[str]:
        root = ds.storage_dataset(found, self.job["storage_path"])
        pools = ds.data_pools(found) if self.job.get("data_pools") else []
        chosen = ds.chosen(found, root, self.job.get("exclude") or [],
                           self.job.get("include") or [], pools)  # fmt: skip
        if not chosen:
            raise ZfsError("no ZFS dataset to copy at the storage path")
        return chosen

    def _have(self, name: str) -> List[str]:
        return ds.offsite_snapshots(
            self.zfs.run(ds.list_snapshots(name), privileged=False), name
        )

    def _split(self, chosen: List[str], carried: Dict[str, Any]):
        """(incrementals {name: base}, new fulls in order).  Planned: a
        dataset with no base and no full granted waits."""
        bases = self.job.get("bases") or {}
        granted = self.job.get("fulls") or []
        planned = bool(self.job.get("planned"))
        incremental: Dict[str, str] = {}
        fulls: List[str] = []
        for name in chosen:
            base = bases.get(name)
            if base and base in self._have(name):
                incremental[name] = base
                if planned and name in granted and name not in carried:
                    fulls.append(name)  # a full of the same snapshot, if time allows
            elif name not in carried and not (
                planned and not base and name not in granted
            ):
                fulls.append(name)  # no chain here, or its base is gone
        order = _ordered([n for n in granted if n in fulls], fulls)
        return incremental, order

    def _begin(self) -> None:
        found = ds.filesystems(self.zfs.run(ds.list_filesystems(), privileged=False))
        chosen = self._chosen(found)
        previous = runfiles.read_json(os.path.join(self.dir, runfiles.STATE))
        carried = self._carried(previous, set(chosen))
        incremental, new_fulls = self._split(chosen, carried)
        planned = bool(self.job.get("planned"))
        # Unplanned (older servers): one atomic snapshot of everything sent
        # (one per pool: ZFS has no snapshot across pools).
        # Planned: a new full of a dataset with no incremental takes its own
        # snapshot when it starts -- it may wait for a later night.
        at_once = sorted(set(incremental) | (set() if planned else set(new_fulls)))
        snapshot = ds.snapshot_name(self.now()) if at_once else None
        for command in ds.snapshot_commands(at_once, snapshot):
            self.zfs.run(command)
        fulls = dict(carried)
        for name in new_fulls:
            fulls[name] = {"kind": "full", "done": False,
                           "snapshot": snapshot if name in at_once else None}  # fmt: skip
        granted = self.job.get("fulls") or []
        self.state = {
            "format": STATE_FORMAT, "copy_id": self.job["copy_id"],
            "run_id": self.job["run_id"], "snapshot": snapshot,
            "datasets": {n: {"kind": "incremental", "base": b, "snapshot": snapshot,
                             "done": False} for n, b in incremental.items()},
            "fulls": fulls,
            "order": _ordered(sorted(carried), [n for n in granted if n in fulls], new_fulls),
        }  # fmt: skip
        window = self.job.get("full_window_minutes")
        if window is not None:
            self.deadline = bandwidth.window_end(
                self.schedule, self.now().astimezone(), int(window)
            )
        self._save()

    # --- one dataset -------------------------------------------------------------

    def _full_days(self, name: str) -> int:
        retention = self.job["retention"]
        if name in (self.job.get("yearly") or []) and retention.get("yearly_days"):
            return int(retention["yearly_days"])
        return int(retention["full_days"])

    def _retain_until(self, days: int) -> Optional[datetime.datetime]:
        return (
            self.now() + datetime.timedelta(days=days)
            if self.job.get("object_lock")
            else None
        )

    def _stream_entry(self, name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
        if not entry.get("stream_id"):
            entry["stream_id"] = str(uuid.uuid4())
            entry["kind"] = "incremental" if entry.get("base") else "full"
            entry["parts"] = []
            entry["started_at"] = self.now().isoformat()
            entry["compressed"] = True
            entry["key_id"] = crypto.key_id(self.key)
            entry["days"] = (
                self._full_days(name) if entry["kind"] == "full"
                else int(self.job["retention"]["incremental_days"])
            )  # fmt: skip
            self._save()
        return entry

    def _skip_done(self, source: crypto.ChunkSource, entry: Dict[str, Any]) -> None:
        """Read past the parts already uploaded, proving they are the same."""
        limit = int(self.job["part_bytes"])
        parts = entry["parts"]
        # Part names have six digits: no stream has more parts than that.
        if not isinstance(parts, list) or len(parts) > MAX_PARTS:
            raise ZfsError("the resume state names an impossible part count")
        for part in parts:
            digest = hashlib.sha256()
            size = int(part["plain_bytes"])
            # The state file says how far to read: never past one part.
            if not 0 < size <= limit:
                raise ZfsError("the resume state names an impossible part size")
            target = source.consumed + size
            while source.consumed < target and not source.exhausted:
                chunk, _ends = source.take()
                digest.update(chunk)
            if digest.hexdigest() != part["plain_sha256"]:
                raise ZfsError("the stream differs from the one being resumed")

    def _send_parts(self, name: str, entry: Dict[str, Any], proc,
                    deadline: Optional[datetime.datetime]) -> bool:  # fmt: skip
        """Upload the stream's parts; True when the window ended first."""
        source = crypto.ChunkSource(proc.stdout.read)
        if entry["parts"]:
            self._skip_done(source, entry)
        days = int(entry["days"])
        spool = runfiles.ensure(os.path.join(self.dir, runfiles.SPOOL))
        while not entry.get("sent"):
            if entry["parts"] and source.exhausted:
                break
            if deadline is not None and self.now() >= deadline:
                return True
            self._one_part(name, entry, source, days, os.path.join(spool, "part"))
            entry["sent"] = source.exhausted
            self._save()
        entry["stream_bytes"] = source.consumed
        return False

    # pylint: disable-next=too-many-arguments,too-many-positional-arguments
    def _one_part(self, name: str, entry: Dict[str, Any], source: crypto.ChunkSource,
                  days: int, spool: str) -> None:  # fmt: skip
        index = len(entry["parts"])
        before = hashlib.sha256()
        start = source.consumed
        wrapped = _HashingSource(source, before)
        with open(spool, "wb") as out:
            os.chmod(spool, 0o600)
            plain, size, digest = crypto.encrypt_part(
                wrapped,
                out,
                self.key,
                entry["stream_id"],
                index,
                int(self.job["part_bytes"]),
            )
        key = object_key(
            self.job.get("prefix", ""), f"d{days}", entry["stream_id"], f"{index:06d}"
        )
        self.client.put_file(
            key, spool, size, digest, self.job.get("storage_class") or "DEEP_ARCHIVE",
            self._retain_until(days),
            wrap=lambda handle: bandwidth.ThrottledReader(handle, self.throttle),
        )  # fmt: skip
        runfiles.remove(spool)
        self.uploaded += size
        entry["parts"].append({"index": index, "key": key, "bytes": size, "sha256": digest,
                               "plain_bytes": plain, "plain_sha256": before.hexdigest(),
                               "offset": start})  # fmt: skip
        self._status(dataset=name, part=index)

    def _manifest(self, name: str, entry: Dict[str, Any]) -> Dict[str, Any]:
        days = int(entry["days"])
        manifest = {
            "format": FORMAT, "version": 1, "copy_id": self.job["copy_id"],
            "run_id": self.job["run_id"], "stream_id": entry["stream_id"],
            "dataset": name, "snapshot": entry["snapshot"],
            "base_snapshot": entry.get("base"), "kind": entry["kind"],
            "created_at": entry["started_at"], "finished_at": self.now().isoformat(),
            "key_id": crypto.key_id(self.key), "retention_days": days,
            "storage_class": self.job.get("storage_class") or "DEEP_ARCHIVE",
            "stream_bytes": entry.get("stream_bytes", 0),
            "compressed": bool(entry.get("compressed")),
            "parts": [{k: p[k] for k in ("index", "key", "bytes", "sha256", "plain_bytes")}
                      for p in entry["parts"]],
        }  # fmt: skip
        blob = crypto.seal_bytes(self.key, entry["stream_id"], crypto.MANIFEST_PART,
                                 json.dumps(manifest, sort_keys=True).encode("utf-8"))  # fmt: skip
        key = object_key(self.job.get("prefix", ""), f"m{days}", self.job["copy_id"],
                         entry["snapshot"], entry["stream_id"])  # fmt: skip
        self.client.put_bytes(key, blob, self._retain_until(days))
        return dict(manifest, manifest_key=key)

    def _ensure_snapshot(self, name: str, entry: Dict[str, Any]) -> None:
        """A planned full of a dataset with no incremental snapshots it when
        it starts (it may have waited nights for its turn)."""
        if entry.get("snapshot"):
            return
        snapshot = ds.snapshot_name(self.now())
        if snapshot not in self._have(name):
            self.zfs.run(ds.take_snapshots([name], snapshot))
        entry["snapshot"] = snapshot
        self._save()

    def _send(self, name: str, entry: Dict[str, Any],
              deadline: Optional[datetime.datetime]) -> None:  # fmt: skip
        self._ensure_snapshot(name, entry)
        self._stream_entry(name, entry)
        proc = self.zfs.stream(ds.send(name, entry["snapshot"], entry.get("base"),
                                       compressed=bool(entry.get("compressed"))))  # fmt: skip
        paused = False
        try:
            paused = self._send_parts(name, entry, proc, deadline)
        finally:
            if paused and hasattr(proc, "terminate"):
                proc.terminate()
            proc.stdout.close()
            err = proc.stderr.read().decode("utf-8", "replace").strip()
            code = proc.wait()
        if paused:
            raise Paused(name)
        if code != 0:
            self._drop_stream(entry)
            raise ZfsError(f"zfs send {name}: {err or code}")

    def _dataset(self, name: str, entry: Dict[str, Any],
                 deadline: Optional[datetime.datetime] = None) -> None:  # fmt: skip
        if not entry.get("sent"):
            self._send(name, entry, deadline)
        manifest = self._manifest(name, entry)
        entry["done"] = True
        entry["manifest"] = manifest
        self._save()
        self.streams.append(manifest)
        self._prune(name)

    def _drop_stream(self, entry: Dict[str, Any]) -> None:
        for field in ("stream_id", "kind", "parts", "sent", "started_at", "stream_bytes",
                      "compressed", "key_id", "days"):  # fmt: skip
            entry.pop(field, None)
        self._save()

    def _keep(self, name: str) -> List[Optional[str]]:
        """The copy's snapshots of ``name`` still needed: this run's, the
        incremental's base, and the full's (paused or just done)."""
        incremental = (self.state.get("datasets") or {}).get(name) or {}
        full = (self.state.get("fulls") or {}).get(name) or {}
        return [
            self.state.get("snapshot"),
            incremental.get("base"),
            full.get("snapshot"),
        ]

    def _prune(self, name: str) -> None:
        try:
            for old in ds.to_remove(self._have(name), self._keep(name)):
                self.zfs.destroy(name, old)
        except ZfsError as error:  # the copy is good; the next run tries again
            self.errors.append(f"{name}: {error}")

    # --- the run -------------------------------------------------------------------

    def _attempt(self, name: str, entry: Dict[str, Any], full: bool) -> Optional[str]:
        """One stream; returns a status to stop the run with, else None."""
        self._status(dataset=name, part=None)
        try:
            self._dataset(name, entry, self.deadline if full else None)
        except Paused:
            entry["paused"] = True
            self.paused.append(name)
            self._save()
        except s3.S3Error as error:
            # the bucket is unreachable or refuses: stop, keep the progress
            self.errors.append(f"{name}: {error}")
            return INTERRUPTED if error.transient else FAILED
        except (ZfsError, ds.DatasetError, crypto.DecryptError, OSError) as error:
            self.errors.append(f"{name}: {error}")
            self.failed.add(name)
            if full:  # start it again from nothing next time
                self.state["fulls"].pop(name, None)
                self._save()
            return PARTIAL
        return None

    def _window_over(self) -> bool:
        return self.deadline is not None and self.now() >= self.deadline

    def _work(self):
        """(name, entry, is_full) in sending order: every incremental, then
        the fulls -- the paused ones first, then the server's order."""
        for name, entry in sorted(self.state["datasets"].items()):
            yield name, entry, False
        for name in self.state.get("order") or []:
            entry = self.state["fulls"].get(name)
            if entry is not None:
                yield name, entry, True

    def run(self) -> Dict[str, Any]:
        try:
            self._begin()
        except (
            ZfsError,
            ds.DatasetError,
            OSError,
            subprocess.SubprocessError,
        ) as error:
            return self._result(FAILED, [str(error)])
        status = OK
        for name, entry, full in self._work():
            if entry.get("done"):
                if "manifest" in entry:
                    self.streams.append(entry["manifest"])
                continue
            if full and self._window_over():
                self.waiting.append(name)  # the night is over: its turn comes again
                continue
            stop = self._attempt(name, entry, full)
            if stop in (INTERRUPTED, FAILED):
                return self._result(stop)
            status = stop or status
        return self._result(status)

    def _in_progress(self) -> List[Dict[str, Any]]:
        """The fulls that go on next run, and how far each got."""
        found = []
        for name, entry in sorted((self.state.get("fulls") or {}).items()):
            if entry.get("done") or not entry.get("parts"):
                continue
            found.append({
                "dataset": name, "snapshot": entry.get("snapshot"),
                "started_at": entry.get("started_at"), "parts": len(entry["parts"]),
                "bytes_sent": sum(int(p.get("plain_bytes") or 0) for p in entry["parts"]),
            })  # fmt: skip
        return found

    def _sizes(
        self, in_progress: List[Dict[str, Any]]
    ) -> Optional[List[Dict[str, Any]]]:
        """The storage host's datasets and their sizes, or None when ZFS
        will not say: an extra for the server, never a reason to fail."""
        try:
            listed = ds.sizes(self.zfs.run(ds.list_sizes(), privileged=False))
        except (ZfsError, OSError, subprocess.SubprocessError):
            return None
        going = {item["dataset"]: item for item in in_progress}
        for row in listed:
            if row["name"] in going:
                row["full_in_progress"] = {k: going[row["name"]][k]
                                           for k in ("started_at", "bytes_sent")}  # fmt: skip
        return listed

    def _keep_state(self, status: str) -> None:
        """After a finished run only the fulls that go on stay in state.json;
        an interrupted or failed run keeps everything, to resume from."""
        if status not in (OK, PARTIAL):
            return
        going = {n: e for n, e in (self.state.get("fulls") or {}).items()
                 if not e.get("done") and e.get("parts")}  # fmt: skip
        path = os.path.join(self.dir, runfiles.STATE)
        if not going:
            runfiles.remove(path)
            return
        runfiles.write_json(path, {"format": STATE_FORMAT, "copy_id": self.job["copy_id"],
                                   "run_id": self.job["run_id"], "fulls": going})  # fmt: skip

    def _snapshot_label(self) -> Optional[str]:
        if self.state.get("snapshot"):
            return self.state["snapshot"]
        names = [s["snapshot"] for s in self.streams if s.get("snapshot")]
        return max(names) if names else None

    def _result(
        self, status: str, errors: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        self._keep_state(status)
        in_progress = self._in_progress()
        later = set(self.paused) | set(self.waiting)
        result = {
            "run_id": self.job["run_id"], "copy_id": self.job["copy_id"], "status": status,
            "snapshot": self._snapshot_label(), "streams": self.streams,
            "bytes_uploaded": self.uploaded, "errors": (errors or []) + self.errors,
            "host_datasets": self._sizes(in_progress),
            "key_id": crypto.key_id(self.key), "finished_at": self.now().isoformat(),
            "failed_datasets": sorted(self.failed | {n for n, e in self._entries()
                                                     if not e.get("done") and n not in later}),
            "fulls_in_progress": in_progress,
            "fulls_waiting": sorted(set(self.waiting)),
        }  # fmt: skip
        return result


class _HashingSource:  # pylint: disable=too-few-public-methods
    """A ChunkSource that also hashes what one part takes."""

    def __init__(self, source: crypto.ChunkSource, digest):
        self._source = source
        self._digest = digest
        self.chunk_size = source.chunk_size

    def take(self) -> Tuple[bytes, bool]:
        chunk, ends = self._source.take()
        self._digest.update(chunk)
        return chunk, ends


def decode_key(text: str) -> bytes:
    key = base64.b64decode(text, validate=True)
    if len(key) != crypto.KEY_BYTES:
        raise ValueError("the off-site key must be 32 bytes")
    return key
