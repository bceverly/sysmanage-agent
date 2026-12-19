# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Bring iCloud Notes home from iCloud itself (server ROADMAP 27.5).

Run by the agent with the Python of the pinned pyicloud venv, in isolated
mode (``-I``): it imports nothing of the agent's.  The job comes as ONE JSON
line on stdin (the Apple ID password with it: never argv, the environment or
a file); progress and the result go out as JSON lines on stdout.

READ ONLY, by construction, three times over:

1. only ``ReadNotes`` is ever handed the Notes service, and it has exactly
   the reads this needs -- ``sync_cursor``, ``iter_changes``, ``folders``,
   ``export_note`` -- and no way through to anything else (no ``__getattr__``,
   the service in a slot of its own);
2. every request goes through ``ReadOnlyAdapter``: a CloudKit database call
   other than ``records/query``, ``records/lookup`` and ``changes/zone`` is
   refused before it leaves the host, as is any PUT, PATCH or DELETE and the
   two calls that would ask the iPhone for web access;
3. pyicloud's own writes insist on requests' plain ``HTTPAdapter`` and refuse
   to send through any other, so with ``ReadOnlyAdapter`` mounted they stop
   before sending anything.

What it writes, under ``output`` (``icloud-<id>/notes``):

    <folder path>/<title>.html          one per note, as Notes shows it
    <folder path>/<title> files/...     its attachments, linked from the page

A note that changed replaces the local page, which is kept first under
``notes-earlier/<UTC time>/``; a note deleted in iCloud, or in Recently
Deleted, stays as it was.  Nothing is ever deleted.  Locked notes cannot be
read without their password: they are counted and left out.
"""

import filecmp
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.parse
from datetime import datetime, timezone

INDEX = ".sysmanage-notes.json"
PAGE = ".html"
SCRATCH = ".sysmanage-scratch"
NO_FOLDER = "Notes"
PROGRESS_EVERY = 25
# A note that cannot be exported is tried again on this many runs, then
# counted as unreadable (the Mac export is the way to it).
MAX_TRIES = 5
_UNSAFE = re.compile(r"[^\w .,()&'+-]+", re.UNICODE)

# CloudKit database calls a backup may make: the three reads.
READ_ENDPOINTS = ("/records/query", "/records/lookup", "/changes/zone")
# setup.icloud.com calls that would ask the account's devices for web access
# (Advanced Data Protection): never from an unattended run.
DEVICE_PROMPTS = ("/enableDeviceConsentForPCS", "/requestPCS")
READ_METHODS = ("GET", "HEAD", "POST")

OK, FAILED, NEEDS_SIGN_IN = "ok", "failed", "needs_sign_in"

SIGN_IN_ERRORS = frozenset({
    "PyiCloudFailedLoginException", "PyiCloudAccountLockedException",
    "PyiCloud2FARequiredException", "PyiCloud2SARequiredException",
    "PyiCloudAuthRequiredException", "PyiCloudNoStoredPasswordAvailableException",
    "NotesAuthError", "CloudKitAuthError",
})  # fmt: skip
BUSY_ERRORS = frozenset({"NotesRateLimited", "CloudKitRateLimited"})
NETWORK_ERRORS = frozenset({"PyiCloudConnectionException", "ConnectionError",
                            "Timeout", "ConnectTimeout", "ReadTimeout"})  # fmt: skip
NOT_IN_ICLOUD_ERRORS = frozenset({"NotesZoneNotFoundError"})


class WriteRefused(Exception):
    """A request that could change something in iCloud was stopped."""


class Refused(Exception):
    """The run cannot go on; ``reason`` and ``status`` say why."""

    def __init__(self, status, reason, message):
        super().__init__(message)
        self.status, self.reason, self.message = status, reason, message


# --- read only -----------------------------------------------------------------


class ReadNotes:
    """The only face of pyicloud's Notes service this module uses: reads."""

    __slots__ = ("_service",)

    def __init__(self, service):
        self._service = service

    def sync_cursor(self):
        return self._service.sync_cursor()

    def iter_changes(self, since=None):
        return self._service.iter_changes(since=since)

    def folders(self):
        return self._service.folders()

    def export_note(self, note_id, output_dir, assets_dir):
        return self._service.export_note(
            note_id, output_dir, export_mode="archival", assets_dir=assets_dir,
            full_page=True,
        )  # fmt: skip


def request_refusal(method, url):
    """Why a request must not be sent, or None for a read."""
    method = (method or "").upper()
    path = urllib.parse.urlsplit(url or "").path
    if method not in READ_METHODS:
        return f"{method} is never sent by a backup"
    if path.endswith(DEVICE_PROMPTS):
        return "asking the account's devices for web access is never done unattended"
    if method == "POST" and "/database/" in path and not path.endswith(READ_ENDPOINTS):
        return f"CloudKit {'/'.join(path.rsplit('/', 2)[-2:])} is not a read"
    return None


def read_only_adapter():
    """requests' adapter, refusing anything but reads (built lazily: this
    module is imported where requests is not installed, too)."""
    # pylint: disable-next=import-outside-toplevel,import-error
    from requests.adapters import HTTPAdapter

    class ReadOnlyAdapter(HTTPAdapter):
        """Checked at send and again at the connection, which requests'
        ``HTTPAdapter.send`` asks for even when called unbound."""

        @staticmethod
        def _check(request):
            why = request_refusal(request.method, request.url)
            if why:
                raise WriteRefused(why)

        def send(self, request, *args, **kwargs):  # pylint: disable=arguments-differ
            self._check(request)
            return super().send(request, *args, **kwargs)

        def get_connection_with_tls_context(self, request, *args, **kwargs):
            self._check(request)
            return super().get_connection_with_tls_context(request, *args, **kwargs)

    return ReadOnlyAdapter()


def guard(session):
    """Every https request of ``session`` through the read-only adapter."""
    session.mount("https://", read_only_adapter())
    session.mount("http://", read_only_adapter())
    return session


# --- sign-in -------------------------------------------------------------------------


def _no_code_request():
    """A scheduled run never asks Apple to send a two-factor code."""
    return False


def sign_in(job, service_class=None):
    """pyicloud's service for the account, read-only, or Refused."""
    if service_class is None:
        # pylint: disable-next=import-outside-toplevel,import-error
        from pyicloud import PyiCloudService as service_class  # noqa: N813
    api = service_class(
        job["apple_id"], job["password"], cookie_directory=job["cookie_dir"],
        with_family=False, accept_terms=False, authenticate=False,
    )  # fmt: skip
    guard(api.session)
    api.request_2fa_code = _no_code_request
    api.authenticate()
    if api.requires_2fa or api.requires_2sa:
        raise Refused(NEEDS_SIGN_IN, "session_expired",
                      "Apple wants a new sign-in for this account. Press Connect "
                      "on the account (as for Photos) and enter the two-factor "
                      "code; Notes uses the same sign-in.")  # fmt: skip
    return api


def refuse_adp(api):
    """Advanced Data Protection: the notes are end-to-end encrypted and the
    web can read them only after an iPhone approves each session, so an
    unattended run cannot.  Apple says so as ``isICDRSDisabled`` (its data
    recovery service is off) -- asked, never requested."""
    # pylint: disable-next=protected-access
    state = api._check_pcs_consent() or {}
    if state.get("isICDRSDisabled"):
        raise Refused(FAILED, "advanced_data_protection",
                      "This Apple ID has Advanced Data Protection on, so its notes "
                      "can only be read on a device that approves it. Use a "
                      "managed Mac signed into this Apple ID to export them "
                      "instead (Edit, From a Mac).")  # fmt: skip


def notes_service(api, notes_class=None):
    """The Notes service, built without pyicloud's ``api.notes`` (which asks
    the iPhone for web access when Advanced Data Protection is on)."""
    if notes_class is None:
        # pylint: disable-next=import-outside-toplevel,import-error
        from pyicloud.services.notes import NotesService as notes_class  # noqa: N813
    service = notes_class(
        service_root=api.get_webservice_url("ckdatabasews"),
        session=api.session, params=api.params,
    )  # fmt: skip
    return ReadNotes(service)


# --- names and places ------------------------------------------------------------------


def safe(name, fallback="Untitled", limit=80):
    """A file or folder name: no separators, no dots in front, bounded."""
    text = _UNSAFE.sub("_", (name or "").strip()).strip(" .")
    return (text or fallback)[:limit]


def folder_paths(folders):
    """Folder id -> its path below ``notes`` (parents first), Recently
    Deleted left out."""
    found = {f.id: f for f in folders}
    paths = {}

    def path_of(folder_id, seen=()):
        if folder_id in paths:
            return paths[folder_id]
        folder = found.get(folder_id)
        if folder is None or folder_id in seen:
            return []
        parent = (
            path_of(folder.parent_id, seen + (folder_id,)) if folder.parent_id else []
        )
        paths[folder_id] = parent + [safe(folder.name, "Folder")]
        return paths[folder_id]

    for folder_id in found:
        path_of(folder_id)
    return paths


def within(root, *parts):
    """``root`` joined with ``parts`` and resolved; ValueError unless that
    is ``root`` or below it (no ``..``, absolute part or symlink out)."""
    base = os.path.realpath(root)
    path = os.path.realpath(os.path.join(base, *parts))
    if path != base and not path.startswith(base + os.sep):
        raise ValueError(f"{os.path.join(*parts)!r} is outside {base}")
    return path


def job_paths(job):
    """The job's ``output`` and ``earlier`` resolved: both absolute, with
    no ``..``, and ``earlier`` beside ``output`` in its account directory
    (``icloud-<id>/notes`` and ``icloud-<id>/notes-earlier``)."""
    given = [job.get("output"), job.get("earlier")]
    if not all(
        isinstance(path, str) and os.path.isabs(path) and ".." not in path.split(os.sep)
        for path in given
    ):
        raise ValueError("the job's output and earlier must be absolute paths")
    output = os.path.realpath(given[0])
    account = os.path.dirname(output)
    earlier = within(account, given[1])
    if os.path.dirname(earlier) != account or earlier == output:
        raise ValueError("the job's earlier must be beside its output")
    return output, earlier


def load_index(output):
    """The run's index under ``output`` (empty when there is none yet)."""
    try:
        with open(within(output, INDEX), encoding="utf-8") as handle:
            index = json.load(handle)
    except (OSError, ValueError):
        index = {}
    if not isinstance(index, dict):
        index = {}
    index.setdefault("notes", {})
    index.setdefault("locked", [])
    return index


def save_index(output, index):
    path = within(output, INDEX)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(index, handle, sort_keys=True, indent=1)
    os.replace(path + ".tmp", path)


def place_for(index, output, note, folders):
    """``<folder path>/<title>`` for a note: its own from before when the
    title and folder are the same, else a new one that no other note has."""
    parts = folders.get(note.folder_id) or [NO_FOLDER]
    stem = safe(note.title)
    wanted = "/".join(parts + [stem])
    held = index["notes"].get(note.id)
    if held in (wanted, f"{wanted} ({note.id[:8]})"):
        return held
    taken = set(index["notes"].values())
    if wanted not in taken and not os.path.exists(os.path.join(output, wanted + PAGE)):
        return wanted
    return f"{wanted} ({note.id[:8]})"


def _same_file(left, right):
    try:
        return filecmp.cmp(left, right, shallow=False)
    except OSError:
        return False


def _keep_earlier(path, output, earlier, stamp):
    """Move a file about to be replaced to ``notes-earlier/<stamp>/``."""
    relative = os.path.relpath(path, output)
    kept = within(os.path.join(earlier, stamp), relative)
    os.makedirs(os.path.dirname(kept), mode=0o750, exist_ok=True)
    shutil.move(path, kept)


def place(exported, output, relative, earlier, stamp):
    """Move one exported note (its page and its files) into place; True
    when anything changed.  Nothing in ``output`` is ever deleted."""
    changed = False
    for source_root, _dirs, files in os.walk(exported):
        for name in files:
            source = os.path.join(source_root, name)
            inside = os.path.relpath(source, exported)
            if inside.endswith(PAGE) and os.sep not in inside:
                target = within(output, relative + PAGE)
            else:
                target = within(output, relative + " files", inside.split(os.sep, 1)[1])
            if os.path.exists(target):
                if _same_file(source, target):
                    continue
                _keep_earlier(target, output, earlier, stamp)
            os.makedirs(os.path.dirname(target), mode=0o750, exist_ok=True)
            shutil.move(source, target)
            changed = True
    return changed


# --- the run ---------------------------------------------------------------------------


def emit(kind, data, out=None):
    (out or sys.stdout).write(json.dumps({kind: data}) + "\n")
    (out or sys.stdout).flush()


def _export_one(  # pylint: disable=too-many-arguments,too-many-positional-arguments
    notes, note_id, output, relative, earlier, stamp
):
    scratch_root = os.path.join(output, SCRATCH)
    os.makedirs(scratch_root, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch_root) as scratch:
        stem = os.path.basename(relative)
        notes.export_note(note_id, scratch, os.path.join(scratch, stem + " files"))
        pages = [n for n in os.listdir(scratch) if n.endswith(PAGE)]
        if len(pages) != 1:
            raise ValueError("the export wrote no page")
        if pages[0] != stem + PAGE:
            os.replace(
                os.path.join(scratch, pages[0]), os.path.join(scratch, stem + PAGE)
            )
        return place(scratch, output, relative, earlier, stamp)


class _Run:
    """One download's counts, index and places."""

    def __init__(self, notes, job, progress):
        self.notes, self.job, self.progress = notes, job, progress
        self.output, self.earlier = job_paths(job)
        self.stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
        self.index = load_index(self.output)
        self.index.setdefault("retry", {})
        self.locked = set(self.index["locked"])
        self.counts = {"seen": 0, "written": 0, "unchanged": 0, "failed": 0,
                       "deleted_kept": 0, "recently_deleted": 0}  # fmt: skip
        self.failures = []

    def note(self, event, folders):
        """One change from iCloud: exported, or why not."""
        note = event.note
        self.counts["seen"] += 1
        if event.type == "deleted":
            self.counts["deleted_kept"] += 1 if note.id in self.index["notes"] else 0
            return
        if note.is_deleted:
            self.counts["recently_deleted"] += 1
            return
        if note.is_locked:
            self.locked.add(note.id)
            return
        self.locked.discard(note.id)
        self.export(note.id, place_for(self.index, self.output, note, folders))

    def export(self, note_id, relative):
        retry = self.index["retry"]
        try:
            within(self.output, relative + PAGE)  # an index entry from before
            changed = _export_one(
                self.notes, note_id, self.output, relative, self.earlier, self.stamp
            )
        except WriteRefused:
            raise
        except Exception as error:  # pylint: disable=broad-except
            if type(error).__name__ in SIGN_IN_ERRORS | BUSY_ERRORS | NETWORK_ERRORS:
                raise
            tries = int((retry.get(note_id) or {}).get("tries", 0)) + 1
            retry[note_id] = {"relative": relative, "tries": tries}
            self.counts["failed"] += 1
            self.failures.append(f"{relative}: {error}"[:300])
            return
        retry.pop(note_id, None)
        self.index["notes"][note_id] = relative
        self.counts["written" if changed else "unchanged"] += 1
        if self.progress and self.counts["seen"] % PROGRESS_EVERY == 0:
            self.progress({"phase": "downloading", "downloaded": self.counts["written"],
                           "present": self.counts["unchanged"],
                           "failed": self.counts["failed"]})  # fmt: skip

    def retry_earlier_failures(self, done):
        """Notes that failed on an earlier run (the cursor has moved past
        them), tried again up to ``MAX_TRIES`` times."""
        # Picked before any is tried: ``export`` changes ``retry``.
        due = [
            (note_id, str(held.get("relative")))
            for note_id, held in self.index["retry"].items()
            if note_id not in done
            and isinstance(held, dict)
            and int(held.get("tries", 0)) < MAX_TRIES
        ]
        for note_id, relative in due:
            self.export(note_id, relative)

    def summary(self, cursor):
        self.index["locked"] = sorted(self.locked)
        save_index(self.output, self.index)
        shutil.rmtree(os.path.join(self.output, SCRATCH), ignore_errors=True)
        given_up = sum(1 for held in self.index["retry"].values()
                       if isinstance(held, dict) and held.get("tries", 0) >= MAX_TRIES)  # fmt: skip
        return {**self.counts, "notes": len(self.index["notes"]),
                "locked": len(self.locked), "unreadable": given_up,
                "failures": self.failures[:20], "cursor": cursor}  # fmt: skip


def export_changes(notes, job, progress=None):
    """Every note changed since ``job["cursor"]`` (all of them without one)
    exported, and earlier failures tried again; the summary with the cursor
    to start from next time (taken before reading, so a note changed during
    the run comes again)."""
    run_state = _Run(notes, job, progress)
    cursor = notes.sync_cursor()
    folders = folder_paths(notes.folders())
    done = set()
    for event in notes.iter_changes(since=job.get("cursor")):
        run_state.note(event, folders)
        done.add(event.note.id)
    run_state.retry_earlier_failures(done)
    return run_state.summary(cursor)


def classify(error):
    """``(status, reason, message)`` for what stopped a run."""
    name = type(error).__name__
    text = str(error)
    if isinstance(error, Refused):
        return error.status, error.reason, error.message
    if isinstance(error, WriteRefused):
        return (
            FAILED,
            "write_refused",
            f"A request that could change iCloud was stopped: {text}",
        )
    if name in SIGN_IN_ERRORS:
        return (NEEDS_SIGN_IN, "auth_failed",
                "Apple did not accept the sign-in for this account. Check the "
                "Apple ID password, then press Connect on the account (as for "
                "Photos) and enter the two-factor code.")  # fmt: skip
    if name in BUSY_ERRORS or "503" in text or "429" in text:
        return (FAILED, "apple_busy",
                "Apple is limiting requests for this account. Nothing is lost: "
                "the notes are tried again after a cooldown.")  # fmt: skip
    if name in NOT_IN_ICLOUD_ERRORS:
        return (FAILED, "notes_not_in_icloud",
                "This Apple ID keeps no notes in iCloud: turn on Notes for "
                "iCloud on one of its devices, then press Check.")  # fmt: skip
    if name in NETWORK_ERRORS:
        return (FAILED, "no_network",
                "The storage host could not reach iCloud. Check its internet "
                "connection, then try again.")  # fmt: skip
    return FAILED, "tool_failed", f"{name}: {text}"[:500]


def run(job, service_class=None, notes_class=None, out=None):
    """One job (check or download); returns the result it also prints."""
    result = {"status": OK, "reason": None, "message": None}
    try:
        api = sign_in(job, service_class)
        refuse_adp(api)
        notes = notes_service(api, notes_class)
        if job["action"] == "check":
            notes.sync_cursor()
        else:
            summary = export_changes(
                notes, job, lambda data: emit("progress", data, out)
            )
            result["summary"] = summary
            if summary["failed"]:
                result["reason"] = "some_failed"
                result["message"] = (f"{summary['failed']} note(s) could not be "
                                     "downloaded; they are tried again next time")  # fmt: skip
            elif summary["locked"]:
                result["reason"] = "some_locked"
                result["message"] = (f"{summary['locked']} locked note(s) were left "
                                     "out: a locked note cannot be read from iCloud.")  # fmt: skip
    except Exception as error:  # pylint: disable=broad-except
        status, reason, message = classify(error)
        result = {"status": status, "reason": reason, "message": message}
    emit("result", result, out)
    return result


def main():
    line = sys.stdin.readline()
    try:
        job = json.loads(line)
    except ValueError:
        emit("result", {"status": FAILED, "reason": "invalid_request",
                        "message": "the job was not JSON"})  # fmt: skip
        return 2
    run(job)
    return 0


if __name__ == "__main__":
    sys.exit(main())
