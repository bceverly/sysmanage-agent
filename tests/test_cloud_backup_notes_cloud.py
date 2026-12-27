# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""iCloud Notes from iCloud itself (server ROADMAP 27.5), against a FAKE
pyicloud Notes service: only reads are reachable (the wrapper has no writer,
and the transport refuses anything but CloudKit's three reads); notes land
as ``<folder>/<title>.html`` with their files beside them; a second run
reads only what changed; nothing local is ever deleted; locked notes and
Recently Deleted are left out and counted; Advanced Data Protection and an
expired sign-in are refused plainly; Photos' sign-in is copied, never
touched; the password reaches the helper on stdin only."""

# pylint: disable=redefined-outer-name,protected-access

import asyncio
import json
import os
import sys
import textwrap
import uuid
from types import SimpleNamespace

import pytest

from src.sysmanage_agent.cloud_backup import kind_layout, kind_tools, notes_cloud
from src.sysmanage_agent.cloud_backup import notes_cloud_helper as helper
from src.sysmanage_agent.cloud_backup import operations
from src.sysmanage_agent.cloud_backup import prompt_runner as pr

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Unix-only feature")

PASSWORD = "correct-horse-battery-staple"  # nosec B105  # a test value

# Every writer pyicloud 2026.11.2's NotesService has (and its escape hatch).
PYICLOUD_WRITERS = (
    "create_note", "create_folder", "rename_folder", "move_folder",
    "delete_folder", "update_note", "trash_note", "delete_note_forever",
    "set_checklist_item", "set_note_pinned", "restore_note", "move_note",
    "replace_note_text", "add_note_tag", "remove_note_tag", "remove_note_table",
    "add_note_table", "update_note_table_cell", "resize_note_table", "raw",
)  # fmt: skip


# --- a fake Notes service --------------------------------------------------------


def _summary(note_id, title, folder="F1", deleted=False, locked=False):
    return SimpleNamespace(id=note_id, title=title, folder_id=folder,
                           is_deleted=deleted, is_locked=locked)  # fmt: skip


def _event(note, kind="updated"):
    return SimpleNamespace(type=kind, note=note)


class FakeNotes:
    """pyicloud's NotesService as the helper sees it: its reads, and every
    writer, each of which fails the test if it is ever called."""

    def __init__(self):
        self.token = "t1"
        self.changes = {}  # cursor -> events
        self.bodies = {}  # note id -> (html, {attachment: bytes})
        self.broken = set()
        self.exported = []
        self.folder_list = [
            SimpleNamespace(id="F1", name="Recipes", parent_id=None),
            SimpleNamespace(id="F2", name="Soups / Stews", parent_id="F1"),
        ]
        for name in PYICLOUD_WRITERS:
            setattr(self, name, self._writer(name))

    @staticmethod
    def _writer(name):
        def write(*_args, **_kwargs):
            raise AssertionError(f"{name} was called")

        return write

    def sync_cursor(self):
        return self.token

    def iter_changes(self, since=None):
        return iter(self.changes.get(since, []))

    def folders(self):
        return iter(self.folder_list)

    def export_note(self, note_id, output_dir, **config):
        assert config["export_mode"] == "archival"
        self.exported.append(note_id)
        if note_id in self.broken:
            raise ValueError("the body could not be decoded")
        html, files = self.bodies[note_id]
        with open(os.path.join(output_dir, "Whatever-pyicloud-calls-it.html"), "w",
                  encoding="utf-8") as handle:  # fmt: skip
            handle.write(html)
        for name, body in files.items():
            directory = os.path.join(config["assets_dir"], note_id)
            os.makedirs(directory, exist_ok=True)
            with open(os.path.join(directory, name), "wb") as handle:
                handle.write(body)
        return "ok"


def _job(tmp_path, cursor=None):
    output, earlier = tmp_path / "notes", tmp_path / "notes-earlier"
    output.mkdir(exist_ok=True)
    return {"output": str(output), "earlier": str(earlier), "cursor": cursor,
            "action": "download"}  # fmt: skip


def _files(root):
    found = set()
    for base, _dirs, names in os.walk(root):
        for name in names:
            found.add(os.path.relpath(os.path.join(base, name), root))
    return found


# --- read only ---------------------------------------------------------------------


def test_the_wrapper_exposes_reads_only():
    wrapped = helper.ReadNotes(FakeNotes())
    public = {name for name in dir(wrapped) if not name.startswith("_")}
    assert public == {"sync_cursor", "iter_changes", "folders", "export_note"}
    assert not hasattr(helper.ReadNotes, "__getattr__")
    assert helper.ReadNotes.__slots__ == ("_service",)
    for name in PYICLOUD_WRITERS:
        assert not hasattr(wrapped, name)
    with pytest.raises(AttributeError):
        setattr(wrapped, "extra", "no new attributes")


@pytest.mark.parametrize(
    "method,url,refused",
    [
        ("POST", "https://p1-ckdatabasews.icloud.com/database/1/com.apple.notes/"
                 "production/private/records/query", False),
        ("POST", "https://x/database/1/com.apple.notes/production/private/records/lookup",
         False),
        ("POST", "https://x/database/1/com.apple.notes/production/private/changes/zone",
         False),
        ("GET", "https://cvws.icloud-content.com/B/asset", False),
        ("POST", "https://setup.icloud.com/setup/ws/1/requestWebAccessState", False),
        ("POST", "https://x/database/1/com.apple.notes/production/private/records/modify",
         True),
        ("POST", "https://x/database/1/com.apple.notes/production/private/zones/modify",
         True),
        ("POST", "https://x/database/1/com.apple.notes/production/private/assets/upload",
         True),
        ("PUT", "https://idmsa.apple.com/appleauth/auth/verify/phone", True),
        ("DELETE", "https://x/anything", True),
        ("POST", "https://setup.icloud.com/setup/ws/1/requestPCS", True),
        ("POST", "https://setup.icloud.com/setup/ws/1/enableDeviceConsentForPCS", True),
    ],
)  # fmt: skip
def test_only_reads_leave_the_host(method, url, refused):
    assert (helper.request_refusal(method, url) is not None) is refused


def test_the_transport_refuses_a_write_before_sending_it():
    requests = pytest.importorskip("requests")
    session = helper.guard(requests.Session())
    url = (
        "https://192.0.2.1/database/1/com.apple.notes/production/private/records/modify"
    )
    with pytest.raises(helper.WriteRefused):
        session.post(url, json={}, timeout=1)
    # pyicloud sends its writes through requests' HTTPAdapter.send called
    # unbound, and only through a plain HTTPAdapter: both are stopped.
    adapter = session.get_adapter(url)
    plain = requests.adapters.HTTPAdapter
    assert adapter.__class__ is not plain and isinstance(adapter, plain)
    prepared = session.prepare_request(requests.Request("POST", url, json={}))
    with pytest.raises(helper.WriteRefused):
        requests.adapters.HTTPAdapter.send(adapter, prepared, timeout=1)


# --- the download -------------------------------------------------------------------


def _first_run(tmp_path):
    fake = FakeNotes()
    soup = _summary("aaaaaaaa-1", "Tomato soup", "F2")
    fake.bodies = {
        "aaaaaaaa-1": ("<p>soup</p>", {"photo.jpg": b"jpg"}),
        "bbbbbbbb-2": ("<p>bread</p>", {}),
        "cccccccc-3": ("<p>other bread</p>", {}),
        "dddddddd-4": ("<p>loose</p>", {}),
    }
    fake.changes[None] = [
        _event(soup),
        _event(_summary("bbbbbbbb-2", "Bread")),
        _event(_summary("cccccccc-3", "Bread")),  # same title, same folder
        _event(_summary("dddddddd-4", "Loose", None)),
        _event(_summary("eeeeeeee-5", "Diary", locked=True)),
        _event(_summary("ffffffff-6", "Old", deleted=True)),  # Recently Deleted
    ]
    job = _job(tmp_path)
    summary = helper.export_changes(helper.ReadNotes(fake), job)
    return fake, job, summary


def test_a_first_run_brings_every_readable_note_home(tmp_path):
    fake, job, summary = _first_run(tmp_path)
    assert _files(job["output"]) == {
        "Recipes/Soups _ Stews/Tomato soup.html",
        "Recipes/Soups _ Stews/Tomato soup files/aaaaaaaa-1/photo.jpg",
        "Recipes/Bread.html",
        "Recipes/Bread (cccccccc).html",
        "Notes/Loose.html",
        helper.INDEX,
    }
    assert summary["written"] == 4
    assert summary["locked"] == 1 and summary["recently_deleted"] == 1
    assert summary["cursor"] == "t1" and summary["notes"] == 4
    assert "eeeeeeee-5" not in fake.exported and "ffffffff-6" not in fake.exported


def test_a_second_run_reads_only_what_changed_and_deletes_nothing(tmp_path):
    fake, job, _summary_first = _first_run(tmp_path)
    before = _files(job["output"])
    fake.exported.clear()
    fake.token = "t2"
    fake.bodies["bbbbbbbb-2"] = ("<p>better bread</p>", {})
    fake.changes["t1"] = [
        _event(_summary("bbbbbbbb-2", "Bread")),
        _event(_summary("aaaaaaaa-1", "Tomato soup", "F2")),  # unchanged
        _event(_summary("dddddddd-4", None), "deleted"),  # deleted in iCloud
    ]
    summary = helper.export_changes(helper.ReadNotes(fake), _job(tmp_path, "t1"))
    assert fake.exported == ["bbbbbbbb-2", "aaaaaaaa-1"]
    assert summary == {**summary, "written": 1, "unchanged": 1, "deleted_kept": 1,
                       "cursor": "t2"}  # fmt: skip
    assert before <= _files(job["output"])  # nothing went
    page = os.path.join(job["output"], "Recipes", "Bread.html")
    with open(page, encoding="utf-8") as handle:
        assert handle.read() == "<p>better bread</p>"
    kept = _files(job["earlier"])
    assert len(kept) == 1 and next(iter(kept)).endswith("Recipes/Bread.html")


def test_a_note_that_fails_is_tried_again_then_counted(tmp_path):
    fake = FakeNotes()
    fake.broken.add("bbbbbbbb-2")
    fake.changes[None] = [_event(_summary("bbbbbbbb-2", "Bread"))]
    summary = helper.export_changes(helper.ReadNotes(fake), _job(tmp_path))
    assert summary["failed"] == 1 and summary["cursor"] == "t1"
    for _ in range(helper.MAX_TRIES):
        summary = helper.export_changes(helper.ReadNotes(fake), _job(tmp_path, "t1"))
    assert summary["unreadable"] == 1 and summary["failed"] == 0
    fake.broken.clear()
    fake.bodies["bbbbbbbb-2"] = ("<p>bread</p>", {})
    assert fake.exported.count("bbbbbbbb-2") == helper.MAX_TRIES


@pytest.mark.parametrize(
    "output, earlier",
    [
        ("notes", "/abs/notes-earlier"),  # relative output
        ("/abs/notes", "notes-earlier"),  # relative earlier
        ("/abs/x/../notes", "/abs/notes-earlier"),  # climbs in output
        ("/abs/notes", "/abs/notes/../../etc"),  # climbs out in earlier
        ("/abs/notes", "/etc/cron.d"),  # earlier elsewhere
        ("/abs/notes", "/abs/notes"),  # earlier is output
        ("/abs/notes", "/abs/deeper/notes-earlier"),  # not beside output
        (None, "/abs/notes-earlier"),
    ],
)
def test_a_job_whose_paths_are_out_of_place_is_refused(tmp_path, output, earlier):
    def placed(path):
        return path.replace("/abs", str(tmp_path)) if isinstance(path, str) else path

    job = {"output": placed(output), "earlier": placed(earlier), "action": "download"}
    with pytest.raises(ValueError):
        helper.job_paths(job)
    with pytest.raises(ValueError):
        helper.export_changes(helper.ReadNotes(FakeNotes()), job)
    assert not os.path.exists(os.path.join(str(tmp_path), helper.INDEX))


def test_a_refused_job_is_a_failed_run_that_wrote_nothing(tmp_path):
    job = {**_job(tmp_path), "earlier": "/etc", "apple_id": "me@example.com",
           "password": PASSWORD, "cookie_dir": "/x"}  # fmt: skip
    quiet = SimpleNamespace(write=lambda _line: None, flush=lambda: None)
    result = helper.run(job, _Api(), _notes_class(FakeNotes()), quiet)
    assert (result["status"], result["reason"]) == ("failed", "tool_failed")
    assert _files(job["output"]) == set()


def test_an_index_entry_pointing_outside_the_output_is_never_written(tmp_path):
    job = _job(tmp_path)
    index = {"notes": {}, "locked": [],
             "retry": {"bbbbbbbb-2": {"relative": "../../escaped", "tries": 1}}}  # fmt: skip
    with open(os.path.join(job["output"], helper.INDEX), "w", encoding="utf-8") as out:
        json.dump(index, out)
    fake = FakeNotes()
    fake.bodies["bbbbbbbb-2"] = ("<p>bread</p>", {})
    summary = helper.export_changes(helper.ReadNotes(fake), job)
    assert summary["failed"] == 1 and fake.exported == []
    assert not (tmp_path.parent / "escaped.html").exists()
    assert _files(str(tmp_path)) == {"notes/" + helper.INDEX}


def test_within_refuses_every_way_out(tmp_path):
    (tmp_path / "in").mkdir()
    assert helper.within(str(tmp_path / "in"), "a", "b.html") == os.path.join(
        os.path.realpath(tmp_path / "in"), "a", "b.html"
    )
    for parts in (["..", "x"], ["/etc/passwd"], ["a/../../x"]):
        with pytest.raises(ValueError):
            helper.within(str(tmp_path / "in"), *parts)
    (tmp_path / "in" / "link").symlink_to(tmp_path)
    with pytest.raises(ValueError):
        helper.within(str(tmp_path / "in"), "link", "x.html")


# --- sign-in, refusals --------------------------------------------------------------


@pytest.fixture(name="stand_in_guard")
def _stand_in_guard(monkeypatch):
    """The sign-in tests drive a fake service; the real read-only adapter
    imports requests, which the BSD CI legs do not install (pyicloud does
    not run there).  The adapter itself is tested above, with requests."""
    marker = object()
    monkeypatch.setattr(helper, "read_only_adapter", lambda: marker)
    return marker


class _Api:
    def __init__(self, adp=False, two_factor=False):
        self.mounted = []
        self.session = SimpleNamespace(
            mount=lambda prefix, adapter: self.mounted.append((prefix, adapter))
        )
        self.params, self.adp, self.two_factor = {}, adp, two_factor
        self.code_requested = None

    def __call__(self, *_args, **kwargs):
        assert kwargs["authenticate"] is False
        return self

    def authenticate(self):
        self.code_requested = self.request_2fa_code()  # pylint: disable=no-member

    @property
    def requires_2fa(self):
        return self.two_factor

    requires_2sa = False

    def _check_pcs_consent(self):
        return {"isICDRSDisabled": self.adp}

    def get_webservice_url(self, _key):
        return "https://p1-ckdatabasews.icloud.com"


def _notes_class(fake):
    def build(**_kwargs):
        return fake

    return build


def _run(api, fake, action="check", tmp_path=None):
    job = {**(_job(tmp_path) if tmp_path else {}), "apple_id": "me@example.com",
           "password": PASSWORD, "cookie_dir": "/x", "action": action}  # fmt: skip
    out = []
    result = helper.run(job, api, _notes_class(fake),
                        SimpleNamespace(write=out.append, flush=lambda: None))  # fmt: skip
    return result, out


@pytest.mark.usefixtures("stand_in_guard")
def test_advanced_data_protection_is_refused_with_the_mac_as_the_way():
    result, _out = _run(_Api(adp=True), FakeNotes())
    assert result["status"] == "failed"
    assert result["reason"] == "advanced_data_protection"
    assert "Mac" in result["message"]


@pytest.mark.usefixtures("stand_in_guard")
def test_a_sign_in_wanting_a_code_is_needs_sign_in_and_asks_for_none():
    api = _Api(two_factor=True)
    result, _out = _run(api, FakeNotes())
    assert (result["status"], result["reason"]) == ("needs_sign_in", "session_expired")
    assert api.code_requested is False  # pyicloud's own request was replaced
    # The read-only guard is on every https and http request before sign-in.
    assert [prefix for prefix, _adapter in api.mounted] == ["https://", "http://"]


@pytest.mark.usefixtures("stand_in_guard")
def test_a_check_reads_the_cursor_only(tmp_path):
    fake = FakeNotes()
    result, out = _run(_Api(), fake, tmp_path=tmp_path)
    assert result == {"status": "ok", "reason": None, "message": None}
    assert fake.exported == [] and json.loads(out[-1])["result"] == result


@pytest.mark.usefixtures("stand_in_guard")
def test_a_download_reports_locked_notes(tmp_path):
    fake = FakeNotes()
    fake.changes[None] = [_event(_summary("eeeeeeee-5", "Diary", locked=True))]
    result, _out = _run(_Api(), fake, "download", tmp_path)
    assert (result["status"], result["reason"]) == ("ok", "some_locked")


@pytest.mark.parametrize(
    "name,status,reason",
    [
        ("PyiCloudFailedLoginException", "needs_sign_in", "auth_failed"),
        ("NotesAuthError", "needs_sign_in", "auth_failed"),
        ("NotesRateLimited", "failed", "apple_busy"),
        ("NotesZoneNotFoundError", "failed", "notes_not_in_icloud"),
        ("PyiCloudConnectionException", "failed", "no_network"),
        ("SomethingElse", "failed", "tool_failed"),
    ],
)
def test_what_stopped_a_run_is_said_plainly(name, status, reason):
    error = type(name, (Exception,), {})("boom")
    assert helper.classify(error)[:2] == (status, reason)


@pytest.mark.usefixtures("stand_in_guard")
def test_the_agent_translates_exactly_the_helpers_fixed_messages():
    """The helper cannot load the agent's catalogs, so notes_cloud translates
    its fixed messages by reason: each N_ text must be the helper's own."""
    said = {}
    for name in ("PyiCloudFailedLoginException", "NotesRateLimited",
                 "NotesZoneNotFoundError", "PyiCloudConnectionException"):  # fmt: skip
        _status, reason, message = helper.classify(type(name, (Exception,), {})())
        said[reason] = message
    for api in (_Api(adp=True), _Api(two_factor=True)):
        result, _out = _run(api, FakeNotes())
        said[result["reason"]] = result["message"]
    assert said == {
        reason: text() for reason, text in notes_cloud.HELPER_MESSAGES.items()
    }
    # A tool's own text (no fixed message) passes through as it came.
    assert notes_cloud.helper_message("tool_failed", "Boom: x", {}) == "Boom: x"


def test_the_helpers_count_summaries_are_rebuilt_from_its_counts():
    result = notes_cloud.outcome_of(
        {"status": "ok", "reason": "some_failed", "message": "ignored",
         "summary": {"failed": 3}}, [],
    )  # fmt: skip
    assert result["message"] == (
        "3 note(s) could not be downloaded; they are tried again next time"
    )
    result = notes_cloud.outcome_of(
        {"status": "ok", "reason": "some_locked", "message": "ignored",
         "summary": {"locked": 2}}, [],
    )  # fmt: skip
    assert result["message"] == (
        "2 locked note(s) were left out: a locked note cannot be read from iCloud."
    )


# --- the agent's side: one sign-in, the cursor, stdin ----------------------------------


def test_photos_sign_in_is_copied_and_never_touched(tmp_path):
    photos = tmp_path / "icloud-0000abcd"
    notes_dir = photos / "notes"
    notes_dir.mkdir(parents=True)
    (photos / "meexamplecom.session").write_text('{"trust_token": "x"}')
    (photos / "meexamplecom").write_text("#LWP-Cookies-2.0\n")
    stat = (photos / "meexamplecom.session").stat()
    assert notes_cloud.seed_from_photos(str(photos), str(notes_dir), "me@example.com")
    assert (notes_dir / "meexamplecom.session").read_text() == '{"trust_token": "x"}'
    assert (notes_dir / "meexamplecom.cookiejar").read_text() == "#LWP-Cookies-2.0\n"
    assert oct((notes_dir / "meexamplecom.session").stat().st_mode & 0o777) == "0o600"
    assert (photos / "meexamplecom.session").stat().st_mtime_ns == stat.st_mtime_ns
    assert not notes_cloud.seed_from_photos(
        str(photos), str(notes_dir), "me@example.com"
    )
    os.utime(
        photos / "meexamplecom.session", ns=(stat.st_atime_ns, stat.st_mtime_ns + 10)
    )
    assert notes_cloud.seed_from_photos(str(photos), str(notes_dir), "me@example.com")
    assert not notes_cloud.seed_from_photos(
        str(tmp_path), str(notes_dir), "x@example.com"
    )


FAKE_HELPER = textwrap.dedent(r"""
    import json, os, sys
    job = json.loads(sys.stdin.readline())
    assert job["password"] == "PASSWORD" and "PASSWORD" not in " ".join(sys.argv)
    assert all("PASSWORD" not in v for v in os.environ.values())
    print("pyicloud said something on stdout")
    print(json.dumps({"progress": {"phase": "downloading", "downloaded": 1}}))
    sys.stderr.write("a warning naming PASSWORD\n")
    print(json.dumps({"result": {"status": "ok", "reason": None, "message": None,
        "summary": {"written": 2, "unchanged": 3, "failed": 0, "notes": 5,
                    "locked": 1, "cursor": "next-" + str(job["cursor"])}}}))
""").replace("PASSWORD", PASSWORD)


def test_the_password_goes_on_stdin_and_the_cursor_moves(tmp_path, monkeypatch):
    script = tmp_path / "fake_helper.py"
    script.write_text(FAKE_HELPER)
    monkeypatch.setattr(notes_cloud, "HELPER", str(script))
    session = tmp_path / "sessions" / "icloud-0000abcd" / "notes"
    session.mkdir(parents=True)
    job = {"action": "download", "apple_id": "me@example.com",
           "session_dir": str(session), "directory": str(tmp_path / "notes"),
           "earlier": str(tmp_path / "notes-earlier")}  # fmt: skip
    asked, progress = [], []

    async def secret(which):
        asked.append(which)
        return PASSWORD

    async def report(data):
        progress.append(data)

    for expected in ("next-None", "next-next-None"):
        result = asyncio.run(notes_cloud.run(sys.executable, job, secret=secret,
                                             progress=report))  # fmt: skip
        assert notes_cloud.read_cursor(str(session)) == expected
    assert result["status"] == "ok" and result["downloaded"] == 2
    assert result["present"] == 3 and result["details"] == {"notes": 5, "locked": 1}
    assert asked == ["password", "password"]
    assert progress[0] == {"phase": "downloading", "downloaded": 1}
    blob = json.dumps(result) + json.dumps(progress)
    assert PASSWORD not in blob and "[redacted]" in result["detail"]


# --- the tool and the command ---------------------------------------------------------


def test_pyicloud_takes_wheels_only_on_linux_and_says_why_elsewhere(tmp_path):
    assert kind_tools.pip_options("pyicloud", "Linux") == ["--only-binary", ":all:"]
    assert kind_tools.pip_options("pyicloud", "FreeBSD") == []
    assert kind_tools.pip_options("vdirsyncer", "Linux") == []
    seen = []

    def run(argv, _timeout):
        seen.append(argv)
        return (1, "error: can't find Rust compiler") if "install" in argv else (0, "")

    def get(_url, _limit):
        return b"wheel"

    monkey_digest = kind_tools._VENVS["pyicloud"]
    kind_tools._VENVS["pyicloud"] = (monkey_digest[0], ("pyicloud-x-py3-none-any.whl",
        __import__("hashlib").sha256(b"wheel").hexdigest()), (), "python")  # fmt: skip
    try:
        with pytest.raises(kind_tools.tool.ToolError) as failed:
            kind_tools.install_venv(str(tmp_path), "pyicloud", run, get,
                                    lambda _n: sys.executable, "FreeBSD")  # fmt: skip
    finally:
        kind_tools._VENVS["pyicloud"] = monkey_digest
    assert failed.value.reason == "install_failed"
    assert "Rust" in str(failed.value) and "FreeBSD" in str(failed.value)
    assert "--only-binary" not in seen[-1]


def test_where_notes_from_icloud_can_run(tmp_path):
    def read(_path):
        return None

    assert (
        kind_tools.notes_cloud_unavailable_reason("/x", read, "Darwin")
        == "wrong_platform"
    )
    assert (
        kind_tools.notes_cloud_unavailable_reason("/x", read, "Linux") == "missing_tool"
    )
    assert "pyicloud" in kind_tools.install_storage_tools(
        str(tmp_path), lambda a, t: (1, ""),
        lambda url, _limit: (_ for _ in ()).throw(kind_tools.tool.ToolError("x", url)),
    )  # fmt: skip
    assert "notes" in kind_layout.KIND_DIRS and "notes-earlier" in kind_layout.KIND_DIRS


def _read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def test_a_notes_run_without_pyicloud_is_refused(tmp_path):
    state = tmp_path / "state"
    (state / "backup").mkdir(parents=True)
    (state / "backup" / "policies.json").write_text(
        json.dumps({"p": {"role": "storage", "mount_point": str(tmp_path / "storage")}})
    )
    ops = operations.CloudBackupOperations(SimpleNamespace(), str(state))
    answer = asyncio.run(ops.kinds.cloud_notes_run({
        "run_id": str(uuid.uuid4()), "kind": "notes", "action": "download",
        "apple_id": "me@example.com", "dir_name": "icloud-0000abcd",
        "storage_path": str(tmp_path / "storage"),
    }))  # fmt: skip
    assert answer["reason"] == "missing_tool"
    job = kind_layout.kind_job(
        {"run_id": str(uuid.uuid4()), "kind": "notes", "action": "download",
         "apple_id": "me@example.com", "dir_name": "icloud-0000abcd",
         "storage_path": str(tmp_path / "storage")},
        str(state), _read, (kind_layout.NOTES,),
    )  # fmt: skip
    assert job["directory"].endswith("icloud-0000abcd/notes")
    assert job["earlier"].endswith("icloud-0000abcd/notes-earlier")
    assert job["session_dir"].endswith("sessions/icloud-0000abcd/notes")
    assert pr.OK == "ok"
